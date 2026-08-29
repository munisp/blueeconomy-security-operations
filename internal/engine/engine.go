// Package engine runs the consume-evaluate-alert loop: it reads platform
// envelopes from the workstream topics, evaluates the detection rules against
// durable window state, escalates cross-workstream correlations, republishes
// alerts to security.alerts.v1 and writes structured JSON logs.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/munisp/blueeconomy-security-operations/internal/alert"
	"github.com/munisp/blueeconomy-security-operations/internal/envelope"
	"github.com/munisp/blueeconomy-security-operations/internal/provenance"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

// IngestCounters records ingest-enforcement outcomes. The signature
// rejection counter backs the secops.signature_rejections metric; the dead
// letter counter backs secops.dlq_events. Both are plain atomics so the
// engine never depends on a metrics backend; the telemetry pipeline exports
// them as observable gauges.
type IngestCounters struct {
	SignatureRejections atomic.Int64
	DeadLetters         atomic.Int64
}

// Message is one consumed transport record. Value holds the raw envelope;
// Topic identifies the workstream.
type Message struct {
	Topic string
	Key   string
	Value []byte
	// Headers carries the transport message headers (Kafka record headers),
	// including the W3C traceparent/baggage injected by the producer. The
	// engine extracts them so the detection span continues the producer's
	// trace; header-less records simply start a new trace.
	Headers map[string]string
	// Raw is an opaque transport handle (e.g. the broker record) used by the
	// consumer implementation to commit; the engine never inspects it.
	Raw any
}

// Consumer abstracts the event source so the engine never depends on a
// specific broker client. Implementations must fail closed: unconfigured
// consumers return an error rather than synthetic data.
type Consumer interface {
	Fetch(ctx context.Context) (Message, error)
	Commit(ctx context.Context, message Message) error
	Close() error
}

// Publisher abstracts alert egress.
type Publisher interface {
	Publish(ctx context.Context, topic, key string, value []byte) error
	Close() error
}

// Engine wires detectors, durable state and egress.
type Engine struct {
	Detectors  []rules.Detector
	Correlator *rules.Correlator
	Store      state.Store
	Publisher  Publisher
	Logger     *slog.Logger
	// Tracer traces per-event detection spans. Nil selects the global
	// (no-op unless configured) tracer, keeping tests and disabled-mode
	// deployments free of SDK state.
	Tracer trace.Tracer
	// Retention bounds how long window state is kept; the engine prunes data
	// older than Retention after each processed event.
	Retention time.Duration
	Now       func() time.Time // injectable clock for tests
	// Verifier is the fail-closed provenance gate: every consumed envelope
	// must carry a valid fleet provenance signature (JWS EdDSA over the
	// JCS-canonicalized envelope) from a known producer key. A nil Verifier
	// is a configuration defect and rejects every event.
	Verifier *provenance.Directory
	// DLQTopic receives malformed-but-well-signed events. It must be
	// configured; a malformed event with no DLQ route is an error (never a
	// silent drop), so the consumer does not commit and the event is
	// redelivered.
	DLQTopic string
	// Counters records signature rejections and dead-lettered events.
	// Nil installs a zero-valued counter set.
	Counters *IngestCounters
}

// counters resolves the ingest counter set, defaulting to a throwaway set.
func (e *Engine) counters() *IngestCounters {
	if e.Counters != nil {
		return e.Counters
	}
	return &IngestCounters{}
}

// ProcessEvent evaluates one raw message end to end and publishes any alerts.
// Provenance is enforced first: an event without a valid fleet signature from
// a known producer key is rejected (secops.signature_rejections metric plus a
// structured log; no processing, no silent drop). A malformed envelope whose
// signature does verify is routed to the DLQ topic (secops.dlq_events);
// without a configured DLQ route the event is an error so the consumer does
// not commit. Storage or egress failures are returned to the caller so the
// consumer does not commit and the event is redelivered.
func (e *Engine) ProcessEvent(ctx context.Context, message Message) (int, error) {
	// Continue the producer's trace across the async boundary. Messages
	// without trace headers yield ctx unchanged, so uninstrumented producers
	// never break the consume loop.
	if len(message.Headers) > 0 {
		ctx = otel.GetTextMapPropagator().Extract(ctx, propagation.MapCarrier(message.Headers))
	}
	ctx, span := e.tracer().Start(ctx, "detection-engine.process_event",
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(attribute.String("messaging.kafka.topic", message.Topic)))
	defer span.End()
	now := e.now()
	if e.Verifier == nil {
		e.counters().SignatureRejections.Add(1)
		e.logger().Error("rejected event envelope: provenance verifier is not configured (fail-closed)",
			"topic", message.Topic, "key", message.Key, "reason", "verifier_not_configured")
		return 0, nil
	}
	if err := e.Verifier.VerifyEnvelope(message.Value); err != nil {
		reason := signatureRejectionReason(err)
		e.counters().SignatureRejections.Add(1)
		e.logger().Warn("rejected event envelope: provenance signature verification failed",
			"topic", message.Topic, "key", message.Key, "reason", reason, "error", err.Error())
		span.SetAttributes(attribute.String("detection.signature_rejection", reason))
		return 0, nil
	}
	env, err := envelope.Parse(message.Value)
	if err != nil {
		return e.deadLetter(ctx, message, "malformed_envelope", err)
	}
	workstream := workstreamOf(message.Topic)
	span.SetAttributes(
		attribute.String("detection.event_id", env.EventID),
		attribute.String("detection.workstream", workstream),
	)
	obs, err := env.Normalize(workstream)
	if err != nil {
		return e.deadLetter(ctx, message, "malformed_bundle", err)
	}

	var findings []rules.Finding
	for _, detector := range e.Detectors {
		found, err := detector.Evaluate(ctx, env, obs, e.Store, now)
		if err != nil {
			return 0, fmt.Errorf("evaluate rule %s: %w", detector.Rule().Name, err)
		}
		findings = append(findings, found...)
	}
	if e.Correlator != nil && len(findings) > 0 {
		escalations, err := e.Correlator.Correlate(ctx, findings, workstream, env.EventID, e.Store, now)
		if err != nil {
			return 0, fmt.Errorf("correlate findings: %w", err)
		}
		findings = append(findings, escalations...)
	}

	for _, finding := range findings {
		alertEnvelope, err := alert.Build(finding, env, now)
		if err != nil {
			return 0, err
		}
		encoded, err := alert.Encode(alertEnvelope)
		if err != nil {
			return 0, err
		}
		if err := e.Publisher.Publish(ctx, alert.Topic, alertEnvelope.EventID, encoded); err != nil {
			return 0, fmt.Errorf("publish alert to %s: %w", alert.Topic, err)
		}
		span.AddEvent("detection.alert", trace.WithAttributes(
			attribute.String("detection.rule", finding.Rule),
			attribute.String("detection.severity", finding.Severity),
			attribute.String("detection.alert_event_id", alertEnvelope.EventID),
		))
		e.logger().Info("detection alert",
			"rule", finding.Rule,
			"severity", finding.Severity,
			"indicatorKind", finding.IndicatorKind,
			"workstream", workstream,
			"eventId", env.EventID,
			"correlationId", env.CorrelationID,
			"alertEventId", alertEnvelope.EventID,
			"detail", finding.Detail,
		)
	}

	if e.Retention > 0 {
		if err := e.Store.Prune(ctx, now.Add(-e.Retention)); err != nil {
			return len(findings), fmt.Errorf("prune window state: %w", err)
		}
	}
	span.SetAttributes(attribute.Int("detection.findings", len(findings)))
	return len(findings), nil
}

// Run consumes until the context is cancelled, committing each message only
// after it has been durably processed (at-least-once; rule state is
// idempotent on eventId).
func (e *Engine) Run(ctx context.Context, consumer Consumer) error {
	for {
		message, err := consumer.Fetch(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("fetch event: %w", err)
		}
		if _, err := e.ProcessEvent(ctx, message); err != nil {
			return err
		}
		if err := consumer.Commit(ctx, message); err != nil {
			return fmt.Errorf("commit event offset: %w", err)
		}
	}
}

// deadLetter routes one malformed-but-well-signed event to the DLQ topic.
// The event is never silently dropped: without a configured DLQ route, or
// when the DLQ publish fails, an error is returned so the consumer does not
// commit and the event is redelivered.
func (e *Engine) deadLetter(ctx context.Context, message Message, reason string, cause error) (int, error) {
	if strings.TrimSpace(e.DLQTopic) == "" {
		return 0, fmt.Errorf("DLQ topic is not configured; refusing to silently drop malformed event on %s (key %s): %w", message.Topic, message.Key, cause)
	}
	if err := e.Publisher.Publish(ctx, e.DLQTopic, message.Key, message.Value); err != nil {
		return 0, fmt.Errorf("publish malformed event to DLQ topic %s: %w", e.DLQTopic, err)
	}
	e.counters().DeadLetters.Add(1)
	e.logger().Warn("routed malformed well-signed event to DLQ",
		"topic", message.Topic, "key", message.Key, "dlqTopic", e.DLQTopic,
		"reason", reason, "error", cause.Error())
	return 0, nil
}

// signatureRejectionReason maps a provenance verification failure onto the
// stable reason labels carried by the secops.signature_rejections metric.
func signatureRejectionReason(err error) string {
	switch message := err.Error(); {
	case strings.Contains(message, "unknown provenance key id"):
		return "unknown_kid"
	case strings.Contains(message, "signature verification failed"):
		return "invalid_signature"
	case strings.Contains(message, "signature is missing"):
		return "missing_signature"
	case strings.Contains(message, "JWS"):
		return "malformed_jws"
	default:
		return "unverifiable_envelope"
	}
}

// tracer resolves the configured tracer, defaulting to the global no-op.
func (e *Engine) tracer() trace.Tracer {
	if e.Tracer != nil {
		return e.Tracer
	}
	return otel.Tracer("blueeconomy-security-operations")
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) logger() *slog.Logger {
	if e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

// workstreamOf derives the workstream from the topic prefix (ports.*,
// ferries.*, cvff.*). Unknown prefixes yield the full topic so no signal is
// silently merged into a known workstream.
func workstreamOf(topic string) string {
	if index := strings.Index(topic, "."); index > 0 {
		return topic[:index]
	}
	return topic
}
