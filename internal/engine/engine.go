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
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/munisp/blueeconomy-security-operations/internal/alert"
	"github.com/munisp/blueeconomy-security-operations/internal/envelope"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

// Message is one consumed transport record. Value holds the raw envelope;
// Topic identifies the workstream.
type Message struct {
	Topic string
	Key   string
	Value []byte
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
}

// ProcessEvent evaluates one raw message end to end and publishes any alerts.
// Malformed envelopes are logged and skipped (they are producer defects, not
// engine failures); storage or egress failures are returned to the caller so
// the consumer does not commit and the event is redelivered.
func (e *Engine) ProcessEvent(ctx context.Context, message Message) (int, error) {
	ctx, span := e.tracer().Start(ctx, "detection-engine.process_event",
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(attribute.String("messaging.kafka.topic", message.Topic)))
	defer span.End()
	now := e.now()
	env, err := envelope.Parse(message.Value)
	if err != nil {
		e.logger().Warn("rejected malformed event envelope",
			"topic", message.Topic, "key", message.Key, "error", err.Error())
		return 0, nil
	}
	workstream := workstreamOf(message.Topic)
	span.SetAttributes(
		attribute.String("detection.event_id", env.EventID),
		attribute.String("detection.workstream", workstream),
	)
	obs, err := env.Normalize(workstream)
	if err != nil {
		e.logger().Warn("rejected event with malformed fhir bundle",
			"topic", message.Topic, "eventId", env.EventID, "error", err.Error())
		return 0, nil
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
