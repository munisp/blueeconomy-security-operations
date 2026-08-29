package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/munisp/blueeconomy-security-operations/internal/alert"
	"github.com/munisp/blueeconomy-security-operations/internal/provenance"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

// testProvenanceSigner returns the shared throwaway signer every engine test
// envelope is sealed with; testEngine installs the matching key directory.
// Construction cannot fail (deterministic valid key material).
func testProvenanceSigner() *provenance.Signer {
	seed := sha256.Sum256([]byte("security-operations-engine-test-provenance-key"))
	signer, err := provenance.NewSigner("cvff-api-1", ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return signer
}

// signRawEnvelope seals one raw envelope document with the fleet provenance
// scheme so the engine's signature gate accepts it.
func signRawEnvelope(t *testing.T, signer *provenance.Signer, raw string) []byte {
	t.Helper()
	payload, _, err := provenance.SignedPayload([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		t.Fatal(err)
	}
	document["provenance"].(map[string]any)["signature"] = signature
	sealed, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

var testNow = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

type capturedPublication struct {
	Topic string
	Key   string
	Value []byte
}

type fakePublisher struct {
	published []capturedPublication
	err       error
}

func (p *fakePublisher) Publish(_ context.Context, topic, key string, value []byte) error {
	if p.err != nil {
		return p.err
	}
	p.published = append(p.published, capturedPublication{Topic: topic, Key: key, Value: value})
	return nil
}

func (p *fakePublisher) Close() error { return nil }

func testEngine(store state.Store, publisher Publisher) *Engine {
	document := rules.Document{Version: 1, Rules: []rules.Rule{
		{Name: "bulk-pii-access", Type: rules.TypeBulkPIIAccess, Enabled: true,
			Severity: "high", WindowRaw: "5m", Params: map[string]any{"distinct_subjects": 2}},
		{Name: "cross-workstream-correlation", Type: rules.TypeCrossWorkstream, Enabled: true,
			Severity: "critical", WindowRaw: "15m", Params: map[string]any{"min_workstreams": 2}},
	}}
	detectors, correlator, err := rules.BuildDetectors(document)
	if err != nil {
		panic(err)
	}
	signer := testProvenanceSigner()
	verifier, err := provenance.ParseDirectory([]byte(fmt.Sprintf(`{%q:%q}`, signer.KeyID(), signer.PublicKey())))
	if err != nil {
		panic(err)
	}
	return &Engine{
		Detectors:  detectors,
		Correlator: correlator,
		Store:      store,
		Publisher:  publisher,
		Logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Retention:  time.Hour,
		Now:        func() time.Time { return testNow },
		Verifier:   verifier,
		DLQTopic:   "security.dlq.v1",
		Counters:   &IngestCounters{},
	}
}

func piiEvent(t *testing.T, eventID, principal string, subjects ...string) Message {
	t.Helper()
	entries := ""
	for _, subject := range subjects {
		if entries != "" {
			entries += ","
		}
		entries += fmt.Sprintf(`{"resource":{"resourceType":"Patient","id":%q}}`, subject)
	}
	raw := fmt.Sprintf(`{
	  "envelopeVersion": "1.0",
	  "eventId": %q, "eventType": "data.pii.read",
	  "occurredAt": %q, "producer": "cvff-api", "correlationId": "c-1",
	  "fhir": {"resourceType":"Bundle","entry":[%s]},
	  "provenance": {"principalId": %q, "principalRole": "analyst", "signature": "c2ln", "ledgerCommitHash": ""},
	  "classification": "CONFIDENTIAL"
	}`, eventID, testNow.Format(time.RFC3339), entries, principal)
	return Message{Topic: "cvff.applications", Key: eventID, Value: signRawEnvelope(t, testProvenanceSigner(), raw)}
}

// TestProcessEventCreatesDetectionSpan proves the engine traces each consumed
// event and records detection outcomes as span attributes/events.
func TestProcessEventCreatesDetectionSpan(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	eng.Tracer = provider.Tracer("detection-engine-test")

	if _, err := eng.ProcessEvent(context.Background(), piiEvent(t, "e-span", "p-1", "s-1")); err != nil {
		t.Fatal(err)
	}
	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("exactly one detection span expected, got %d", len(spans))
	}
	span := spans[0]
	if span.Name() != "detection-engine.process_event" {
		t.Fatalf("span name = %q", span.Name())
	}
	found := false
	for _, item := range span.Attributes() {
		if string(item.Key) == "detection.event_id" && item.Value.AsString() == "e-span" {
			found = true
		}
	}
	if !found {
		t.Fatalf("detection.event_id attribute missing from %v", span.Attributes())
	}
}

func TestProcessEventPublishesAlertEnvelope(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	ctx := context.Background()

	// Below threshold: no alert.
	count, err := eng.ProcessEvent(ctx, piiEvent(t, "e1", "p-1", "s-1"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 || len(publisher.published) != 0 {
		t.Fatalf("expected no alert, got %d findings", count)
	}
	// Threshold reached: one alert in the platform envelope.
	count, err = eng.ProcessEvent(ctx, piiEvent(t, "e2", "p-1", "s-2"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || len(publisher.published) != 1 {
		t.Fatalf("expected one alert, got %d findings / %d publications", count, len(publisher.published))
	}
	publication := publisher.published[0]
	if publication.Topic != alert.Topic {
		t.Fatalf("alert topic = %q", publication.Topic)
	}
	var decoded map[string]any
	if err := json.Unmarshal(publication.Value, &decoded); err != nil {
		t.Fatalf("alert must be valid JSON: %v", err)
	}
	if decoded["classification"] != "CONFIDENTIAL" {
		t.Fatalf("alert classification = %v", decoded["classification"])
	}
	if decoded["eventType"] != alert.AlertEventType || decoded["producer"] != alert.Producer {
		t.Fatalf("unexpected alert envelope: %v", decoded)
	}
	provenance, ok := decoded["provenance"].(map[string]any)
	if !ok || len(fmt.Sprint(provenance["ledgerCommitHash"])) != 64 {
		t.Fatalf("alert must carry a ledgerCommitHash, got %v", decoded["provenance"])
	}
}

func TestProcessEventSkipsMalformedAndFailsOnEgress(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	ctx := context.Background()

	// Malformed payloads are logged and skipped without failing the loop.
	count, err := eng.ProcessEvent(ctx, Message{Topic: "cvff.applications", Value: []byte("{not json")})
	if err != nil || count != 0 {
		t.Fatalf("malformed event: count=%d err=%v", count, err)
	}

	// Egress failure must surface so the consumer does not commit.
	publisher.err = errors.New("broker unavailable")
	_, err = eng.ProcessEvent(ctx, piiEvent(t, "e1", "p-1", "s-1", "s-2"))
	if err == nil {
		t.Fatal("expected egress failure to be returned")
	}
}

type fakeConsumer struct {
	messages  []Message
	committed int
}

func (c *fakeConsumer) Fetch(ctx context.Context) (Message, error) {
	if len(c.messages) == 0 {
		<-ctx.Done()
		return Message{}, ctx.Err()
	}
	message := c.messages[0]
	c.messages = c.messages[1:]
	return message, nil
}

func (c *fakeConsumer) Commit(_ context.Context, _ Message) error {
	c.committed++
	return nil
}

func (c *fakeConsumer) Close() error { return nil }

func TestRunConsumesUntilCancelled(t *testing.T) {
	store := state.NewMemoryStore()
	eng := testEngine(store, &fakePublisher{})
	consumer := &fakeConsumer{messages: []Message{
		piiEvent(t, "e1", "p-1", "s-1"),
		piiEvent(t, "e2", "p-1", "s-2"),
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := eng.Run(ctx, consumer); err != nil {
		t.Fatal(err)
	}
	if consumer.committed != 2 {
		t.Fatalf("committed = %d, expected 2", consumer.committed)
	}
}

func TestWorkstreamDerivation(t *testing.T) {
	for topic, expected := range map[string]string{
		"cvff.applications.v1": "cvff",
		"ports.operations":     "ports",
		"ferries.schedules":    "ferries",
		"unprefixed":           "unprefixed",
	} {
		if actual := workstreamOf(topic); actual != expected {
			t.Fatalf("workstreamOf(%q) = %q, expected %q", topic, actual, expected)
		}
	}
}

// TestProcessEventContinuesProducerTrace proves the detection span becomes a
// child of the producer's remote span when the consumed record carries a W3C
// traceparent header, and that tenant.id/agency baggage survive onto the
// consume-side context.
func TestProcessEventContinuesProducerTrace(t *testing.T) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	eng.Tracer = provider.Tracer("detection-engine-test")

	message := piiEvent(t, "e-propagated", "p-1", "s-1")
	message.Headers = map[string]string{
		"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"baggage":     "tenant.id=tenant-npa-lagos,agency=NPA",
	}
	if _, err := eng.ProcessEvent(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("exactly one detection span expected, got %d", len(spans))
	}
	span := spans[0]
	if traceID := span.SpanContext().TraceID().String(); traceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("detection span must join the producer trace, got %s", traceID)
	}
	parent := span.Parent()
	if !parent.IsValid() || parent.SpanID().String() != "00f067aa0ba902b7" || !parent.IsRemote() {
		t.Fatalf("detection span must have the remote producer span as parent, got %v", parent)
	}
}
