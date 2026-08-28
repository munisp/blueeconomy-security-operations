package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/provenance"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

// rawPIIEnvelope is the unsigned piiEvent document used by the enforcement
// tests; each test seals or forges it explicitly.
func rawPIIEnvelope(eventID, principal string, subjects ...string) string {
	entries := ""
	for _, subject := range subjects {
		if entries != "" {
			entries += ","
		}
		entries += fmt.Sprintf(`{"resource":{"resourceType":"Patient","id":%q}}`, subject)
	}
	return fmt.Sprintf(`{
	  "envelopeVersion": "1.0",
	  "eventId": %q, "eventType": "data.pii.read",
	  "occurredAt": %q, "producer": "cvff-api", "correlationId": "c-1",
	  "fhir": {"resourceType":"Bundle","entry":[%s]},
	  "provenance": {"principalId": %q, "principalRole": "analyst", "signature": "", "ledgerCommitHash": ""},
	  "classification": "CONFIDENTIAL"
	}`, eventID, testNow.Format(time.RFC3339), entries, principal)
}

func otherSigner(t *testing.T, kid string) *provenance.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := provenance.NewSigner(kid, private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestForgedSignatureRejected(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	counters := eng.Counters

	// Seal a valid envelope, then tamper the body without re-signing.
	sealed := signRawEnvelope(t, testProvenanceSigner(), rawPIIEnvelope("forged-1", "p-1", "s-1"))
	tampered := strings.Replace(string(sealed), `"s-1"`, `"s-2"`, 1)
	if tampered == string(sealed) {
		t.Fatal("fixture did not contain the tamper target")
	}
	count, err := eng.ProcessEvent(context.Background(), Message{Topic: "cvff.applications", Key: "forged-1", Value: []byte(tampered)})
	if err != nil {
		t.Fatalf("rejection must not fail the consume loop: %v", err)
	}
	if count != 0 {
		t.Fatalf("forged event produced %d findings", count)
	}
	if counters.SignatureRejections.Load() != 1 {
		t.Fatalf("secops.signature_rejections = %d, want 1", counters.SignatureRejections.Load())
	}
	if len(publisher.published) != 0 {
		t.Fatal("forged event reached egress (alert or DLQ)")
	}
}

func TestUnknownKidRejected(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	counters := eng.Counters

	// Well-formed JWS from a producer key the directory does not know.
	sealed := signRawEnvelope(t, otherSigner(t, "rogue-producer-1"), rawPIIEnvelope("rogue-1", "p-1", "s-1"))
	count, err := eng.ProcessEvent(context.Background(), Message{Topic: "cvff.applications", Key: "rogue-1", Value: sealed})
	if err != nil {
		t.Fatalf("rejection must not fail the consume loop: %v", err)
	}
	if count != 0 {
		t.Fatalf("unknown-kid event produced %d findings", count)
	}
	if counters.SignatureRejections.Load() != 1 {
		t.Fatalf("secops.signature_rejections = %d, want 1", counters.SignatureRejections.Load())
	}
	if counters.DeadLetters.Load() != 0 || len(publisher.published) != 0 {
		t.Fatal("unknown-kid rejection must not be dead-lettered or processed")
	}
}

func TestMalformedJWSRejected(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	counters := eng.Counters

	var document map[string]any
	if err := json.Unmarshal([]byte(rawPIIEnvelope("badjws-1", "p-1", "s-1")), &document); err != nil {
		t.Fatal(err)
	}
	document["provenance"].(map[string]any)["signature"] = "not-a-jws"
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ProcessEvent(context.Background(), Message{Topic: "cvff.applications", Key: "badjws-1", Value: raw}); err != nil {
		t.Fatalf("rejection must not fail the consume loop: %v", err)
	}
	if counters.SignatureRejections.Load() != 1 {
		t.Fatalf("secops.signature_rejections = %d, want 1", counters.SignatureRejections.Load())
	}
}

func TestValidSignedEventProcessed(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	counters := eng.Counters

	// Two correctly signed events from the same principal cross the
	// bulk-pii-access threshold and must alert exactly as before enforcement.
	for index, eventID := range []string{"ok-1", "ok-2"} {
		sealed := signRawEnvelope(t, testProvenanceSigner(), rawPIIEnvelope(eventID, "p-1", fmt.Sprintf("s-%d", index+1)))
		if _, err := eng.ProcessEvent(context.Background(), Message{Topic: "cvff.applications", Key: eventID, Value: sealed}); err != nil {
			t.Fatal(err)
		}
	}
	if counters.SignatureRejections.Load() != 0 || counters.DeadLetters.Load() != 0 {
		t.Fatalf("valid events must not be rejected or dead-lettered: %+v", counters)
	}
	if len(publisher.published) != 1 {
		t.Fatalf("expected one alert publication, got %d", len(publisher.published))
	}
}

func TestMalformedWellSignedEventRoutedToDLQ(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	counters := eng.Counters

	// The signature covers the document, but the classification is outside
	// the platform accept set, so envelope.Parse rejects it after
	// verification: exactly the malformed-but-well-signed DLQ case.
	raw := strings.Replace(rawPIIEnvelope("dlq-1", "p-1", "s-1"), `"CONFIDENTIAL"`, `"BOGUS"`, 1)
	sealed := signRawEnvelope(t, testProvenanceSigner(), raw)
	count, err := eng.ProcessEvent(context.Background(), Message{Topic: "cvff.applications", Key: "dlq-1", Value: sealed})
	if err != nil {
		t.Fatalf("DLQ routing must not fail the consume loop: %v", err)
	}
	if count != 0 {
		t.Fatalf("malformed event produced %d findings", count)
	}
	if counters.SignatureRejections.Load() != 0 {
		t.Fatal("well-signed event must not count as a signature rejection")
	}
	if counters.DeadLetters.Load() != 1 {
		t.Fatalf("secops.dlq_events = %d, want 1", counters.DeadLetters.Load())
	}
	if len(publisher.published) != 1 {
		t.Fatalf("expected one DLQ publication, got %d", len(publisher.published))
	}
	publication := publisher.published[0]
	if publication.Topic != "security.dlq.v1" || publication.Key != "dlq-1" {
		t.Fatalf("unexpected DLQ publication: %+v", publication)
	}
	if string(publication.Value) != string(sealed) {
		t.Fatal("DLQ must carry the original event bytes verbatim")
	}
}

func TestMalformedEventWithoutDLQRouteFailsClosed(t *testing.T) {
	store := state.NewMemoryStore()
	publisher := &fakePublisher{}
	eng := testEngine(store, publisher)
	eng.DLQTopic = ""

	raw := strings.Replace(rawPIIEnvelope("dlq-2", "p-1", "s-1"), `"CONFIDENTIAL"`, `"BOGUS"`, 1)
	sealed := signRawEnvelope(t, testProvenanceSigner(), raw)
	if _, err := eng.ProcessEvent(context.Background(), Message{Topic: "cvff.applications", Key: "dlq-2", Value: sealed}); err == nil {
		t.Fatal("malformed event without a DLQ route must fail closed, not drop silently")
	}
	if len(publisher.published) != 0 {
		t.Fatal("no publication may happen without a DLQ route")
	}
}
