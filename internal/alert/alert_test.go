package alert

import (
	"testing"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/envelope"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
)

func TestBuildProducesValidConfidentialEnvelope(t *testing.T) {
	source := envelope.Envelope{
		EnvelopeVersion: envelope.EnvelopeVersionV1,
		EventID:         "src-1",
		EventType:       "data.pii.read",
		OccurredAt:      time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
		Producer:        "cvff-api",
		CorrelationID:   "corr-9",
		Bundle:          []byte(`{"resourceType":"Bundle","entry":[]}`),
		Provenance:      envelope.Provenance{PrincipalID: "p-1"},
		Classification:  envelope.ClassificationConfidential,
	}
	finding := rules.Finding{
		Rule: "bulk-pii-access", Type: rules.TypeBulkPIIAccess, Severity: rules.SeverityHigh,
		Indicator: "p-1", IndicatorKind: "principal", Detail: "test detail",
	}
	alert, err := Build(finding, source, time.Date(2026, 1, 2, 12, 1, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := alert.Validate(); err != nil {
		t.Fatalf("alert envelope must satisfy the platform contract: %v", err)
	}
	if alert.Classification != envelope.ClassificationConfidential {
		t.Fatalf("classification = %q", alert.Classification)
	}
	if alert.CorrelationID != "corr-9" {
		t.Fatalf("alert must preserve correlation id, got %q", alert.CorrelationID)
	}
	// The alert's ledger hash must verify against its own bundle, so the
	// engine's own alerts pass the ledger-envelope-hash-mismatch rule.
	hash, err := alert.BundleHash()
	if err != nil {
		t.Fatal(err)
	}
	if alert.Provenance.LedgerCommitHash != hash {
		t.Fatal("alert ledger hash must match its canonical bundle")
	}
	encoded, err := Encode(alert)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := envelope.Parse(encoded)
	if err != nil {
		t.Fatalf("encoded alert must round-trip through envelope.Parse: %v", err)
	}
	if parsed.EventType != AlertEventType {
		t.Fatalf("eventType = %q", parsed.EventType)
	}
}
