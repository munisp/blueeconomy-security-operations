package rules

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/envelope"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

var now = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

// makeEvent builds a validated envelope and its observation for one bundle.
func makeEvent(t *testing.T, eventID, eventType, principal, bundle string) (envelope.Envelope, envelope.Observation) {
	t.Helper()
	raw := fmt.Sprintf(`{
	  "envelopeVersion": "blueeconomy.event.v1",
	  "eventId": %q,
	  "eventType": %q,
	  "occurredAt": %q,
	  "producer": "test-producer",
	  "correlationId": "corr-1",
	  "bundle": %s,
	  "provenance": {"principalId": %q, "principalRole": "analyst", "signature": "c2ln", "ledgerCommitHash": ""},
	  "classification": "CONFIDENTIAL"
	}`, eventID, eventType, now.Format(time.RFC3339), bundle, principal)
	env, err := envelope.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse test envelope: %v", err)
	}
	obs, err := env.Normalize("cvff")
	if err != nil {
		t.Fatalf("normalize test envelope: %v", err)
	}
	return env, obs
}

const emptyBundle = `{"resourceType":"Bundle","id":"b-1","entry":[]}`

func roleBundle(applicationID, principal, role string) string {
	return fmt.Sprintf(`{"resourceType":"Bundle","entry":[{"resource":{
	  "resourceType":"PractitionerRole",
	  "practitioner":{"reference":"Practitioner/%s"},
	  "code":[{"coding":[{"system":"https://blueeconomy.ng/fhir/CodeSystem/cvff-party-role","code":"%s"}]}],
	  "extension":[{"url":"https://blueeconomy.ng/fhir/StructureDefinition/cvff-application-id","valueString":"%s"}]
	}}]}`, principal, role, applicationID)
}

func piiBundle(subjectIDs ...string) string {
	var entries []string
	for _, id := range subjectIDs {
		entries = append(entries, fmt.Sprintf(`{"resource":{"resourceType":"Patient","id":%q}}`, id))
	}
	return `{"resourceType":"Bundle","entry":[` + strings.Join(entries, ",") + `]}`
}

func authBundle(source string, usernames ...string) string {
	var agents []string
	for _, username := range usernames {
		agents = append(agents, fmt.Sprintf(`{"who":{"identifier":{"value":%q}},"network":{"address":%q}}`, username, source))
	}
	return `{"resourceType":"Bundle","entry":[{"resource":{"resourceType":"AuditEvent","subtype":[{"code":"login-failed"}],"agent":[` +
		strings.Join(agents, ",") + `]}}]}`
}

func newRoleMix(t *testing.T) Detector {
	t.Helper()
	detectors, _, err := BuildDetectors(Document{Version: 1, Rules: []Rule{{
		Name: "role-mix-4party", Type: TypeCVFFRoleMix, Enabled: true,
		Severity: SeverityHigh, WindowRaw: "720h", Params: map[string]any{},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return detectors[0]
}

func TestRoleMixFlagsPrincipalHoldingTwoCriticalRoles(t *testing.T) {
	detector := newRoleMix(t)
	store := state.NewMemoryStore()
	ctx := context.Background()

	for index, role := range []string{envelope.RolePLIPrimary, envelope.RoleReceivingBankOfficer} {
		env, obs := makeEvent(t, fmt.Sprintf("e%d", index), envelope.EventCVFFRoleAssigned, "p-1", roleBundle("app-1", "p-1", role))
		findings, err := detector.Evaluate(ctx, env, obs, store, now)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 && len(findings) != 0 {
			t.Fatalf("single role must not fire, got %+v", findings)
		}
		if index == 1 {
			if len(findings) != 1 {
				t.Fatalf("expected one finding, got %+v", findings)
			}
			if findings[0].Indicator != "p-1" || !strings.Contains(findings[0].Detail, "app-1") {
				t.Fatalf("unexpected finding: %+v", findings[0])
			}
		}
	}
}

func TestRoleMixNegativeCases(t *testing.T) {
	detector := newRoleMix(t)
	store := state.NewMemoryStore()
	ctx := context.Background()

	// Two distinct principals each holding one role: no violation.
	for index, principal := range []string{"p-1", "p-2"} {
		role := []string{envelope.RoleNIMASAApprover, envelope.RoleBeneficiary}[index]
		env, obs := makeEvent(t, fmt.Sprintf("n%d", index), envelope.EventCVFFRoleAssigned, principal, roleBundle("app-2", principal, role))
		findings, err := detector.Evaluate(ctx, env, obs, store, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 0 {
			t.Fatalf("distinct principals must not fire, got %+v", findings)
		}
	}
	// Same principal, same role recorded again (re-approval): still one role.
	env, obs := makeEvent(t, "n2", envelope.EventCVFFRoleAssigned, "p-1", roleBundle("app-2", "p-1", envelope.RoleNIMASAApprover))
	findings, err := detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("duplicate same-role assignment must not fire, got %+v", findings)
	}
	// Non-critical role does not participate.
	env, obs = makeEvent(t, "n3", envelope.EventCVFFRoleAssigned, "p-1", roleBundle("app-2", "p-1", "data-steward"))
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("non-critical role must not fire, got %+v", findings)
	}
}

func TestRoleMixBoundaryTwoPLITiersIsViolation(t *testing.T) {
	detector := newRoleMix(t)
	store := state.NewMemoryStore()
	ctx := context.Background()
	for index, role := range []string{envelope.RolePLIPrimary, envelope.RolePLISecondary} {
		env, obs := makeEvent(t, fmt.Sprintf("b%d", index), envelope.EventCVFFRoleAssigned, "p-9", roleBundle("app-3", "p-9", role))
		findings, err := detector.Evaluate(ctx, env, obs, store, now)
		if err != nil {
			t.Fatal(err)
		}
		if index == 1 && len(findings) != 1 {
			t.Fatalf("two distinct critical roles (two PLI tiers) must fire, got %+v", findings)
		}
	}
}

func TestBulkPIIThresholdAndBoundary(t *testing.T) {
	detectors, _, err := BuildDetectors(Document{Version: 1, Rules: []Rule{{
		Name: "bulk-pii-access", Type: TypeBulkPIIAccess, Enabled: true,
		Severity: SeverityHigh, WindowRaw: "5m",
		Params: map[string]any{"distinct_subjects": 3},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	detector := detectors[0]
	store := state.NewMemoryStore()
	ctx := context.Background()

	// Two subjects: below threshold, must not fire.
	env, obs := makeEvent(t, "p1", envelope.EventPIIResourceRead, "p-1", piiBundle("s-1", "s-2"))
	findings, err := detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("below threshold must not fire, got %+v", findings)
	}
	// Third distinct subject: boundary, must fire.
	env, obs = makeEvent(t, "p2", envelope.EventPIIResourceRead, "p-1", piiBundle("s-3"))
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Indicator != "p-1" {
		t.Fatalf("expected boundary finding for p-1, got %+v", findings)
	}

	// Same subjects re-read by another principal: that principal stays clear.
	env, obs = makeEvent(t, "p3", envelope.EventPIIResourceRead, "p-2", piiBundle("s-1", "s-2"))
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("per-principal isolation violated: %+v", findings)
	}
}

func TestBulkPIIWindowExpiry(t *testing.T) {
	detectors, _, err := BuildDetectors(Document{Version: 1, Rules: []Rule{{
		Name: "bulk-pii-access", Type: TypeBulkPIIAccess, Enabled: true,
		Severity: SeverityHigh, WindowRaw: "5m",
		Params: map[string]any{"distinct_subjects": 2},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	detector := detectors[0]
	store := state.NewMemoryStore()
	ctx := context.Background()

	// Old access outside the window must not count toward the threshold.
	env, obs := makeEvent(t, "old", envelope.EventPIIResourceRead, "p-1", piiBundle("s-0"))
	obs.At = now.Add(-time.Hour)
	if _, err := detector.Evaluate(ctx, env, obs, store, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	env, obs = makeEvent(t, "new", envelope.EventPIIResourceRead, "p-1", piiBundle("s-1"))
	findings, err := detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("expired accesses must not count, got %+v", findings)
	}
}

func TestCredentialStuffingPositiveNegativeBoundary(t *testing.T) {
	rule := Rule{
		Name: "credential-stuffing-signal", Type: TypeCredentialStuffing, Enabled: true,
		Severity: SeverityMedium, WindowRaw: "1m",
		Params: map[string]any{"failure_threshold": 3, "distinct_usernames": 2},
	}
	detectors, _, err := BuildDetectors(Document{Version: 1, Rules: []Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	detector := detectors[0]
	store := state.NewMemoryStore()
	ctx := context.Background()

	// Two failures, one username: both thresholds unmet.
	env, obs := makeEvent(t, "a1", envelope.EventAuthLoginFailed, "svc", authBundle("198.51.100.7", "ada", "ada"))
	findings, err := detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("below threshold must not fire: %+v", findings)
	}
	// Third failure but still one username: rate met, pattern unmet.
	env, obs = makeEvent(t, "a2", envelope.EventAuthLoginFailed, "svc", authBundle("198.51.100.7", "ada"))
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("single-username burst must not fire: %+v", findings)
	}
	// Second distinct username arrives: boundary reached on both dimensions.
	env, obs = makeEvent(t, "a3", envelope.EventAuthLoginFailed, "svc", authBundle("198.51.100.7", "grace"))
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Indicator != "198.51.100.7" {
		t.Fatalf("expected stuffing finding, got %+v", findings)
	}
	// A different source is isolated.
	env, obs = makeEvent(t, "a4", envelope.EventAuthLoginFailed, "svc", authBundle("203.0.113.4", "ada"))
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("per-source isolation violated: %+v", findings)
	}
}

func TestLedgerHashMismatch(t *testing.T) {
	rule := Rule{
		Name: "ledger-envelope-hash-mismatch", Type: TypeLedgerHashMismatch, Enabled: true,
		Severity: SeverityHigh, WindowRaw: "1h",
		Params: map[string]any{"applies_to": []any{"ledger.entry.committed"}},
	}
	detectors, _, err := BuildDetectors(Document{Version: 1, Rules: []Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	detector := detectors[0]
	store := state.NewMemoryStore()
	ctx := context.Background()

	// Matching hash passes.
	env, obs := makeEvent(t, "l1", "ledger.entry.committed", "ledger-writer", emptyBundle)
	hash, err := env.BundleHash()
	if err != nil {
		t.Fatal(err)
	}
	env.Provenance.LedgerCommitHash = hash
	findings, err := detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("matching hash must pass, got %+v", findings)
	}

	// Tampered hash fires.
	env.Provenance.LedgerCommitHash = strings.Repeat("0", 64)
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].Detail, "does not match") {
		t.Fatalf("expected mismatch finding, got %+v", findings)
	}

	// Missing hash fires.
	env.Provenance.LedgerCommitHash = ""
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].Detail, "missing") {
		t.Fatalf("expected missing-hash finding, got %+v", findings)
	}

	// Malformed hash fires.
	env.Provenance.LedgerCommitHash = "not-hex"
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected malformed-hash finding, got %+v", findings)
	}

	// Non-applicable event types are ignored even without a hash.
	env, obs = makeEvent(t, "l2", "data.pii.read", "p-1", emptyBundle)
	findings, err = detector.Evaluate(ctx, env, obs, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("non-ledger event must be ignored, got %+v", findings)
	}
}

func TestCrossWorkstreamCorrelation(t *testing.T) {
	rule := Rule{
		Name: "cross-workstream-correlation", Type: TypeCrossWorkstream, Enabled: true,
		Severity: SeverityCritical, WindowRaw: "15m",
		Params: map[string]any{"min_workstreams": 2},
	}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	correlator := NewCorrelator(rule, 2)
	store := state.NewMemoryStore()
	ctx := context.Background()

	finding := Finding{Rule: "bulk-pii-access", Severity: SeverityHigh, Indicator: "p-1"}

	// First workstream: recorded, no escalation yet.
	escalations, err := correlator.Correlate(ctx, []Finding{finding}, "cvff", "e1", store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(escalations) != 0 {
		t.Fatalf("single workstream must not escalate: %+v", escalations)
	}
	// Second workstream inside the window: escalate.
	escalations, err = correlator.Correlate(ctx, []Finding{finding}, "ports", "e2", store, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(escalations) != 1 || escalations[0].Severity != SeverityCritical {
		t.Fatalf("expected critical escalation, got %+v", escalations)
	}
	if !strings.Contains(escalations[0].Detail, "cvff") || !strings.Contains(escalations[0].Detail, "ports") {
		t.Fatalf("escalation must name both workstreams: %+v", escalations[0])
	}
}

func TestCrossWorkstreamWindowExpiry(t *testing.T) {
	rule := Rule{Name: "x", Type: TypeCrossWorkstream, Enabled: true, Severity: SeverityCritical, WindowRaw: "15m"}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	correlator := NewCorrelator(rule, 2)
	store := state.NewMemoryStore()
	ctx := context.Background()
	finding := Finding{Rule: "bulk-pii-access", Indicator: "p-1"}

	if _, err := correlator.Correlate(ctx, []Finding{finding}, "cvff", "e1", store, now); err != nil {
		t.Fatal(err)
	}
	// Second sighting after the window expired: no escalation.
	escalations, err := correlator.Correlate(ctx, []Finding{finding}, "ports", "e2", store, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(escalations) != 0 {
		t.Fatalf("expired sightings must not escalate: %+v", escalations)
	}
}

func TestRuleDocumentValidation(t *testing.T) {
	tests := []struct {
		name string
		rule Rule
	}{
		{"unknown type", Rule{Name: "x", Type: "nope", Enabled: true, Severity: "high", WindowRaw: "5m"}},
		{"bad severity", Rule{Name: "x", Type: TypeBulkPIIAccess, Enabled: true, Severity: "fatal", WindowRaw: "5m"}},
		{"missing window", Rule{Name: "x", Type: TypeBulkPIIAccess, Enabled: true, Severity: "high"}},
		{"negative window", Rule{Name: "x", Type: TypeBulkPIIAccess, Enabled: true, Severity: "high", WindowRaw: "-5m"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.rule.Validate(); err == nil {
				t.Fatal("expected rule to be rejected")
			}
		})
	}
	document := Document{Version: 1, Rules: []Rule{
		{Name: "dup", Type: TypeBulkPIIAccess, Enabled: true, Severity: "high", WindowRaw: "5m"},
		{Name: "dup", Type: TypeBulkPIIAccess, Enabled: true, Severity: "high", WindowRaw: "5m"},
	}}
	if err := document.Validate(); err == nil {
		t.Fatal("expected duplicate rule names to be rejected")
	}
	if err := (Document{Version: 9}).Validate(); err == nil {
		t.Fatal("expected unsupported document version to be rejected")
	}
}

func TestBuildDetectorsRequiresParams(t *testing.T) {
	document := Document{Version: 1, Rules: []Rule{{
		Name: "bulk-pii-access", Type: TypeBulkPIIAccess, Enabled: true,
		Severity: "high", WindowRaw: "5m", Params: map[string]any{},
	}}}
	if _, _, err := BuildDetectors(document); err == nil {
		t.Fatal("expected missing distinct_subjects to fail closed")
	}
	document.Rules[0].Params = map[string]any{"distinct_subjects": 0}
	if _, _, err := BuildDetectors(document); err == nil {
		t.Fatal("expected non-positive threshold to fail closed")
	}
}

func TestLoadDefaultRuleDocument(t *testing.T) {
	document, err := Load("../../rules/detection-rules.yaml")
	if err != nil {
		t.Fatalf("default rule document must load: %v", err)
	}
	detectors, correlator, err := BuildDetectors(document)
	if err != nil {
		t.Fatal(err)
	}
	if len(detectors) != 4 || correlator == nil {
		t.Fatalf("expected 4 detectors plus correlator, got %d detectors", len(detectors))
	}
}
