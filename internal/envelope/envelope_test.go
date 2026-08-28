package envelope

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func validEnvelopeJSON(t *testing.T, bundle string) []byte {
	t.Helper()
	raw := `{
  "envelopeVersion": "1.0",
  "eventId": "evt-1",
  "eventType": "data.pii.read",
  "occurredAt": "2026-01-02T03:04:05Z",
  "producer": "cvff-api",
  "correlationId": "corr-1",
  "fhir": ` + bundle + `,
  "provenance": {
    "principalId": "p-1",
    "principalRole": "analyst",
    "signature": "c2ln",
    "ledgerCommitHash": ""
  },
  "classification": "CONFIDENTIAL"
}`
	return []byte(raw)
}

const emptyBundle = `{"resourceType":"Bundle","id":"b-1","entry":[]}`

func TestParseAcceptsValidEnvelope(t *testing.T) {
	env, err := Parse(validEnvelopeJSON(t, emptyBundle))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if env.EventID != "evt-1" || env.Provenance.PrincipalID != "p-1" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestParseRejectsInvalidEnvelopes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(string) string
	}{
		{"empty payload", func(_ string) string { return "" }},
		{"bad version", func(s string) string {
			return strings.Replace(s, `"envelopeVersion": "1.0"`, `"envelopeVersion": "9.9"`, 1)
		}},
		{"missing eventType", func(s string) string { return strings.Replace(s, `"eventType": "data.pii.read",`, "", 1) }},
		{"missing principal", func(s string) string { return strings.Replace(s, `"principalId": "p-1",`, "", 1) }},
		{"bad classification", func(s string) string { return strings.Replace(s, "CONFIDENTIAL", "UNRATED", 1) }},
		{"unknown field", func(s string) string {
			return strings.Replace(s, `"classification"`, `"extra": 1, "classification"`, 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Parse([]byte(test.mutate(string(validEnvelopeJSON(t, emptyBundle))))); err == nil {
				t.Fatal("expected envelope to be rejected")
			}
		})
	}
}

func TestParseAcceptsLegacyBundleKey(t *testing.T) {
	raw := strings.Replace(string(validEnvelopeJSON(t, emptyBundle)), `"fhir":`, `"bundle":`, 1)
	env, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("legacy bundle key must be accepted as an alias: %v", err)
	}
	if len(env.Bundle) == 0 || len(env.LegacyBundle) != 0 {
		t.Fatalf("legacy bundle must be folded into Bundle: %+v", env)
	}
	// Re-serialization must use the canonical fhir key only.
	encoded, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"fhir"`) || strings.Contains(string(encoded), `"bundle"`) {
		t.Fatalf("re-serialized envelope must carry only the fhir key: %s", encoded)
	}
}

func TestParseRejectsAmbiguousBundleKeys(t *testing.T) {
	raw := strings.Replace(string(validEnvelopeJSON(t, emptyBundle)),
		`"fhir": `+emptyBundle+`,`, `"fhir": `+emptyBundle+`, "bundle": `+emptyBundle+`,`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("envelope carrying both fhir and bundle keys must fail closed")
	}
}

func TestParseAcceptsContractClassifications(t *testing.T) {
	for _, classification := range []string{
		ClassificationPublic, ClassificationInternal, ClassificationConfidential,
		ClassificationRestricted, ClassificationFiduciarySegregated,
	} {
		raw := strings.Replace(string(validEnvelopeJSON(t, emptyBundle)), "CONFIDENTIAL", classification, 1)
		if _, err := Parse([]byte(raw)); err != nil {
			t.Fatalf("classification %s must be accepted: %v", classification, err)
		}
	}
}

func TestParseRejectsRetiredEnvelopeVersion(t *testing.T) {
	raw := strings.Replace(string(validEnvelopeJSON(t, emptyBundle)), `"envelopeVersion": "1.0"`, `"envelopeVersion": "blueeconomy.event.v1"`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("retired envelopeVersion must fail closed")
	}
}

func TestBundleHashIsCanonicalAndStable(t *testing.T) {
	reordered := `{"entry":[],"id":"b-1","resourceType":"Bundle"}`
	envA, err := Parse(validEnvelopeJSON(t, emptyBundle))
	if err != nil {
		t.Fatal(err)
	}
	envB, err := Parse(validEnvelopeJSON(t, reordered))
	if err != nil {
		t.Fatal(err)
	}
	hashA, err := envA.BundleHash()
	if err != nil {
		t.Fatal(err)
	}
	hashB, err := envB.BundleHash()
	if err != nil {
		t.Fatal(err)
	}
	if hashA != hashB {
		t.Fatalf("canonical hash must ignore key order: %s != %s", hashA, hashB)
	}
	if len(hashA) != 64 {
		t.Fatalf("hash must be a SHA-256 hex digest, got %q", hashA)
	}
}

func TestNormalizeRoleAssignment(t *testing.T) {
	bundle := `{"resourceType":"Bundle","entry":[{"resource":{
	  "resourceType":"PractitionerRole",
	  "practitioner":{"reference":"Practitioner/p-9"},
	  "code":[{"coding":[{"system":"https://blueeconomy.ng/fhir/CodeSystem/cvff-party-role","code":"pli-primary"}]}],
	  "extension":[{"url":"https://blueeconomy.ng/fhir/StructureDefinition/cvff-application-id","valueString":"app-7"}]
	}}]}`
	env, err := Parse(validEnvelopeJSON(t, bundle))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := env.Normalize("cvff")
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Roles) != 1 {
		t.Fatalf("expected one role assignment, got %+v", obs.Roles)
	}
	if obs.Roles[0].PrincipalID != "p-9" || obs.Roles[0].ApplicationID != "app-7" || obs.Roles[0].Role != "pli-primary" {
		t.Fatalf("unexpected assignment: %+v", obs.Roles[0])
	}
	if obs.Workstream != "cvff" {
		t.Fatalf("workstream = %q", obs.Workstream)
	}
}

func TestNormalizePIIAccessAndAuthFailure(t *testing.T) {
	bundle := `{"resourceType":"Bundle","entry":[
	  {"resource":{"resourceType":"Patient","id":"patient-1"}},
	  {"resource":{"resourceType":"AuditEvent","subtype":[{"code":"login-failed"}],
	    "agent":[{"who":{"identifier":{"value":"ada"}},"network":{"address":"203.0.113.9"}}]}}
	]}`
	env, err := Parse(validEnvelopeJSON(t, bundle))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := env.Normalize("ports")
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.DataAccesses) != 1 || obs.DataAccesses[0].SubjectID != "Patient/patient-1" {
		t.Fatalf("unexpected data accesses: %+v", obs.DataAccesses)
	}
	if len(obs.AuthAttempts) != 1 {
		t.Fatalf("unexpected auth attempts: %+v", obs.AuthAttempts)
	}
	attempt := obs.AuthAttempts[0]
	if attempt.Success || attempt.Source != "203.0.113.9" || attempt.Username != "ada" {
		t.Fatalf("unexpected attempt: %+v", attempt)
	}
}

func TestNormalizeRejectsNonBundle(t *testing.T) {
	env, err := Parse(validEnvelopeJSON(t, `{"resourceType":"Patient","id":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Normalize("cvff"); err == nil {
		t.Fatal("expected non-Bundle payload to be rejected")
	}
}

func TestOccurredAtRoundTrip(t *testing.T) {
	env, err := Parse(validEnvelopeJSON(t, emptyBundle))
	if err != nil {
		t.Fatal(err)
	}
	expected := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if !env.OccurredAt.Equal(expected) {
		t.Fatalf("occurredAt = %v", env.OccurredAt)
	}
	if _, err := json.Marshal(env); err != nil {
		t.Fatal(err)
	}
}
