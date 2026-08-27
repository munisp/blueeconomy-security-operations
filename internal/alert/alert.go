// Package alert builds platform-envelope security alerts from rule findings.
// Alerts are republished to the security.alerts.v1 Kafka topic with
// classification CONFIDENTIAL.
package alert

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/envelope"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
)

// Topic is the platform alert egress topic.
const Topic = "security.alerts.v1"

// AlertEventType is the eventType used for detection alerts.
const AlertEventType = "security.detection.alert"

// Producer identifies the detection engine as alert producer.
const Producer = "blueeconomy-detection-engine"

// FindingBundle is the FHIR-aligned payload embedded in an alert envelope: a
// Bundle of one Flag resource (FHIR R5 Flag signals alerts/warnings).
type findingBundle struct {
	ResourceType string `json:"resourceType"`
	ID           string `json:"id"`
	Entry        []struct {
		Resource flagResource `json:"resource"`
	} `json:"entry"`
}

type flagResource struct {
	ResourceType string `json:"resourceType"` // Flag
	ID           string `json:"id"`
	Status       string `json:"status"`
	Code         struct {
		Coding []struct {
			System string `json:"system"`
			Code   string `json:"code"`
		} `json:"coding"`
		Text string `json:"text"`
	} `json:"code"`
	Detail string `json:"detail"`
}

// Build creates the signed-out envelope for one finding. The alert provenance
// records the engine as principal and carries the hash of the alert bundle so
// downstream ledger commitments work identically to source events.
func Build(finding rules.Finding, source envelope.Envelope, at time.Time) (envelope.Envelope, error) {
	bundleID := randomID("bundle")
	flagID := randomID("flag")
	var bundle findingBundle
	bundle.ResourceType = "Bundle"
	bundle.ID = bundleID
	bundle.Entry = make([]struct {
		Resource flagResource `json:"resource"`
	}, 1)
	resource := &bundle.Entry[0].Resource
	resource.ResourceType = "Flag"
	resource.ID = flagID
	resource.Status = "active"
	resource.Code.Text = finding.Rule
	resource.Code.Coding = make([]struct {
		System string `json:"system"`
		Code   string `json:"code"`
	}, 1)
	resource.Code.Coding[0].System = "https://blueeconomy.ng/fhir/CodeSystem/security-detection-rule"
	resource.Code.Coding[0].Code = finding.Rule
	resource.Detail = finding.Detail

	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		return envelope.Envelope{}, fmt.Errorf("encode alert bundle: %w", err)
	}

	alert := envelope.Envelope{
		EnvelopeVersion: envelope.EnvelopeVersionV1,
		EventID:         randomID("alert"),
		EventType:       AlertEventType,
		OccurredAt:      at.UTC(),
		Producer:        Producer,
		CorrelationID:   source.CorrelationID,
		Bundle:          bundleJSON,
		Provenance: envelope.Provenance{
			PrincipalID:   Producer,
			PrincipalRole: "detection-engine",
			Signature:     "", // signed by the platform ledger writer downstream
		},
		Classification: envelope.ClassificationConfidential,
	}
	hash, err := alert.BundleHash()
	if err != nil {
		return envelope.Envelope{}, fmt.Errorf("hash alert bundle: %w", err)
	}
	alert.Provenance.LedgerCommitHash = hash
	return alert, nil
}

// Encode serializes an alert envelope for Kafka publication.
func Encode(alert envelope.Envelope) ([]byte, error) {
	content, err := json.Marshal(alert)
	if err != nil {
		return nil, fmt.Errorf("encode alert envelope: %w", err)
	}
	return content, nil
}

func randomID(prefix string) string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		panic(fmt.Sprintf("secure random unavailable: %v", err))
	}
	return prefix + "-" + hex.EncodeToString(buffer)
}
