// Package envelope defines the platform FHIR-aligned event envelope consumed by
// the detection engine and the normalization helpers that turn a raw envelope
// into detector-friendly observations.
//
// The envelope shape is versioned by envelopeVersion. The only version this
// package accepts is EnvelopeVersionV1; unknown versions fail closed.
package envelope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// EnvelopeVersionV1 is the only envelope schema version the engine accepts.
const EnvelopeVersionV1 = "blueeconomy.event.v1"

// Classification levels recognised by the platform. Alerts are always emitted
// with ClassificationConfidential.
const (
	ClassificationConfidential = "CONFIDENTIAL"
	ClassificationRestricted   = "RESTRICTED"
	ClassificationInternal     = "INTERNAL"
)

const maxEnvelopeBytes = 4 << 20

// Envelope is the platform event envelope. The FHIR bundle is kept as raw JSON
// so canonical hashing (ledger cross-check) operates on exactly the bytes the
// producer committed.
type Envelope struct {
	EnvelopeVersion string          `json:"envelopeVersion"`
	EventID         string          `json:"eventId"`
	EventType       string          `json:"eventType"`
	OccurredAt      time.Time       `json:"occurredAt"`
	Producer        string          `json:"producer"`
	CorrelationID   string          `json:"correlationId"`
	Bundle          json.RawMessage `json:"bundle"`
	Provenance      Provenance      `json:"provenance"`
	Classification  string          `json:"classification"`
}

// Provenance carries the acting principal and the ledger commitment the
// platform ledger recorded for the enclosed bundle.
type Provenance struct {
	PrincipalID      string `json:"principalId"`
	PrincipalRole    string `json:"principalRole"`
	Signature        string `json:"signature"`
	LedgerCommitHash string `json:"ledgerCommitHash"`
}

// bundleMirror is the minimal FHIR Bundle structure the engine normalizes.
// Unknown fields are preserved in Raw for hashing but not interpreted.
type bundleMirror struct {
	ResourceType string        `json:"resourceType"`
	ID           string        `json:"id"`
	Entry        []bundleEntry `json:"entry"`
}

type bundleEntry struct {
	Resource json.RawMessage `json:"resource"`
}

// codingMirror mirrors the FHIR Coding fields used by platform code systems.
type codingMirror struct {
	System string `json:"system"`
	Code   string `json:"code"`
}

// Platform code-system URLs. These are governance-owned constants, not
// configuration, because detectors depend on their semantics.
const (
	CodeSystemCVFFPartyRole = "https://blueeconomy.ng/fhir/CodeSystem/cvff-party-role"
	CodeSystemCVFFObject    = "https://blueeconomy.ng/fhir/CodeSystem/cvff-object"
	ExtCVFFApplicationID    = "https://blueeconomy.ng/fhir/StructureDefinition/cvff-application-id"
)

// CVFF separation-of-duties party roles. A single principal holding any two
// distinct roles from this set on one credit application is a violation.
const (
	RoleNIMASAApprover       = "nimasa-approver"
	RolePLIPrimary           = "pli-primary"
	RolePLISecondary         = "pli-secondary"
	RolePLITertiary          = "pli-tertiary"
	RoleReceivingBankOfficer = "receiving-bank-officer"
	RoleBeneficiary          = "beneficiary"
)

// CriticalCVFFRoles returns the governance-defined separation-of-duties set.
func CriticalCVFFRoles() []string {
	return []string{
		RoleNIMASAApprover,
		RolePLIPrimary,
		RolePLISecondary,
		RolePLITertiary,
		RoleReceivingBankOfficer,
		RoleBeneficiary,
	}
}

// Parse decodes and validates one raw envelope. It never repairs or defaults
// missing mandatory fields; malformed input is rejected.
func Parse(raw []byte) (Envelope, error) {
	if len(raw) == 0 {
		return Envelope{}, errors.New("empty event payload")
	}
	if len(raw) > maxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("event payload exceeds %d bytes", maxEnvelopeBytes)
	}
	var env Envelope
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("decode event envelope: %w", err)
	}
	if err := env.Validate(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// Validate enforces the mandatory envelope contract.
func (e Envelope) Validate() error {
	if e.EnvelopeVersion != EnvelopeVersionV1 {
		return fmt.Errorf("unsupported envelopeVersion %q", e.EnvelopeVersion)
	}
	if strings.TrimSpace(e.EventID) == "" {
		return errors.New("eventId is required")
	}
	if strings.TrimSpace(e.EventType) == "" {
		return errors.New("eventType is required")
	}
	if e.OccurredAt.IsZero() {
		return errors.New("occurredAt is required")
	}
	if strings.TrimSpace(e.Producer) == "" {
		return errors.New("producer is required")
	}
	if strings.TrimSpace(e.CorrelationID) == "" {
		return errors.New("correlationId is required")
	}
	if len(e.Bundle) == 0 {
		return errors.New("bundle is required")
	}
	if strings.TrimSpace(e.Provenance.PrincipalID) == "" {
		return errors.New("provenance.principalId is required")
	}
	switch e.Classification {
	case ClassificationConfidential, ClassificationRestricted, ClassificationInternal:
	default:
		return fmt.Errorf("unsupported classification %q", e.Classification)
	}
	return nil
}

// CanonicalBundle returns the deterministic JSON serialization of the FHIR
// bundle: the exact bytes the platform ledger commits to. Map keys are sorted
// by encoding/json, so equal bundles hash equally regardless of field order.
func (e Envelope) CanonicalBundle() ([]byte, error) {
	var value any
	if err := json.Unmarshal(e.Bundle, &value); err != nil {
		return nil, fmt.Errorf("decode fhir bundle: %w", err)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("canonicalize fhir bundle: %w", err)
	}
	return canonical, nil
}

// BundleHash returns the lower-case hex SHA-256 of the canonical bundle. The
// platform ledger records this value as provenance.ledgerCommitHash.
func (e Envelope) BundleHash() (string, error) {
	canonical, err := e.CanonicalBundle()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), nil
}

// bundleEntries parses the bundle entry resources.
func (e Envelope) bundleEntries() ([]json.RawMessage, error) {
	var mirror bundleMirror
	if err := json.Unmarshal(e.Bundle, &mirror); err != nil {
		return nil, fmt.Errorf("decode fhir bundle: %w", err)
	}
	if !strings.EqualFold(mirror.ResourceType, "Bundle") {
		return nil, fmt.Errorf("fhir resourceType %q is not Bundle", mirror.ResourceType)
	}
	resources := make([]json.RawMessage, 0, len(mirror.Entry))
	for _, entry := range mirror.Entry {
		if len(entry.Resource) > 0 {
			resources = append(resources, entry.Resource)
		}
	}
	return resources, nil
}
