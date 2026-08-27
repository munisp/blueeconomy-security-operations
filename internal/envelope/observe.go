package envelope

import (
	"encoding/json"
	"strings"
	"time"
)

// Platform event types the detection rules key on. Producers outside this
// catalogue are still parsed, but no rule will fire on them.
const (
	EventCVFFRoleAssigned    = "cvff.party.role_assigned"
	EventPIIResourceRead     = "data.pii.read"
	EventAuthLoginFailed     = "auth.login.failed"
	EventLedgerCommitted     = "ledger.entry.committed"
	EventCVFFLedgerCommitted = "cvff.ledger.committed"
)

// RoleAssignment is one CVFF party role held by a principal on one credit
// application.
type RoleAssignment struct {
	ApplicationID string
	PrincipalID   string
	Role          string
}

// DataAccess is one read of one distinct data subject's resource by a
// principal.
type DataAccess struct {
	PrincipalID string
	SubjectID   string
}

// AuthAttempt is one authentication outcome attributed to a network source.
type AuthAttempt struct {
	Source   string
	Username string
	Success  bool
}

// Observation is the normalized detector view of one envelope.
type Observation struct {
	EventID       string
	EventType     string
	Producer      string
	CorrelationID string
	Workstream    string
	PrincipalID   string
	PrincipalRole string
	At            time.Time
	Roles         []RoleAssignment
	DataAccesses  []DataAccess
	AuthAttempts  []AuthAttempt
}

// practitionerRoleMirror mirrors the FHIR PractitionerRole fields the engine
// uses to detect CVFF separation-of-duties violations.
type practitionerRoleMirror struct {
	ResourceType string `json:"resourceType"`
	Practitioner struct {
		Reference string `json:"reference"`
	} `json:"practitioner"`
	Code []struct {
		Coding []codingMirror `json:"coding"`
	} `json:"code"`
	Extension []struct {
		URL         string `json:"url"`
		ValueString string `json:"valueString"`
	} `json:"extension"`
}

// auditEventMirror mirrors the FHIR AuditEvent fields used for authentication
// telemetry.
type auditEventMirror struct {
	ResourceType string `json:"resourceType"`
	Subtype      []struct {
		Code string `json:"code"`
	} `json:"subtype"`
	Agent []struct {
		Who struct {
			Reference  string `json:"reference"`
			Identifier struct {
				Value string `json:"value"`
			} `json:"identifier"`
		} `json:"who"`
		Network struct {
			Address string `json:"address"`
		} `json:"network"`
	} `json:"agent"`
}

// typedResource exposes resourceType and id shared by every FHIR resource.
type typedResource struct {
	ResourceType string `json:"resourceType"`
	ID           string `json:"id"`
}

// Normalize converts a validated envelope into detector observations.
// workstream is supplied by the transport layer (Kafka topic prefix), never by
// the producer payload.
func (e Envelope) Normalize(workstream string) (Observation, error) {
	obs := Observation{
		EventID:       e.EventID,
		EventType:     e.EventType,
		Producer:      e.Producer,
		CorrelationID: e.CorrelationID,
		Workstream:    workstream,
		PrincipalID:   e.Provenance.PrincipalID,
		PrincipalRole: e.Provenance.PrincipalRole,
		At:            e.OccurredAt,
	}
	resources, err := e.bundleEntries()
	if err != nil {
		return Observation{}, err
	}
	for _, raw := range resources {
		var typed typedResource
		if err := json.Unmarshal(raw, &typed); err != nil {
			return Observation{}, err
		}
		switch typed.ResourceType {
		case "PractitionerRole":
			assignment, ok, err := normalizePractitionerRole(raw, e.Provenance.PrincipalID)
			if err != nil {
				return Observation{}, err
			}
			if ok {
				obs.Roles = append(obs.Roles, assignment)
			}
		case "AuditEvent":
			attempts, err := normalizeAuditEvent(raw)
			if err != nil {
				return Observation{}, err
			}
			obs.AuthAttempts = append(obs.AuthAttempts, attempts...)
		case "Patient", "Person", "RelatedPerson":
			if strings.TrimSpace(typed.ID) != "" {
				obs.DataAccesses = append(obs.DataAccesses, DataAccess{
					PrincipalID: e.Provenance.PrincipalID,
					SubjectID:   typed.ResourceType + "/" + typed.ID,
				})
			}
		}
	}
	return obs, nil
}

func normalizePractitionerRole(raw []byte, provenancePrincipal string) (RoleAssignment, bool, error) {
	var mirror practitionerRoleMirror
	if err := json.Unmarshal(raw, &mirror); err != nil {
		return RoleAssignment{}, false, err
	}
	assignment := RoleAssignment{PrincipalID: referenceID(mirror.Practitioner.Reference)}
	if assignment.PrincipalID == "" {
		assignment.PrincipalID = provenancePrincipal
	}
	for _, extension := range mirror.Extension {
		if extension.URL == ExtCVFFApplicationID {
			assignment.ApplicationID = strings.TrimSpace(extension.ValueString)
		}
	}
	for _, codeable := range mirror.Code {
		for _, coding := range codeable.Coding {
			if coding.System == CodeSystemCVFFPartyRole {
				assignment.Role = strings.TrimSpace(coding.Code)
			}
		}
	}
	if assignment.ApplicationID == "" || assignment.PrincipalID == "" || assignment.Role == "" {
		// Not a CVFF party-role assignment; ignore rather than fail the event.
		return RoleAssignment{}, false, nil
	}
	return assignment, true, nil
}

func normalizeAuditEvent(raw []byte) ([]AuthAttempt, error) {
	var mirror auditEventMirror
	if err := json.Unmarshal(raw, &mirror); err != nil {
		return nil, err
	}
	success := true
	for _, subtype := range mirror.Subtype {
		switch subtype.Code {
		case "login-failed", "login_failure", "authentication-failure":
			success = false
		}
	}
	attempts := make([]AuthAttempt, 0, len(mirror.Agent))
	for _, agent := range mirror.Agent {
		username := agent.Who.Identifier.Value
		if username == "" {
			username = referenceID(agent.Who.Reference)
		}
		attempts = append(attempts, AuthAttempt{
			Source:   strings.TrimSpace(agent.Network.Address),
			Username: strings.TrimSpace(username),
			Success:  success,
		})
	}
	return attempts, nil
}

// referenceID extracts the identifier portion of a FHIR reference
// ("Practitioner/p-123" -> "p-123").
func referenceID(reference string) string {
	reference = strings.TrimSpace(reference)
	if index := strings.LastIndex(reference, "/"); index >= 0 {
		return reference[index+1:]
	}
	return reference
}
