// Package wazuhxml emits syntactically valid Wazuh ruleset XML: the platform
// envelope decoder, the rules surfacing the five detection-engine detectors,
// and indicator rules generated from approved OpenCTI intelligence. All
// output is built with encoding/xml so generated content is well-formed by
// construction.
package wazuhxml

import (
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
)

// Rule ID ranges. Platform detector rules are fixed; generated indicator
// rules live in IndicatorIDBase..IndicatorIDBase+IndicatorIDRange-1 and never
// collide with the fixed set.
const (
	DetectorIDBase   = 100100
	IndicatorIDBase  = 101000
	IndicatorIDRange = 89000
)

type xmlGroup struct {
	XMLName  xml.Name     `xml:"group"`
	Name     string       `xml:"name,attr"`
	Decoders []xmlDecoder `xml:"decoder"`
	Rules    []xmlRule    `xml:"rule"`
}

type xmlDecoder struct {
	Name     string `xml:"name,attr"`
	Parent   string `xml:"parent,omitempty"`
	Prematch string `xml:"prematch,omitempty"`
}

type xmlRule struct {
	ID          int       `xml:"id,attr"`
	Level       int       `xml:"level,attr"`
	DecodedAs   string    `xml:"decoded_as,omitempty"`
	IfSID       int       `xml:"if_sid,omitempty"`
	Field       *xmlField `xml:"field,omitempty"`
	Match       *xmlMatch `xml:"match,omitempty"`
	Description string    `xml:"description"`
	Group       string    `xml:"group"`
}

type xmlField struct {
	Name  string `xml:"name,attr"`
	Type  string `xml:"type,attr,omitempty"`
	Value string `xml:",chardata"`
}

type xmlMatch struct {
	Type  string `xml:"type,attr,omitempty"`
	Value string `xml:",chardata"`
}

// RuleSpec is the transport-independent description of one Wazuh rule.
type RuleSpec struct {
	ID          int
	Level       int
	Description string
	// EventType, when set, matches the platform envelope eventType field.
	EventType string
	// RuleName, when set, matches the detection rule code inside an alert
	// envelope (field rule of the decoded Flag bundle).
	RuleName string
	// RawMatch, when set, is a pcre2 match applied to the full log line
	// (used for indicator values observed in raw workstream events).
	RawMatch string
	Groups   []string
}

// DetectorRuleSpecs returns the five rules surfacing detection-engine alerts.
// Wazuh does not re-detect; it surfaces, routes and escalates the alerts the
// engine publishes to security.alerts.v1, plus raw-signal rules that let
// Wazuh agents flag the same signals locally on endpoints.
func DetectorRuleSpecs(severities map[string]int) []RuleSpec {
	level := func(name string, fallback int) int {
		if value, ok := severities[name]; ok {
			return value
		}
		return fallback
	}
	return []RuleSpec{
		{
			ID: DetectorIDBase + 1, Level: level("role-mix-4party", 12),
			Description: "CVFF separation-of-duties violation: principal holds two or more critical party roles on one credit application",
			RuleName:    "role-mix-4party",
			Groups:      []string{"blueeconomy", "cvff", "separation_of_duties"},
		},
		{
			ID: DetectorIDBase + 2, Level: level("bulk-pii-access", 10),
			Description: "Bulk PII access: principal exceeded the distinct data-subject read threshold inside the detection window",
			RuleName:    "bulk-pii-access",
			Groups:      []string{"blueeconomy", "privacy", "bulk_pii"},
		},
		{
			ID: DetectorIDBase + 3, Level: level("credential-stuffing-signal", 9),
			Description: "Credential stuffing signal: authentication failure burst across distinct usernames from one source",
			RuleName:    "credential-stuffing-signal",
			Groups:      []string{"blueeconomy", "authentication", "credential_stuffing"},
		},
		{
			ID: DetectorIDBase + 4, Level: level("ledger-envelope-hash-mismatch", 12),
			Description: "Ledger cross-check failure: envelope ledgerCommitHash does not match the recomputed bundle hash",
			RuleName:    "ledger-envelope-hash-mismatch",
			Groups:      []string{"blueeconomy", "integrity", "ledger"},
		},
		{
			ID: DetectorIDBase + 5, Level: level("cross-workstream-correlation", 13),
			Description: "Cross-workstream escalation: indicator flagged on multiple workstreams inside the correlation window",
			RuleName:    "cross-workstream-correlation",
			Groups:      []string{"blueeconomy", "correlation", "escalation"},
		},
	}
}

// EnvelopeDecoder returns the decoder for the platform event envelope, which
// parents the built-in JSON decoder and anchors on the envelope version.
func EnvelopeDecoder() xmlDecoder {
	return xmlDecoder{
		Name:     "blueeconomy-envelope",
		Parent:   "json",
		Prematch: `"envelopeVersion"`,
	}
}

// Marshal renders one ruleset group as well-formed XML with a deterministic
// version header.
func Marshal(groupName string, specs []RuleSpec, headerComment string) ([]byte, error) {
	if strings.TrimSpace(groupName) == "" {
		return nil, fmt.Errorf("ruleset group name is required")
	}
	seenIDs := make(map[int]struct{}, len(specs))
	group := xmlGroup{Name: groupName, Decoders: []xmlDecoder{EnvelopeDecoder()}}
	for _, spec := range specs {
		rule, err := buildRule(spec)
		if err != nil {
			return nil, err
		}
		if _, exists := seenIDs[rule.ID]; exists {
			return nil, fmt.Errorf("duplicate wazuh rule id %d", rule.ID)
		}
		seenIDs[rule.ID] = struct{}{}
		group.Rules = append(group.Rules, rule)
	}
	sort.Slice(group.Rules, func(i, j int) bool { return group.Rules[i].ID < group.Rules[j].ID })
	body, err := xml.MarshalIndent(group, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("render wazuh ruleset: %w", err)
	}
	var out strings.Builder
	out.WriteString("<!-- " + strings.ReplaceAll(headerComment, "--", "-") + " -->\n")
	out.Write(body)
	out.WriteString("\n")
	return []byte(out.String()), nil
}

func buildRule(spec RuleSpec) (xmlRule, error) {
	if spec.ID < 100000 || spec.ID > 999999 {
		return xmlRule{}, fmt.Errorf("rule id %d is outside the local ruleset range", spec.ID)
	}
	if spec.Level < 1 || spec.Level > 15 {
		return xmlRule{}, fmt.Errorf("rule id %d level %d is outside 1..15", spec.ID, spec.Level)
	}
	if strings.TrimSpace(spec.Description) == "" {
		return xmlRule{}, fmt.Errorf("rule id %d requires a description", spec.ID)
	}
	rule := xmlRule{
		ID:          spec.ID,
		Level:       spec.Level,
		DecodedAs:   "blueeconomy-envelope",
		Description: spec.Description,
		Group:       strings.Join(spec.Groups, ",") + ",",
	}
	switch {
	case spec.RuleName != "":
		rule.Field = &xmlField{Name: "code.text", Value: "^" + QuoteRegex(spec.RuleName) + "$"}
	case spec.EventType != "":
		rule.Field = &xmlField{Name: "eventType", Value: "^" + QuoteRegex(spec.EventType) + "$"}
	case spec.RawMatch != "":
		rule.Match = &xmlMatch{Type: "pcre2", Value: spec.RawMatch}
		rule.DecodedAs = ""
	default:
		return xmlRule{}, fmt.Errorf("rule id %d has no match condition", spec.ID)
	}
	return rule, nil
}

// QuoteRegex escapes a literal value for embedding in a pcre2 pattern.
func QuoteRegex(value string) string {
	var escaped strings.Builder
	for _, r := range value {
		if strings.ContainsRune(`\.^$|?*+()[]{}-`, r) {
			escaped.WriteByte('\\')
		}
		escaped.WriteRune(r)
	}
	return escaped.String()
}

// IndicatorRuleID deterministically assigns a collision-free rule id in the
// indicator range for one stable indicator identifier.
func IndicatorRuleID(stableID string, used map[int]struct{}) int {
	offset := int(crc32.ChecksumIEEE([]byte(stableID))) % IndicatorIDRange
	candidate := IndicatorIDBase + offset
	for {
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
		candidate++
		if candidate >= IndicatorIDBase+IndicatorIDRange {
			candidate = IndicatorIDBase
		}
	}
}
