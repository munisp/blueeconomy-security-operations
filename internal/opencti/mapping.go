package opencti

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/wazuhxml"
)

// stixPattern extracts a single observable from a STIX pattern such as
// [ipv4-addr:value = '198.51.100.7']. Compound patterns are rejected: the
// bridge maps one indicator to one deterministic match expression.
var stixPattern = regexp.MustCompile(`^\[\s*([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+)\s*=\s*'([^']+)'\s*\]$`)

// Observable is one mapped indicator value.
type Observable struct {
	Type  string // ipv4-addr, domain-name, url, file:hashes.*
	Value string
}

// ParseObservable extracts the observable from a STIX pattern.
func ParseObservable(pattern string) (Observable, error) {
	match := stixPattern.FindStringSubmatch(strings.TrimSpace(pattern))
	if match == nil {
		return Observable{}, fmt.Errorf("unsupported stix pattern %q", pattern)
	}
	observable := Observable{Type: match[1], Value: match[2]}
	switch observable.Type {
	case "ipv4-addr:value", "ipv6-addr:value", "domain-name:value", "url:value":
	case "file:hashes.MD5", "file:hashes.SHA-1", "file:hashes.SHA-256":
	default:
		return Observable{}, fmt.Errorf("observable type %q is not in the approved mapping set", observable.Type)
	}
	if strings.TrimSpace(observable.Value) == "" {
		return Observable{}, fmt.Errorf("observable value in pattern %q is empty", pattern)
	}
	return observable, nil
}

// MapResult pairs one indicator with its generated rule spec.
type MapResult struct {
	Indicator  Indicator
	Observable Observable
	Spec       wazuhxml.RuleSpec
}

// Skipped records why one indicator produced no enforcement content.
type Skipped struct {
	IndicatorID string
	Reason      string
}

// MapIndicators converts indicators to deterministic Wazuh rule specs.
// Expired indicators (valid_until in the past) are skipped per the repository
// intelligence-action policy; unmappable patterns are skipped with a reason.
// Output ordering is stable: sorted by indicator standard_id.
func MapIndicators(indicators []Indicator, now time.Time) ([]MapResult, []Skipped) {
	sorted := append([]Indicator(nil), indicators...)
	sortIndicators(sorted)

	usedIDs := map[int]struct{}{}
	for id := wazuhxml.DetectorIDBase; id < wazuhxml.DetectorIDBase+100; id++ {
		usedIDs[id] = struct{}{}
	}
	var results []MapResult
	var skipped []Skipped
	for _, indicator := range sorted {
		stableID := indicator.StandardID
		if stableID == "" {
			stableID = indicator.ID
		}
		if stableID == "" {
			skipped = append(skipped, Skipped{IndicatorID: indicator.ID, Reason: "indicator has no identifier"})
			continue
		}
		if !indicator.ValidUntil.IsZero() && indicator.ValidUntil.Before(now) {
			skipped = append(skipped, Skipped{IndicatorID: stableID, Reason: "indicator validity expired; expired intelligence is never mapped to enforcement content"})
			continue
		}
		if !strings.EqualFold(indicator.PatternType, "stix") {
			skipped = append(skipped, Skipped{IndicatorID: stableID, Reason: fmt.Sprintf("pattern_type %q is not supported", indicator.PatternType)})
			continue
		}
		observable, err := ParseObservable(indicator.Pattern)
		if err != nil {
			skipped = append(skipped, Skipped{IndicatorID: stableID, Reason: err.Error()})
			continue
		}
		results = append(results, MapResult{
			Indicator:  indicator,
			Observable: observable,
			Spec: wazuhxml.RuleSpec{
				ID:          wazuhxml.IndicatorRuleID(stableID, usedIDs),
				Level:       levelForConfidence(indicator.Confidence),
				Description: fmt.Sprintf("OpenCTI indicator %q (%s) observed in platform telemetry: %s = %s", indicator.Name, stableID, observable.Type, observable.Value),
				RawMatch:    wazuhxml.QuoteRegex(observable.Value),
				Groups:      []string{"blueeconomy", "opencti", "threat_intel"},
			},
		})
	}
	return results, skipped
}

// levelForConfidence maps OpenCTI confidence to a Wazuh alert level. An
// enrichment match is a triage signal, not proof of compromise, so levels
// stay below the detection-engine detector levels.
func levelForConfidence(confidence int) int {
	switch {
	case confidence >= 80:
		return 8
	case confidence >= 50:
		return 6
	default:
		return 4
	}
}

func sortIndicators(indicators []Indicator) {
	for i := 1; i < len(indicators); i++ {
		for j := i; j > 0 && indicatorLess(indicators[j], indicators[j-1]); j-- {
			indicators[j], indicators[j-1] = indicators[j-1], indicators[j]
		}
	}
}

func indicatorLess(a, b Indicator) bool {
	if a.StandardID != b.StandardID {
		return a.StandardID < b.StandardID
	}
	return a.ID < b.ID
}
