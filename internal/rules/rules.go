// Package rules implements the detection rule DSL and the evaluator for the
// platform's initial detector set. Rules are declared in a governance-reviewed
// YAML document; behaviour parameters (thresholds, windows, severities) live
// in data while detection semantics live in reviewed Go code.
package rules

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Severity levels, low to high.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Detector types implemented by this package.
const (
	TypeCVFFRoleMix        = "cvff-role-mix"
	TypeBulkPIIAccess      = "bulk-pii-access"
	TypeCredentialStuffing = "credential-stuffing"
	TypeLedgerHashMismatch = "ledger-hash-mismatch"
	TypeCrossWorkstream    = "cross-workstream-correlation"
	TypeFerryFraudBurst    = "ferry-fraud-burst"
	TypeColdChainBreachSLA = "coldchain-breach-sla"
)

// Document is the detection rule DSL root.
type Document struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

// Rule is one declarative detection rule.
type Rule struct {
	Name      string         `yaml:"name"`
	Type      string         `yaml:"type"`
	Enabled   bool           `yaml:"enabled"`
	Severity  string         `yaml:"severity"`
	Window    time.Duration  `yaml:"-"`
	WindowRaw string         `yaml:"window"`
	Params    map[string]any `yaml:"params"`
}

// Load reads and validates a rule document. Unknown types, malformed windows
// and missing thresholds fail closed at load time.
func Load(path string) (Document, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return Document{}, fmt.Errorf("read detection rule document: %w", err)
	}
	var document Document
	if err := yaml.Unmarshal(content, &document); err != nil {
		return Document{}, fmt.Errorf("parse detection rule document: %w", err)
	}
	if err := document.Validate(); err != nil {
		return Document{}, err
	}
	return document, nil
}

// Validate enforces the DSL contract.
func (d Document) Validate() error {
	if d.Version != 1 {
		return fmt.Errorf("unsupported rule document version %d", d.Version)
	}
	if len(d.Rules) == 0 {
		return errors.New("rule document must define at least one rule")
	}
	seen := make(map[string]struct{}, len(d.Rules))
	for index := range d.Rules {
		rule := &d.Rules[index]
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("rule %d (%q): %w", index, rule.Name, err)
		}
		if _, exists := seen[rule.Name]; exists {
			return fmt.Errorf("rule %q is defined more than once", rule.Name)
		}
		seen[rule.Name] = struct{}{}
	}
	return nil
}

// Validate checks one rule and parses its window.
func (r *Rule) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name is required")
	}
	switch r.Severity {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
	default:
		return fmt.Errorf("severity %q is not a recognised level", r.Severity)
	}
	switch r.Type {
	case TypeCVFFRoleMix, TypeCrossWorkstream:
		// Window required below.
	case TypeBulkPIIAccess, TypeCredentialStuffing, TypeLedgerHashMismatch,
		TypeFerryFraudBurst, TypeColdChainBreachSLA:
	default:
		return fmt.Errorf("type %q is not an implemented detector", r.Type)
	}
	if strings.TrimSpace(r.WindowRaw) == "" {
		return errors.New("window is required (use a Go duration such as 5m or 720h)")
	}
	window, err := time.ParseDuration(r.WindowRaw)
	if err != nil || window <= 0 {
		return fmt.Errorf("window %q is not a positive duration", r.WindowRaw)
	}
	r.Window = window
	return nil
}

// IntParam returns a mandatory positive integer parameter.
func (r Rule) IntParam(name string) (int, error) {
	raw, exists := r.Params[name]
	if !exists {
		return 0, fmt.Errorf("rule %q requires params.%s", r.Name, name)
	}
	value, ok := raw.(int)
	if !ok || value < 1 {
		return 0, fmt.Errorf("rule %q params.%s must be a positive integer", r.Name, name)
	}
	return value, nil
}

// StringParams returns a mandatory non-empty string list parameter.
func (r Rule) StringParams(name string) ([]string, error) {
	raw, exists := r.Params[name]
	if !exists {
		return nil, fmt.Errorf("rule %q requires params.%s", r.Name, name)
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("rule %q params.%s must be a non-empty list", r.Name, name)
	}
	values := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := item.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil, fmt.Errorf("rule %q params.%s must contain only non-empty strings", r.Name, name)
		}
		values = append(values, text)
	}
	sort.Strings(values)
	return values, nil
}

// EnabledRules returns the enabled rules in document order.
func (d Document) EnabledRules() []Rule {
	var enabled []Rule
	for _, rule := range d.Rules {
		if rule.Enabled {
			enabled = append(enabled, rule)
		}
	}
	return enabled
}
