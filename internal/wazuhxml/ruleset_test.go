package wazuhxml

import (
	"bytes"
	"encoding/xml"
	"regexp"
	"testing"
)

// parseable validates that generated output is well-formed XML when wrapped
// in a synthetic root (Wazuh ruleset files are loaded as <group> fragments).
func parseable(t *testing.T, content []byte) xmlGroup {
	t.Helper()
	decoder := xml.NewDecoder(bytes.NewReader(content))
	var group xmlGroup
	for {
		token, err := decoder.Token()
		if err != nil {
			t.Fatalf("generated XML is not well-formed: %v\n%s", err, content)
		}
		if token == nil {
			break
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "group" {
			if err := decoder.DecodeElement(&group, &start); err != nil {
				t.Fatalf("decode group: %v", err)
			}
			return group
		}
	}
	t.Fatal("no <group> element found")
	return xmlGroup{}
}

func TestDetectorRulesetIsValidXML(t *testing.T) {
	content, err := Marshal("blueeconomy", DetectorRuleSpecs(nil), "rulesetVersion: test")
	if err != nil {
		t.Fatal(err)
	}
	group := parseable(t, content)
	if group.Name != "blueeconomy" {
		t.Fatalf("group name = %q", group.Name)
	}
	if len(group.Decoders) != 1 || group.Decoders[0].Parent != "json" {
		t.Fatalf("expected envelope decoder parented to json: %+v", group.Decoders)
	}
	if len(group.Rules) != 5 {
		t.Fatalf("expected 5 detector rules, got %d", len(group.Rules))
	}
	ids := make(map[int]struct{})
	for _, rule := range group.Rules {
		if rule.ID < 100000 || rule.Level < 1 || rule.Level > 15 {
			t.Fatalf("rule %+v has invalid id/level", rule)
		}
		if rule.Description == "" || rule.Field == nil {
			t.Fatalf("rule %+v must have description and field match", rule)
		}
		if _, exists := ids[rule.ID]; exists {
			t.Fatalf("duplicate rule id %d", rule.ID)
		}
		ids[rule.ID] = struct{}{}
	}
	found := false
	for _, rule := range group.Rules {
		if rule.Field != nil && rule.Field.Value == `^role\-mix\-4party$` {
			found = true
		}
	}
	if !found {
		t.Fatal("ruleset must contain the role-mix detector rule")
	}
}

func TestMarshalIsDeterministic(t *testing.T) {
	specs := DetectorRuleSpecs(nil)
	first, err := Marshal("blueeconomy", specs, "v1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Marshal("blueeconomy", specs, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("ruleset generation must be deterministic")
	}
}

func TestMarshalRejectsInvalidSpecs(t *testing.T) {
	if _, err := Marshal("", DetectorRuleSpecs(nil), "v1"); err == nil {
		t.Fatal("expected empty group name to be rejected")
	}
	invalid := []RuleSpec{{ID: 5, Level: 10, Description: "x", RuleName: "y"}}
	if _, err := Marshal("g", invalid, "v1"); err == nil {
		t.Fatal("expected out-of-range id to be rejected")
	}
	invalid = []RuleSpec{{ID: 100500, Level: 16, Description: "x", RuleName: "y"}}
	if _, err := Marshal("g", invalid, "v1"); err == nil {
		t.Fatal("expected out-of-range level to be rejected")
	}
	invalid = []RuleSpec{{ID: 100500, Level: 10, Description: "x"}}
	if _, err := Marshal("g", invalid, "v1"); err == nil {
		t.Fatal("expected rule without match condition to be rejected")
	}
	dup := []RuleSpec{
		{ID: 100500, Level: 10, Description: "a", RuleName: "x"},
		{ID: 100500, Level: 10, Description: "b", RuleName: "y"},
	}
	if _, err := Marshal("g", dup, "v1"); err == nil {
		t.Fatal("expected duplicate ids to be rejected")
	}
}

func TestIndicatorRuleIDDeterministicAndCollisionFree(t *testing.T) {
	used := map[int]struct{}{}
	first := IndicatorRuleID("indicator--a", used)
	second := IndicatorRuleID("indicator--a", map[int]struct{}{})
	if first != second {
		t.Fatal("indicator rule id must be deterministic for the same stable id")
	}
	collision := IndicatorRuleID("indicator--a", used)
	if collision == first {
		t.Fatal("collision must be resolved to a fresh id")
	}
	if first < IndicatorIDBase || first >= IndicatorIDBase+IndicatorIDRange {
		t.Fatalf("id %d outside indicator range", first)
	}
}

func TestQuoteRegexEscapesMetacharacters(t *testing.T) {
	literal := "198.51.100.7/path?(x)"
	quoted := QuoteRegex(literal)
	matched, err := regexp.MatchString(quoted, "prefix "+literal+" suffix")
	if err != nil {
		t.Fatalf("quoted pattern must compile: %v", err)
	}
	if !matched {
		t.Fatalf("quoted pattern %q must match the literal", quoted)
	}
	if matched, _ := regexp.MatchString(quoted, "198x51x100x7"); matched {
		t.Fatal("quoted pattern must not act as a regex over metacharacters")
	}
}

func TestXMLInjectionIsEscaped(t *testing.T) {
	specs := []RuleSpec{{
		ID: 100900, Level: 5, Description: "evil </rule><rule id=\"1\" level=\"15\">",
		RuleName: `a"><b`,
	}}
	content, err := Marshal("g", specs, "v1")
	if err != nil {
		t.Fatal(err)
	}
	group := parseable(t, content)
	if len(group.Rules) != 1 {
		t.Fatalf("injection must not create extra elements: %+v", group.Rules)
	}
}
