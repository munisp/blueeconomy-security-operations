package opencti

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/wazuhxml"
)

// Output file names written into the bridge output directory.
const (
	WazuhFileName    = "blueeconomy-opencti-indicators.xml"
	OpenAppSecName   = "blueeconomy-opencti-openappsec.json"
	DegradedFileName = "bridge-degraded-alert.json"
)

var versionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// GenerateConfig controls one bridge run.
type GenerateConfig struct {
	// RulesetVersion labels the generated content. It is supplied by the
	// deployment pipeline (e.g. the change-record identifier), never invented.
	RulesetVersion string
	OutputDir      string
	Now            time.Time
}

// GenerateResult describes one run for logging and tests.
type GenerateResult struct {
	Mapped         int       `json:"mapped"`
	Skipped        int       `json:"skipped"`
	SkippedReasons []Skipped `json:"skipped_reasons,omitempty"`
	WazuhPath      string    `json:"wazuh_path"`
	OpenAppSecPath string    `json:"openappsec_path"`
}

// Generate fetches indicators, maps them and writes both output artifacts
// atomically. Output is deterministic: identical indicator input and ruleset
// version produce byte-identical files.
func Generate(ctx context.Context, client *Client, config GenerateConfig) (GenerateResult, error) {
	if !versionPattern.MatchString(config.RulesetVersion) {
		return GenerateResult{}, errors.New("ruleset version is required and must be a safe label supplied by the deployment pipeline")
	}
	if strings.TrimSpace(config.OutputDir) == "" {
		return GenerateResult{}, errors.New("output directory is required")
	}
	now := config.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	indicators, err := client.FetchIndicators(ctx)
	if err != nil {
		return GenerateResult{}, err
	}
	results, skipped := MapIndicators(indicators, now)

	specs := wazuhxml.DetectorRuleSpecs(nil)
	for _, result := range results {
		specs = append(specs, result.Spec)
	}
	header := fmt.Sprintf("generator: blueeconomy-opencti-bridge; rulesetVersion: %s; indicatorCount: %d; mappedRules: %d",
		config.RulesetVersion, len(indicators), len(results))
	wazuhXML, err := wazuhxml.Marshal("blueeconomy-opencti", specs, header)
	if err != nil {
		return GenerateResult{}, err
	}

	policy, err := buildOpenAppSecPolicy(config.RulesetVersion, results)
	if err != nil {
		return GenerateResult{}, err
	}

	if err := os.MkdirAll(config.OutputDir, 0o750); err != nil {
		return GenerateResult{}, fmt.Errorf("create output directory: %w", err)
	}
	wazuhPath := filepath.Join(config.OutputDir, WazuhFileName)
	if err := writeAtomic(wazuhPath, wazuhXML); err != nil {
		return GenerateResult{}, err
	}
	openAppSecPath := filepath.Join(config.OutputDir, OpenAppSecName)
	if err := writeAtomic(openAppSecPath, policy); err != nil {
		return GenerateResult{}, err
	}
	return GenerateResult{
		Mapped:         len(results),
		Skipped:        len(skipped),
		SkippedReasons: skipped,
		WazuhPath:      wazuhPath,
		OpenAppSecPath: openAppSecPath,
	}, nil
}

// openAppSecPolicy is the OpenAppSec policy snippet shape. It is proposal
// material for the reviewed deployment process: the bridge never applies
// policy to a live OpenAppSec agent.
type openAppSecPolicy struct {
	Schema         string                `json:"schema"`
	RulesetVersion string                `json:"rulesetVersion"`
	Source         string                `json:"source"`
	Mode           string                `json:"mode"`
	IndicatorRules []openAppSecIndicator `json:"indicatorRules"`
}

type openAppSecIndicator struct {
	IndicatorID string `json:"indicatorId"`
	Name        string `json:"name"`
	Type        string `json:"observableType"`
	Value       string `json:"observableValue"`
	MatchOn     string `json:"matchOn"`
	WazuhRuleID int    `json:"wazuhRuleId"`
}

func buildOpenAppSecPolicy(version string, results []MapResult) ([]byte, error) {
	policy := openAppSecPolicy{
		Schema:         "blueeconomy.openappsec.indicator-policy.v1",
		RulesetVersion: version,
		Source:         "opencti",
		Mode:           "detect", // never enforce without human approval
	}
	for _, result := range results {
		policy.IndicatorRules = append(policy.IndicatorRules, openAppSecIndicator{
			IndicatorID: result.Indicator.StandardID,
			Name:        result.Indicator.Name,
			Type:        result.Observable.Type,
			Value:       result.Observable.Value,
			MatchOn:     matchOnFor(result.Observable.Type),
			WazuhRuleID: result.Spec.ID,
		})
	}
	content, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode openappsec policy: %w", err)
	}
	return append(content, '\n'), nil
}

// matchOnFor maps an observable type to the OpenAppSec inspection point.
func matchOnFor(observableType string) string {
	switch observableType {
	case "ipv4-addr:value", "ipv6-addr:value":
		return "sourceIP"
	case "domain-name:value":
		return "hostHeader"
	case "url:value":
		return "requestURL"
	default:
		return "requestArtifacts"
	}
}

// DegradedAlert is written (and logged by the caller) when the bridge runs in
// non-strict mode and OpenCTI is unreachable. Existing generated artifacts
// are left untouched.
type DegradedAlert struct {
	Schema    string    `json:"schema"`
	At        time.Time `json:"at"`
	Reason    string    `json:"reason"`
	Component string    `json:"component"`
}

// WriteDegradedAlert records the degraded-mode alert in the output directory.
func WriteDegradedAlert(outputDir string, err error, at time.Time) (string, error) {
	if strings.TrimSpace(outputDir) == "" {
		return "", errors.New("output directory is required for the degraded alert")
	}
	if mkErr := os.MkdirAll(outputDir, 0o750); mkErr != nil {
		return "", fmt.Errorf("create output directory: %w", mkErr)
	}
	payload, marshalErr := json.MarshalIndent(DegradedAlert{
		Schema:    "blueeconomy.opencti-bridge.degraded.v1",
		At:        at.UTC(),
		Reason:    err.Error(),
		Component: "opencti-bridge",
	}, "", "  ")
	if marshalErr != nil {
		return "", marshalErr
	}
	path := filepath.Join(outputDir, DegradedFileName)
	if writeErr := writeAtomic(path, append(payload, '\n')); writeErr != nil {
		return "", writeErr
	}
	return path, nil
}

func writeAtomic(path string, content []byte) error {
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, content, 0o640); err != nil {
		return fmt.Errorf("write temporary artifact: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("atomically publish artifact: %w", err)
	}
	return nil
}
