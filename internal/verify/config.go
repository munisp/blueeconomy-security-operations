package verify

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const maxTimeout = 60 * time.Second

// Config is intentionally non-secret. Runtime credentials are referenced only by
// environment-variable name and must be injected by the approved secret manager.
type Config struct {
	RequireHTTPS bool       `yaml:"require_https"`
	Endpoints    []Endpoint `yaml:"endpoints"`
}

// Endpoint defines one actual target that the verifier is authorised to call.
// URL, expected outcomes and issuer values must be supplied by an environment owner;
// the program does not infer defaults or synthesize test targets.
type Endpoint struct {
	Name                 string   `yaml:"name"`
	URL                  string   `yaml:"url"`
	ExpectedStatus       []int    `yaml:"expected_status"`
	TimeoutSeconds       int      `yaml:"timeout_seconds"`
	AuthorizationEnv     string   `yaml:"authorization_env"`
	OIDCDiscovery        bool     `yaml:"oidc_discovery"`
	ExpectedIssuer       string   `yaml:"expected_issuer"`
	RequiredJSONFields   []string `yaml:"required_json_fields"`
	AllowRedirects       bool     `yaml:"allow_redirects"`
	ExpectedContentTypes []string `yaml:"expected_content_types"`
}

func LoadConfig(path string) (Config, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read integration configuration: %w", err)
	}

	var config Config
	if err := yaml.Unmarshal(content, &config); err != nil {
		return Config{}, fmt.Errorf("parse integration configuration: %w", err)
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func ValidateEvidencePath(configPath, evidencePath string) error {
	if strings.TrimSpace(configPath) == "" || strings.TrimSpace(evidencePath) == "" {
		return errors.New("configuration and evidence paths are required")
	}
	canonicalConfig, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("canonicalize configuration path: %w", err)
	}
	canonicalEvidence, err := filepath.Abs(evidencePath)
	if err != nil {
		return fmt.Errorf("canonicalize evidence path: %w", err)
	}
	if canonicalConfig == canonicalEvidence || canonicalConfig == canonicalEvidence+".tmp" {
		return errors.New("evidence path or staging path must not overwrite the integration configuration")
	}
	return nil
}

func (c Config) Validate() error {
	if len(c.Endpoints) == 0 {
		return errors.New("integration configuration must define at least one endpoint")
	}

	seenNames := make(map[string]struct{}, len(c.Endpoints))
	for index, endpoint := range c.Endpoints {
		if err := endpoint.Validate(c.RequireHTTPS); err != nil {
			return fmt.Errorf("endpoint %d: %w", index, err)
		}
		if _, exists := seenNames[endpoint.Name]; exists {
			return fmt.Errorf("endpoint %q is defined more than once", endpoint.Name)
		}
		seenNames[endpoint.Name] = struct{}{}
	}
	return nil
}

func (e Endpoint) Validate(requireHTTPS bool) error {
	if strings.TrimSpace(e.Name) == "" {
		return errors.New("name is required")
	}
	parsed, err := url.ParseRequestURI(e.URL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return errors.New("url must be an absolute HTTP or HTTPS URL")
	}
	if parsed.User != nil {
		return errors.New("url must not contain user information or credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("url must not contain query parameters or fragments")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("url scheme must be HTTP or HTTPS")
	}
	if requireHTTPS && parsed.Scheme != "https" {
		return errors.New("url must use HTTPS when require_https is true")
	}
	if e.TimeoutSeconds < 1 || e.TimeoutSeconds > int(maxTimeout.Seconds()) {
		return fmt.Errorf("timeout_seconds must be between 1 and %d", int(maxTimeout.Seconds()))
	}
	if len(e.ExpectedStatus) == 0 {
		return errors.New("expected_status must contain at least one approved response code")
	}
	for _, status := range e.ExpectedStatus {
		if status < 100 || status > 599 {
			return fmt.Errorf("expected status %d is outside the HTTP response range", status)
		}
	}
	if e.OIDCDiscovery {
		if strings.TrimSpace(e.ExpectedIssuer) == "" {
			return errors.New("expected_issuer is required for oidc_discovery")
		}
		issuer, issuerErr := url.ParseRequestURI(e.ExpectedIssuer)
		if issuerErr != nil || issuer.Scheme == "" || issuer.Host == "" {
			return errors.New("expected_issuer must be an absolute URL")
		}
		if requireHTTPS && issuer.Scheme != "https" {
			return errors.New("expected_issuer must use HTTPS when require_https is true")
		}
		if !contains(e.RequiredJSONFields, "issuer") || !contains(e.RequiredJSONFields, "jwks_uri") {
			return errors.New("oidc_discovery must require issuer and jwks_uri JSON fields")
		}
	}
	return nil
}

func (e Endpoint) Timeout() time.Duration {
	return time.Duration(e.TimeoutSeconds) * time.Second
}

func (e Endpoint) ExpectedStatuses() []int {
	statuses := append([]int(nil), e.ExpectedStatus...)
	sort.Ints(statuses)
	return statuses
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
