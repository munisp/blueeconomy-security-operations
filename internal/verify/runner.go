package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxResponseBytes = 1 << 20

type Evidence struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Results       []Result  `json:"results"`
	Passed        bool      `json:"passed"`
	FailureCount  int       `json:"failure_count"`
}

type Result struct {
	Name            string    `json:"name"`
	Target          string    `json:"target"`
	CheckedAt       time.Time `json:"checked_at"`
	ExpectedStatus  []int     `json:"expected_status"`
	ActualStatus    int       `json:"actual_status,omitempty"`
	ContentType     string    `json:"content_type,omitempty"`
	ResponseSHA256  string    `json:"response_sha256,omitempty"`
	DurationMillis  int64     `json:"duration_millis"`
	OIDCVerified    bool      `json:"oidc_verified"`
	Success         bool      `json:"success"`
	FailureCategory string    `json:"failure_category,omitempty"`
	FailureDetail   string    `json:"failure_detail,omitempty"`
}

type oidcDiscovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// Run executes only endpoints explicitly configured by the caller. It never creates
// users, tokens, routes, devices, records or other side effects in a target system.
func Run(ctx context.Context, config Config) Evidence {
	evidence := Evidence{
		SchemaVersion: "blueeconomy.security.integration-evidence.v1",
		GeneratedAt:   time.Now().UTC(),
		Results:       make([]Result, 0, len(config.Endpoints)),
		Passed:        true,
	}

	for _, endpoint := range config.Endpoints {
		result := checkEndpoint(ctx, config.RequireHTTPS, endpoint)
		evidence.Results = append(evidence.Results, result)
		if !result.Success {
			evidence.Passed = false
			evidence.FailureCount++
		}
	}

	sort.Slice(evidence.Results, func(i, j int) bool { return evidence.Results[i].Name < evidence.Results[j].Name })
	return evidence
}

func checkEndpoint(parent context.Context, requireHTTPS bool, endpoint Endpoint) (result Result) {
	started := time.Now()
	result = Result{
		Name:           endpoint.Name,
		Target:         redactTarget(endpoint.URL),
		CheckedAt:      started.UTC(),
		ExpectedStatus: endpoint.ExpectedStatuses(),
	}
	defer func() { result.DurationMillis = time.Since(started).Milliseconds() }()

	requestContext, cancel := context.WithTimeout(parent, endpoint.Timeout())
	defer cancel()

	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, endpoint.URL, nil)
	if err != nil {
		return failed(result, "request_construction", err)
	}
	request.Header.Set("Accept", "application/json, application/problem+json;q=0.9, */*;q=0.1")
	request.Header.Set("User-Agent", "blueeconomy-security-integration-verifier/1")

	if endpoint.AuthorizationEnv != "" {
		value, found := os.LookupEnv(endpoint.AuthorizationEnv)
		if !found || strings.TrimSpace(value) == "" {
			return failed(result, "missing_runtime_credential", fmt.Errorf("environment variable %q is required but not set", endpoint.AuthorizationEnv))
		}
		request.Header.Set("Authorization", value)
	}

	client := &http.Client{
		Timeout:       endpoint.Timeout(),
		CheckRedirect: redirectPolicy(requireHTTPS, endpoint),
	}

	response, err := client.Do(request)
	if err != nil {
		return failed(result, "network_or_tls", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return failed(result, "response_read", err)
	}
	if len(body) > maxResponseBytes {
		return failed(result, "response_too_large", fmt.Errorf("response exceeded %d bytes", maxResponseBytes))
	}

	result.ActualStatus = response.StatusCode
	result.ContentType = response.Header.Get("Content-Type")
	digest := sha256.Sum256(body)
	result.ResponseSHA256 = hex.EncodeToString(digest[:])

	if !statusExpected(response.StatusCode, endpoint.ExpectedStatus) {
		return failed(result, "unexpected_status", fmt.Errorf("received HTTP %d; expected one of %v", response.StatusCode, endpoint.ExpectedStatuses()))
	}
	if len(endpoint.ExpectedContentTypes) > 0 && !matchesContentType(result.ContentType, endpoint.ExpectedContentTypes) {
		return failed(result, "unexpected_content_type", fmt.Errorf("received content type %q; expected one of %v", result.ContentType, endpoint.ExpectedContentTypes))
	}
	if endpoint.OIDCDiscovery {
		if err := verifyOIDCDiscovery(requireHTTPS, endpoint, body); err != nil {
			return failed(result, "oidc_discovery", err)
		}
		result.OIDCVerified = true
	}

	result.Success = true
	return result
}

func verifyOIDCDiscovery(requireHTTPS bool, endpoint Endpoint, body []byte) error {
	var discovery oidcDiscovery
	if err := json.Unmarshal(body, &discovery); err != nil {
		return fmt.Errorf("decode discovery document: %w", err)
	}
	if discovery.Issuer != endpoint.ExpectedIssuer {
		return fmt.Errorf("issuer mismatch: received %q, expected %q", discovery.Issuer, endpoint.ExpectedIssuer)
	}
	if strings.TrimSpace(discovery.JWKSURI) == "" {
		return errors.New("discovery document is missing jwks_uri")
	}
	jwksURL, err := url.ParseRequestURI(discovery.JWKSURI)
	if err != nil || jwksURL.Host == "" {
		return errors.New("jwks_uri is not an absolute URL")
	}
	if requireHTTPS && jwksURL.Scheme != "https" {
		return errors.New("jwks_uri must use HTTPS when require_https is true")
	}
	return nil
}

func WriteEvidence(path string, evidence Evidence) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("evidence output path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create evidence directory: %w", err)
	}
	content, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		return fmt.Errorf("encode evidence: %w", err)
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, append(content, '\n'), 0o640); err != nil {
		return fmt.Errorf("write temporary evidence: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("atomically publish evidence: %w", err)
	}
	return nil
}

func failed(result Result, category string, err error) Result {
	result.Success = false
	result.FailureCategory = category
	result.FailureDetail = err.Error()
	return result
}

func redirectPolicy(requireHTTPS bool, endpoint Endpoint) func(*http.Request, []*http.Request) error {
	approved, err := url.ParseRequestURI(endpoint.URL)
	return func(request *http.Request, via []*http.Request) error {
		if !endpoint.AllowRedirects {
			return http.ErrUseLastResponse
		}
		if err != nil {
			return fmt.Errorf("parse approved redirect origin: %w", err)
		}
		if len(via) > 5 {
			return errors.New("redirect limit exceeded")
		}
		if request.URL.User != nil || request.URL.RawQuery != "" || request.URL.Fragment != "" {
			return errors.New("redirect target must not contain credentials, query parameters or fragments")
		}
		if requireHTTPS && request.URL.Scheme != "https" {
			return errors.New("redirect target must use HTTPS when require_https is true")
		}
		if request.URL.Scheme != approved.Scheme || !strings.EqualFold(request.URL.Host, approved.Host) {
			return errors.New("redirect target must retain the explicitly approved scheme and authority")
		}
		return nil
	}
}

func statusExpected(actual int, expected []int) bool {
	for _, candidate := range expected {
		if actual == candidate {
			return true
		}
	}
	return false
}

func matchesContentType(actual string, expected []string) bool {
	base := strings.TrimSpace(strings.Split(actual, ";")[0])
	for _, candidate := range expected {
		if base == candidate {
			return true
		}
	}
	return false
}

func redactTarget(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "invalid-url"
	}
	return parsed.Scheme + "://" + parsed.Host + parsed.EscapedPath()
}
