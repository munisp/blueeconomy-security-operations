package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func oidcServer(t *testing.T, issuer string) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		actualIssuer := issuer
		if actualIssuer == "" {
			actualIssuer = server.URL
		}
		fmt.Fprintf(w, `{"issuer": %q, "jwks_uri": %q}`, actualIssuer, server.URL+"/keys")
	}))
	t.Cleanup(server.Close)
	return server
}

func TestRunSuccessfulEndpoint(t *testing.T) {
	server := oidcServer(t, "")
	config := Config{Endpoints: []Endpoint{{
		Name:               "oidc",
		URL:                server.URL + "/.well-known/openid-configuration",
		ExpectedStatus:     []int{200},
		TimeoutSeconds:     5,
		OIDCDiscovery:      true,
		ExpectedIssuer:     server.URL,
		RequiredJSONFields: []string{"issuer", "jwks_uri"},
	}}}
	evidence := Run(context.Background(), config)
	if !evidence.Passed || evidence.FailureCount != 0 || len(evidence.Results) != 1 {
		t.Fatalf("expected pass, got %+v", evidence)
	}
	result := evidence.Results[0]
	if !result.Success || !result.OIDCVerified || result.ResponseSHA256 == "" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.ContentType != "application/json" {
		t.Fatalf("content type = %q", result.ContentType)
	}
}

func TestRunUnexpectedStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	config := Config{Endpoints: []Endpoint{{
		Name: "down", URL: server.URL, ExpectedStatus: []int{200}, TimeoutSeconds: 5,
	}}}
	evidence := Run(context.Background(), config)
	if evidence.Passed || evidence.FailureCount != 1 {
		t.Fatalf("expected failure, got %+v", evidence)
	}
	result := evidence.Results[0]
	if result.FailureCategory != "unexpected_status" || result.ActualStatus != http.StatusServiceUnavailable {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestRunIssuerMismatch(t *testing.T) {
	server := oidcServer(t, "https://other.example.test")
	config := Config{Endpoints: []Endpoint{{
		Name: "oidc", URL: server.URL, ExpectedStatus: []int{200}, TimeoutSeconds: 5,
		OIDCDiscovery: true, ExpectedIssuer: server.URL,
		RequiredJSONFields: []string{"issuer", "jwks_uri"},
	}}}
	evidence := Run(context.Background(), config)
	if evidence.Passed || evidence.Results[0].FailureCategory != "oidc_discovery" {
		t.Fatalf("expected oidc_discovery failure, got %+v", evidence.Results[0])
	}
}

func TestRunMissingRuntimeCredential(t *testing.T) {
	server := oidcServer(t, "")
	t.Setenv("BESEC_TEST_ABSENT_CREDENTIAL", "")
	os.Unsetenv("BESEC_TEST_ABSENT_CREDENTIAL")
	config := Config{Endpoints: []Endpoint{{
		Name: "oidc", URL: server.URL, ExpectedStatus: []int{200}, TimeoutSeconds: 5,
		AuthorizationEnv: "BESEC_TEST_ABSENT_CREDENTIAL",
	}}}
	evidence := Run(context.Background(), config)
	if evidence.Passed || evidence.Results[0].FailureCategory != "missing_runtime_credential" {
		t.Fatalf("expected missing credential failure, got %+v", evidence.Results[0])
	}
}

func TestRunNetworkFailure(t *testing.T) {
	config := Config{Endpoints: []Endpoint{{
		Name: "unreachable", URL: "http://127.0.0.1:1/health", ExpectedStatus: []int{200}, TimeoutSeconds: 1,
	}}}
	evidence := Run(context.Background(), config)
	if evidence.Passed || evidence.Results[0].FailureCategory != "network_or_tls" {
		t.Fatalf("expected network failure, got %+v", evidence.Results[0])
	}
}

func TestRunContentTypeExpectation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)
	config := Config{Endpoints: []Endpoint{{
		Name: "typed", URL: server.URL, ExpectedStatus: []int{200}, TimeoutSeconds: 5,
		ExpectedContentTypes: []string{"application/json"},
	}}}
	evidence := Run(context.Background(), config)
	if evidence.Passed || evidence.Results[0].FailureCategory != "unexpected_content_type" {
		t.Fatalf("expected content type failure, got %+v", evidence.Results[0])
	}
}

func TestWriteEvidenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence", "run.json")
	evidence := Evidence{SchemaVersion: "test", Passed: true}
	if err := WriteEvidence(path, evidence); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Evidence
	if err := json.Unmarshal(content, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Passed || !strings.HasSuffix(string(content), "\n") {
		t.Fatalf("unexpected evidence: %s", content)
	}
	if err := WriteEvidence("", evidence); err == nil {
		t.Fatal("expected empty evidence path to be rejected")
	}
}

func TestMatchesContentTypeIgnoresParameters(t *testing.T) {
	if !matchesContentType("application/json; charset=utf-8", []string{"application/json"}) {
		t.Fatal("expected content type parameters to be ignored")
	}
	if matchesContentType("text/plain", []string{"application/json"}) {
		t.Fatal("unexpected match")
	}
}
