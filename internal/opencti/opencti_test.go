package opencti

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

var fixtureNow = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

func fixtureIndicators(t *testing.T) []Indicator {
	t.Helper()
	content, err := os.ReadFile("testdata/indicators-page.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(content)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "test-token", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	indicators, err := client.FetchIndicators(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return indicators
}

func TestMapIndicatorsFixture(t *testing.T) {
	indicators := fixtureIndicators(t)
	if len(indicators) != 4 {
		t.Fatalf("expected 4 fixture indicators, got %d", len(indicators))
	}
	results, skipped := MapIndicators(indicators, fixtureNow)
	if len(results) != 2 {
		t.Fatalf("expected 2 mapped indicators, got %d", len(results))
	}
	if len(skipped) != 2 {
		t.Fatalf("expected 2 skipped indicators (expired + compound), got %+v", skipped)
	}
	for _, result := range results {
		if result.Spec.ID < 101000 {
			t.Fatalf("indicator rule id %d must not collide with detector range", result.Spec.ID)
		}
		if result.Spec.RawMatch == "" || result.Spec.Description == "" {
			t.Fatalf("indicator rule must have match and description: %+v", result.Spec)
		}
	}
	// Expired indicator must never be mapped, regardless of confidence.
	for _, result := range results {
		if result.Indicator.StandardID == "indicator--33333333-3333-4333-8333-333333333333" {
			t.Fatal("expired indicator must not be mapped")
		}
	}
	// Deterministic ordering by standard_id.
	if results[0].Indicator.StandardID > results[1].Indicator.StandardID {
		t.Fatal("mapped output must be sorted by standard_id")
	}
}

func TestMapIndicatorsDeterministic(t *testing.T) {
	indicators := fixtureIndicators(t)
	first, _ := MapIndicators(indicators, fixtureNow)
	second, _ := MapIndicators(indicators, fixtureNow)
	if len(first) != len(second) {
		t.Fatal("mapping must be deterministic")
	}
	for i := range first {
		if first[i].Spec.ID != second[i].Spec.ID {
			t.Fatalf("rule id for %s changed between runs", first[i].Indicator.StandardID)
		}
	}
}

func TestParseObservable(t *testing.T) {
	observable, err := ParseObservable("[ipv4-addr:value = '198.51.100.7']")
	if err != nil {
		t.Fatal(err)
	}
	if observable.Type != "ipv4-addr:value" || observable.Value != "198.51.100.7" {
		t.Fatalf("unexpected observable: %+v", observable)
	}
	if _, err := ParseObservable("[file:hashes.SHA-256 = 'abc123']"); err != nil {
		t.Fatalf("file hash observable must be supported: %v", err)
	}
	for _, pattern := range []string{
		"[ipv4-addr:value = '1.2.3.4' AND domain-name:value = 'x']",
		"not a pattern",
		"[process:name = 'evil']",
		"[ipv4-addr:value = '']",
	} {
		if _, err := ParseObservable(pattern); err == nil {
			t.Fatalf("expected pattern %q to be rejected", pattern)
		}
	}
}

func TestClientSendsBearerTokenAndRejectsBadConfig(t *testing.T) {
	var authorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		content, _ := os.ReadFile("testdata/indicators-page.json")
		_, _ = w.Write(content)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "secret-token", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchIndicators(context.Background()); err != nil {
		t.Fatal(err)
	}
	if authorization != "Bearer secret-token" {
		t.Fatalf("authorization header = %q", authorization)
	}
	if _, err := NewClient("not-a-url", "token", time.Second); err == nil {
		t.Fatal("expected invalid URL to be rejected")
	}
	if _, err := NewClient("https://user:pass@opencti.example.test", "token", time.Second); err == nil {
		t.Fatal("expected credentialed URL to be rejected")
	}
	if _, err := NewClient("https://opencti.example.test", "", time.Second); err == nil {
		t.Fatal("expected empty token to be rejected")
	}
}

func TestClientFailsClosedOnErrorResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchIndicators(context.Background()); err == nil {
		t.Fatal("expected HTTP failure to surface")
	}

	t.Setenv(EnvURL, "")
	t.Setenv(EnvToken, "")
	if _, err := ClientFromEnv(); err == nil {
		t.Fatal("expected missing environment to fail closed")
	}
}

func TestGenerateDeterministicOutputs(t *testing.T) {
	content, err := os.ReadFile("testdata/indicators-page.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(content)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "token", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	firstDir := t.TempDir()
	secondDir := t.TempDir()
	config := func(dir string) GenerateConfig {
		return GenerateConfig{RulesetVersion: "change-2026-0142", OutputDir: dir, Now: fixtureNow}
	}
	first, err := Generate(context.Background(), client, config(firstDir))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Generate(context.Background(), client, config(secondDir))
	if err != nil {
		t.Fatal(err)
	}
	if first.Mapped != 2 || first.Skipped != 2 {
		t.Fatalf("unexpected result: %+v", first)
	}
	firstXML, err := os.ReadFile(first.WazuhPath)
	if err != nil {
		t.Fatal(err)
	}
	secondXML, err := os.ReadFile(second.WazuhPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstXML, secondXML) {
		t.Fatal("generated Wazuh XML must be deterministic")
	}
	firstPolicy, err := os.ReadFile(first.OpenAppSecPath)
	if err != nil {
		t.Fatal(err)
	}
	secondPolicy, err := os.ReadFile(second.OpenAppSecPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstPolicy, secondPolicy) {
		t.Fatal("generated OpenAppSec policy must be deterministic")
	}
	if !strings.Contains(string(firstXML), "rulesetVersion: change-2026-0142") {
		t.Fatal("generated XML must carry the ruleset version header")
	}
	if !strings.Contains(string(firstXML), "198.51.100.7") {
		t.Fatal("generated XML must contain the mapped indicator value")
	}
	if strings.Contains(string(firstPolicy), "settle.example.net") {
		t.Fatal("expired indicator must not appear in the OpenAppSec policy")
	}
	if !strings.Contains(string(firstPolicy), `"mode": "detect"`) {
		t.Fatal("policy must be generated in detect mode")
	}
}

func TestGenerateFailsClosedAndDegradedAlert(t *testing.T) {
	// Unreachable OpenCTI surfaces an error (the caller decides strict or
	// degraded).
	client, err := NewClient("http://127.0.0.1:1", "token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, err = Generate(context.Background(), client, GenerateConfig{
		RulesetVersion: "change-1", OutputDir: dir, Now: fixtureNow,
	})
	if err == nil {
		t.Fatal("expected unreachable OpenCTI to fail")
	}
	if _, statErr := os.Stat(dir + "/" + WazuhFileName); !os.IsNotExist(statErr) {
		t.Fatal("failed runs must not write artifacts")
	}
	path, err := WriteDegradedAlert(dir, err, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "degraded") {
		t.Fatal("degraded alert must be machine-readable")
	}

	// Invalid version labels are rejected before any network call.
	if _, err := Generate(context.Background(), client, GenerateConfig{
		RulesetVersion: "../escape", OutputDir: dir,
	}); err == nil {
		t.Fatal("expected unsafe ruleset version to be rejected")
	}
}
