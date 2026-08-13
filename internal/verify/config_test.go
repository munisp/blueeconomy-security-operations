package verify

import (
	"net/http"
	"net/url"
	"testing"
)

func TestConfigRejectsMissingEndpoint(t *testing.T) {
	config := Config{RequireHTTPS: true}
	if err := config.Validate(); err == nil {
		t.Fatal("expected empty endpoint configuration to be rejected")
	}
}

func TestEndpointRejectsInsecureURLWhenHTTPSRequired(t *testing.T) {
	endpoint := Endpoint{
		Name:           "keycloak-discovery",
		URL:            "http://identity.example.test/.well-known/openid-configuration",
		ExpectedStatus: []int{200},
		TimeoutSeconds: 5,
	}
	if err := endpoint.Validate(true); err == nil {
		t.Fatal("expected insecure endpoint URL to be rejected")
	}
}

func TestOIDCDiscoveryRequiresIssuerAndJWKSFields(t *testing.T) {
	endpoint := Endpoint{
		Name:               "keycloak-discovery",
		URL:                "https://identity.example.test/realms/marine/.well-known/openid-configuration",
		ExpectedStatus:     []int{200},
		TimeoutSeconds:     5,
		OIDCDiscovery:      true,
		ExpectedIssuer:     "https://identity.example.test/realms/marine",
		RequiredJSONFields: []string{"issuer"},
	}
	if err := endpoint.Validate(true); err == nil {
		t.Fatal("expected incomplete OIDC discovery requirements to be rejected")
	}
}

func TestRedactTargetRemovesQueryAndCredentials(t *testing.T) {
	actual := redactTarget("https://token:secret@identity.example.test:8443/realms/marine?access_token=value")
	expected := "https://identity.example.test:8443/realms/marine"
	if actual != expected {
		t.Fatalf("redacted target = %q, expected %q", actual, expected)
	}
}

func TestValidateEvidencePathRejectsConfigurationAliases(t *testing.T) {
	for _, evidencePath := range []string{"registry.yaml", "registry.yaml/../registry.yaml"} {
		if err := ValidateEvidencePath("registry.yaml", evidencePath); err == nil {
			t.Fatalf("expected evidence path %q to be rejected", evidencePath)
		}
	}
	if err := ValidateEvidencePath("evidence.json.tmp", "evidence.json"); err == nil {
		t.Fatal("expected evidence staging path collision to be rejected")
	}
}

func TestRedirectPolicyRequiresApprovedHTTPSAuthority(t *testing.T) {
	endpoint := Endpoint{URL: "https://security.example.test/health", AllowRedirects: true}
	policy := redirectPolicy(true, endpoint)
	tests := []struct {
		name      string
		target    string
		wantError bool
	}{
		{name: "same authority", target: "https://security.example.test/ready", wantError: false},
		{name: "authority change", target: "https://redirect.example.test/ready", wantError: true},
		{name: "HTTPS downgrade", target: "http://security.example.test/ready", wantError: true},
		{name: "query injection", target: "https://security.example.test/ready?token=value", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target, err := url.Parse(test.target)
			if err != nil {
				t.Fatalf("parse test URL: %v", err)
			}
			err = policy(&http.Request{URL: target}, []*http.Request{{}})
			if test.wantError && err == nil {
				t.Fatal("expected redirect to be rejected")
			}
			if !test.wantError && err != nil {
				t.Fatalf("expected redirect to be accepted: %v", err)
			}
		})
	}
}

func TestStatusExpected(t *testing.T) {
	if !statusExpected(200, []int{200, 204}) {
		t.Fatal("expected 200 to be accepted")
	}
	if statusExpected(401, []int{200, 204}) {
		t.Fatal("expected 401 to be rejected")
	}
}
