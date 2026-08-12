package verify

import "testing"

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

func TestStatusExpected(t *testing.T) {
	if !statusExpected(200, []int{200, 204}) {
		t.Fatal("expected 200 to be accepted")
	}
	if statusExpected(401, []int{200, 204}) {
		t.Fatal("expected 401 to be rejected")
	}
}
