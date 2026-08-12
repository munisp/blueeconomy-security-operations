# Security Integration Verifier

`integration-verifier` is a Go command that performs **read-only** validation of endpoints explicitly authorised in a Ministry-owned non-production integration registry. It can verify approved API/security endpoints and OpenID Connect discovery metadata, write non-secret evidence, and fail the release gate if the observed result does not match the explicit approved expectation.

It does not create realms, users, clients, access tokens, routes, threat-intelligence records, Wazuh agents, alerts, cases, devices or operational data. It does not invent a target when configuration is missing.

## Required execution inputs

The command requires both `--config` and `--evidence`. The configuration is an environment-owned, non-secret file outside this repository. It must be approved for the relevant non-production target and include only endpoint metadata, expected results and **names** of runtime credential environment variables. Secret values are injected by the approved secret-management path and are never written to the configuration or evidence.

The required configuration shape is:

| Field | Requirement |
|---|---|
| `require_https` | Boolean. Production and Ministry non-production targets should set it to `true`. |
| `endpoints[].name` | Unique stable identifier for the authorised check. |
| `endpoints[].url` | Actual absolute target URL without user information, query parameters or fragments. |
| `endpoints[].expected_status` | Explicit allowed HTTP response codes approved by the target owner. |
| `endpoints[].timeout_seconds` | Integer between 1 and 60. |
| `endpoints[].authorization_env` | Optional runtime environment-variable name containing a complete approved `Authorization` header value. The value is never committed. |
| `endpoints[].oidc_discovery` | When true, enables exact issuer and `jwks_uri` validation. |
| `endpoints[].expected_issuer` | Required with OIDC discovery; must exactly equal the issuer returned by the genuine target. |
| `endpoints[].required_json_fields` | For OIDC discovery, must include `issuer` and `jwks_uri`. |

Run only after the actual integration registry, network path, certificate chain, identity/role approval and runtime credential delivery have been approved:

```bash
go run ./cmd/integration-verifier \
  --config /approved/path/nonproduction-security-integrations.yaml \
  --evidence /approved/evidence/security-integration-$(date -u +%Y%m%dT%H%M%SZ).json
```

The command returns a non-zero exit code when any configured target fails. The JSON evidence includes a redacted target, expected/actual status, content type, response-body digest, OIDC validation outcome, elapsed duration and failure category. It does not write response bodies or authorization values.

## Release-gate use

A successful run is one necessary evidence item for the Keycloak/API edge/security operations integration gate. It does not alone prove security approval, end-to-end authorisation correctness, Wazuh coverage, OpenCTI quality, recovery readiness or production readiness. Those decisions require the full gate record defined in the programme governance repository.
