# Blue Economy Security Operations

This repository holds non-secret security-operating policy, role-model requirements, threat-intelligence curation rules, detection-engineering lifecycle controls and runbooks. It does not contain Keycloak administrative credentials, OpenCTI tokens, Wazuh enrolment keys, live detection exports, incident evidence or security-sensitive partner data.

Actual Keycloak, Wazuh, OpenSearch and OpenCTI configuration is introduced only through an approved target environment and reviewed change process. A policy document is not evidence that a security integration is live.

## Implemented integration evidence control

The repository includes a Go-based, read-only [`integration-verifier`](docs/integration-verifier.md). It validates only explicitly authorised, genuine non-production endpoints and produces redacted evidence. It has no endpoint defaults, does not include credentials and cannot represent an unavailable integration as verified.
