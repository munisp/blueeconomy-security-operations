# Blue Economy Security Operations

This repository holds non-secret security-operating policy, role-model requirements, threat-intelligence curation rules, detection-engineering lifecycle controls and runbooks. It does not contain Keycloak administrative credentials, OpenCTI tokens, Wazuh enrolment keys, live detection exports, incident evidence or security-sensitive partner data.

Actual Keycloak, Wazuh, OpenSearch and OpenCTI configuration is introduced only through an approved target environment and reviewed change process. A policy document is not evidence that a security integration is live.

## Implemented integration evidence control

The repository includes a Go-based, read-only [`integration-verifier`](docs/integration-verifier.md). It validates only explicitly authorised, genuine non-production endpoints and produces redacted evidence. It has no endpoint defaults, does not include credentials and cannot represent an unavailable integration as verified.

## Detection engine

`cmd/detection-engine` implements the OpenCTI + Wazuh correlation loop for the platform: any detected threat on one workstream (`ports.*`, `ferries.*`, `cvff.*`) auto-generates correlated detection signal across all others.

### Architecture

```
Kafka (ports.*, ferries.*, cvff.*)          PostgreSQL                 Kafka
        │  platform event envelope         (durable window state)        ▲
        ▼                                  ▲      ▲                      │
┌───────────────────┐   observations  ┌────┴──────┴─────┐   alerts      │
│ detection-engine  │ ──────────────► │  rule evaluators │ ────────────► │ security.alerts.v1
│ (consume loop)    │                 │  (5 detectors)   │               │ (CONFIDENTIAL)
└───────────────────┘                 └──────────────────┘
        ▲                                      │
        │                                      ▼ cross-workstream escalation
OpenCTI ──► opencti-bridge ──► Wazuh ruleset XML + OpenAppSec policy snippet
(GraphQL, 'credit-application fraud' stream)   (output dir → reviewed deployment)
```

The engine consumes the platform FHIR-aligned event envelope
(`envelopeVersion` `blueeconomy.event.v1`: `eventId`, `eventType`,
`occurredAt`, `producer`, `correlationId`, FHIR `bundle`,
`provenance{principalId, principalRole, signature, ledgerCommitHash}`,
`classification`). Sliding-window state is durable in PostgreSQL
(`internal/state`), never process memory, so detection survives restarts and
consumer replays are idempotent on `eventId`.

### Detectors

| Rule | Semantics |
|---|---|
| `role-mix-4party` | CVFF separation-of-duties: a principal holding any two distinct critical party roles — NIMASA approver, PLI primary, PLI secondary, PLI tertiary, receiving-bank officer, beneficiary — on one credit application (FHIR `PractitionerRole` entries with the `cvff-party-role` code system and the application-id extension). |
| `bulk-pii-access` | A principal reads `distinct_subjects` or more distinct data subjects (`Patient`/`Person`/`RelatedPerson` bundle entries) within the window. |
| `credential-stuffing-signal` | One network source produces at least `failure_threshold` authentication failures across at least `distinct_usernames` usernames (FHIR `AuditEvent` `login-failed`) within the window. Rate alone is not enough; the account-rotation pattern must also be present. |
| `ledger-envelope-hash-mismatch` | For ledger-committed event types, `provenance.ledgerCommitHash` must be the SHA-256 hex of the canonical (key-sorted) JSON serialization of the FHIR bundle. Missing, malformed or mismatched hashes fire. |
| `cross-workstream-correlation` | The same indicator (principal, source, event) flagged on at least `min_workstreams` distinct workstreams within the window escalates to a critical alert. |

### Alert egress

Every finding is republished to Kafka topic `security.alerts.v1` as a platform
envelope (`eventType` `security.detection.alert`, classification
`CONFIDENTIAL`, FHIR `Flag` bundle, engine-signed `ledgerCommitHash`) and
emitted as a structured JSON log record (rule, severity, indicator kind,
workstream, correlation id). Alert publication is synchronous: on egress
failure the consumer offset is not committed and the event is redelivered.

### Rule authoring

Rules are declared in an approved YAML document (see
[`rules/detection-rules.yaml`](rules/detection-rules.yaml)):

```yaml
version: 1
rules:
  - name: bulk-pii-access
    type: bulk-pii-access        # one of the five implemented detector types
    enabled: true
    severity: high               # low | medium | high | critical
    window: 5m                   # Go duration, sliding window
    params:
      distinct_subjects: 10
```

Detection semantics live in reviewed Go code (`internal/rules`); the document
carries only behaviour parameters. Unknown types, malformed windows, missing
thresholds and duplicate names fail closed at load time. New detection logic
follows the lifecycle in
[`wazuh/detection-engineering-lifecycle.md`](wazuh/detection-engineering-lifecycle.md):
hypothesis, non-production telemetry review, test case, approval, rollback
path.

### Deployment

The engine is fully environment-configured and refuses to start without
explicit configuration:

| Variable | Requirement |
|---|---|
| `BESEC_KAFKA_BROKERS` | Comma-separated broker list. No default. |
| `BESEC_KAFKA_TOPICS` | Comma-separated subscribe topics (the `ports.*`, `ferries.*`, `cvff.*` set resolved to concrete topic names). No default. |
| `BESEC_KAFKA_GROUP_ID` | Consumer group for durable offsets. No default. |
| `BESEC_KAFKA_ALERT_TOPIC` | Alert egress topic; defaults to `security.alerts.v1`. |
| `BESEC_KAFKA_TLS` | `true` enables TLS (min TLS 1.2). |
| `BESEC_KAFKA_SASL_USERNAME` / `BESEC_KAFKA_SASL_PASSWORD` | Optional SASL/PLAIN; both or neither. Values are injected by the approved secret manager. |
| `BESEC_POSTGRES_DSN` | PostgreSQL DSN for durable window state. No default; mandatory. |
| `BESEC_WINDOW_RETENTION` | Window-state retention Go duration (default `24h`); older rows are pruned. |
| `BESEC_HEALTH_LISTEN_ADDRESS` | Optional operational listener for `GET /healthz`, `GET /readyz` (fails closed when PostgreSQL is unreachable) and `GET /metrics`. Unset means the listener stays off. |

### Telemetry

The engine wires `internal/telemetry` (OpenTelemetry + Prometheus). Every
consumed event is traced in a `detection-engine.process_event` consumer span
carrying `detection.event_id`, `detection.workstream`, the finding count and a
`detection.alert` span event per published alert. Tracing is **disabled by
default** with an explicit no-op tracer and a startup log line; setting
`OTEL_EXPORTER_OTLP_ENDPOINT` (`host:port`, no scheme/credentials) enables
OTLP gRPC export. `OTEL_EXPORTER_OTLP_INSECURE`, `OTEL_SERVICE_NAME` and
`OTEL_SDK_DISABLED` (true/false only) are honoured; malformed or contradictory
telemetry configuration fails closed at startup. Metrics are local-only
(private Prometheus registry) and are scraped via `GET /metrics` on the
optional operational listener above.

The rule document path is supplied with `--rules`. Build the runtime image
with the repository [`Dockerfile`](Dockerfile) (multi-stage, distroless,
non-root). The rule document is mounted read-only at runtime and is
environment-owned.

## OpenCTI bridge

`cmd/opencti-bridge` pulls STIX-style indicators from the approved OpenCTI
GraphQL API ('credit-application fraud' stream) and deterministically
generates, into an output directory:

- `blueeconomy-opencti-indicators.xml` — Wazuh ruleset: the platform envelope
  decoder, the five detector-surfacing rules, and one rule per mappable
  indicator (rule IDs assigned deterministically in the 101000–189999 range).
- `blueeconomy-opencti-openappsec.json` — an OpenAppSec policy snippet in
  `detect` mode (never enforce without human approval, per
  [`opencti/intelligence-action-policy.yaml`](opencti/intelligence-action-policy.yaml)).

Generation is deterministic (identical indicator input and
`--ruleset-version` produce byte-identical files) and versioned via the
pipeline-supplied `--ruleset-version` label. Expired indicators
(`valid_until` in the past) and unsupported patterns are skipped and logged,
never mapped to enforcement content.

Configuration: `BESEC_OPENCTI_URL` and `BESEC_OPENCTI_TOKEN` (injected by the
secret manager; the token never appears in files). Failure modes:

- `--strict`: an unreachable OpenCTI fails the run (non-zero exit) and no
  output is written.
- default (degraded): the bridge logs a warning, writes a machine-readable
  `bridge-degraded-alert.json` into the output directory, leaves previously
  generated artifacts untouched and exits zero. Use `--strict` in deployment
  gates where stale detection content is worse than a failed job.

## Verification

```bash
go build ./... && go vet ./... && go test -race ./...
```

### Live PostgreSQL integration tests

The `internal/state` PostgresStore has `-tags integration` coverage of the
sliding-window, replay-dedup, retention and cross-workstream correlation
semantics against a real PostgreSQL. It fails closed when
`DETECTION_TEST_DATABASE_URL` is absent (never silently skipped):

```bash
docker run -d --name detection-pg --network host \
  -e POSTGRES_DB=blueeconomy_detection -e POSTGRES_USER=blueeconomy \
  -e POSTGRES_PASSWORD=local-only-integration-password \
  postgres:16.4@sha256:e62fbf9d3e2b49816a32c400ed2dba83e3b361e6833e624024309c35d334b412
DETECTION_TEST_DATABASE_URL='postgres://blueeconomy:local-only-integration-password@127.0.0.1:5432/blueeconomy_detection?sslmode=disable' \
  go test -tags integration -race -count=1 ./internal/state
docker rm -f detection-pg
```

CI (`.github/workflows/integration.yml`) runs the same suite on every pull
request with a digest-pinned PostgreSQL `services:` container and uploads
service logs as artifacts on failure.
