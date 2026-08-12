# Detection Engineering Lifecycle

Detection content is proposed with an identified threat hypothesis, event source, data classification, expected positive signal, false-positive considerations, severity, owner, response playbook and test case. It is reviewed against genuine non-production telemetry before production promotion. Rule changes retain version, approval, test result and rollback path.

Wazuh alerts may be enriched by OpenCTI context. An enrichment match is a triage signal, not proof of compromise or authorisation for irreversible containment. Original event evidence and analyst disposition are retained separately from threat-intelligence source data.
