# Analyst workflow

1. **Collect:** submit a synthetic event to `POST /ingest`.
2. **Detect:** the rule engine compares event types against fixed thresholds.
3. **Triage:** review severity, source IP, username and details in the dashboard.
4. **Investigate:** enrich the event using authorized host and network evidence outside this demo.
5. **Respond:** document containment, eradication and recovery actions using the incident API.
6. **Learn:** tune thresholds and record false-positive rationale.

An alert is not proof of malicious activity. Validate context and preserve evidence.
