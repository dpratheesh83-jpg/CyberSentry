# CyberSentry

A local security-operations prototype combining the linked CyberSentry projects' themes: ATT&CK-mapped telemetry, deterministic correlation, incident triage, and an analyst console. The correlation and severity domain library is adapted from [Hemachandran074/CyberSentry](https://github.com/Hemachandran074/CyberSentry) under its MIT license. The designs of the [DEVA77A](https://github.com/DEVA77A/CyberSentry), [Gowtham-st31](https://github.com/Gowtham-st31/cybersentry), and [geojeevanraj](https://github.com/geojeevanraj/cybersentry) repositories also informed the combined scope; their code is not included.

## Run

Requires Python 3.10 or newer; no packages or infrastructure needed.

```sh
python app.py
# Open http://127.0.0.1:8000
```

Click **Load sample data** to populate the queue, or add pre-classified signals in the form. Select an incident status and expand its timeline. Data persists in `cybersentry.db`; set `CYBERSENTRY_DB` to change its location. Each click on Load sample data adds another set of examples.

## How it works

The app stores pre-classified events in SQLite, maps four event kinds to ATT&CK techniques, and correlates detections by primary entity (host, then username, then source IP) and gaps of at most 60 minutes. Risk uses the highest detection severity and a bounded bonus for distinct rules. The incident queue is calculated from the full event history on each request. Status is stored against the lowest detection ID in a chain; adding any detection or bridging two chains can change a chain's identity and its displayed status. Demo data uses documentation-only IP addresses.

The REST endpoints are `GET /api/snapshot`, `POST /api/events`, `POST /api/incidents/status`, and `POST /api/demo`. Events require a `kind` from the snapshot's rule list and at least one of `host`, `username`, or `source_ip`; an optional ISO 8601 `timestamp` must include a timezone. The event kind is an assertion by the submitting sensor, not a detector that validates raw log content.

## Limitations

This is a local demo, **not a production SOC or autonomous response system**. It has no authentication, authorization, CSRF protection, TLS, automated containment, raw log parsing, Kafka/OpenSearch integration, ML inference, or persistent stable incident identity. Do not expose it to an untrusted network or ingest sensitive data. Sample detections are illustrative and not a substitute for validated detection logic or analyst review. The linked repositories contain additional infrastructure and experimental ML work that is not integrated here.

## Tests

```sh
python -m unittest discover -s tests
# Optional upstream domain tests: python -m pytest tests/upstream
```

See [LICENSE](LICENSE) for the included MIT-licensed domain library.
