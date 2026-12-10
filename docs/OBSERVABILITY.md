# Observability: Grafana and SIEM integration

Auditless exposes aggregate Prometheus gauges at `/metrics` and stores
every operator action in a hash-chained audit trail. This guide shows how
to visualise the gauges in Grafana and how to map audit records and scan
reports into Elastic (ECS) and Splunk (CIM) fields.

Everything here is an offline example. Auditless never uploads data, and
`examples/grafana/auditless-dashboard.json` only reads the metrics
endpoint.

## Scrape the guarded metrics endpoint

`GET /metrics` uses the same bearer authentication as the API routes.
When `AUDITLESS_TOKEN` is set, send it as a bearer token. When it is
unset and no named tokens exist, the endpoint keeps the historical
loopback-only, unauthenticated behaviour.

Example Prometheus scrape configuration:

```yaml
scrape_configs:
  - job_name: auditless
    authorization:
      credentials: ${AUDITLESS_TOKEN}
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

Keep the token in a secret store; never commit it. The endpoint exposes
only aggregate values, never hostnames, users, or report payloads:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `auditless_reports_total` | none | Stored scan reports |
| `auditless_reports_by_status` | `status` | Reports per status |
| `auditless_hardening_index` | `aggregation` | Average, min, max index |
| `auditless_scan_duration_seconds` | `aggregation` | Average, max, total |
| `auditless_scan_queue_depth` | none | Queued plus running jobs |

## Import the Grafana dashboard

1. Open Grafana and choose **Dashboards -> New -> Import**.
2. Upload `examples/grafana/auditless-dashboard.json`.
3. Select the Prometheus datasource that scrapes `/metrics`.

The dashboard uses the `${DS_PROMETHEUS}` datasource variable and ships
five panels:

- Stored reports (stat)
- Reports by status (time series, `status` label)
- Hardening index (time series, `aggregation` label)
- Scan duration (time series, seconds)
- Scan queue depth (time series)

## Elastic Common Schema (ECS) mapping

Ship audit records as one event per record with
`event.dataset=auditless.audit`. `GET /api/audit` returns the fields
below; `GET /api/audit/verify` recomputes the hash chain for integrity
checks.

| Source field | ECS field | Notes |
| --- | --- | --- |
| `ts` | `@timestamp` | Epoch seconds to ISO 8601 UTC |
| `id` | `event.id` | Monotonic audit sequence |
| `actor` | `user.name` | `scheduler`, `env-token`, or token name |
| `action` | `event.action` | For example `scan.completed` |
| `target_type` | `auditless.target.type` | Host, report, schedule, token |
| `target_id` | `auditless.target.id` | Target identifier |
| `detail` | `message` | Operator-facing detail |
| `prev_hash` | `auditless.audit.prev_hash` | Previous chain link |
| `hash` | `auditless.audit.hash` | This chain link |

Set these constants on every audit event: `event.provider=auditless`,
`event.kind=event`, `service.name=auditless`.

Scan reports use a second dataset, `event.dataset=auditless.check`, with
one event per `checks[]` entry:

| Source field | ECS field | Notes |
| --- | --- | --- |
| `scan_info.generated_at` | `@timestamp` | Report generation time |
| `system.hostname` | `host.name` | Scanned host |
| `system.os` | `host.os.full` | Distribution string |
| `system.kernel` | `host.os.kernel` | Kernel release |
| `summary.hardening_index` | `auditless.hardening.index` | 0-100 score |
| `summary.hardening_level` | `auditless.hardening.level` | Level label |
| `checks[].test_id` | `rule.id` | Stable check identifier |
| `checks[].category` | `rule.category` | Check category |
| `checks[].item` | `rule.name` | Human-readable finding |
| `checks[].status` | `event.outcome` | See mapping below |
| `checks[].details` | `message` | Evidence text |
| `checks[].status` | `auditless.check.status` | Original pass/warn/fail |

Map `event.outcome` as `pass -> success`, `fail -> failure`, and both
`warn` and `unknown -> unknown`. Keep the original status in
`auditless.check.status` so warning counts stay exact.

## Splunk CIM mapping

Use one sourcetype per payload and map the shared fields as follows:

| Source field | CIM field | Notes |
| --- | --- | --- |
| `ts` | `_time` | Audit record timestamp |
| `actor` | `user` | Acting principal |
| `action` | `action` | Normalised action name |
| `system.hostname` | `dest` | Scanned or targeted host |
| `checks[].test_id` | `rule_id` | Check identifier |
| `checks[].status` | `status` | pass/warn/fail/unknown |
| `summary.hardening_index` | `auditless_hardening_index` | Custom field |
| `detail` | `_raw` or `message` | Detail text |

Suggested sourcetypes are `auditless:audit`, `auditless:report`, and
`auditless:webhook`. Set `app=auditless` on every event.

## Webhook payloads

Schedule deliveries carry either `scan.completed` or `scan.digest` in the
`event` field. `scan.completed` includes `schedule_id`, `schedule_name`,
`host_id`, `report_id`, `hardening_before`, `hardening_after`, `fixed`,
and `regressed`. `scan.digest` adds `window_start`, `window_seconds`,
`runs`, `completed`, `failed`, and `hardening_min/max/avg`.

Map `event` to `event.action`, `host_id` to `auditless.host.id`, and
`report_id` to `auditless.report.id`. When `AUDITLESS_WEBHOOK_SECRET` is
set, verify `X-Auditless-Signature` (HMAC-SHA256 over the exact body)
before indexing; see `docs/WEBHOOK_VERIFICATION.md`.
