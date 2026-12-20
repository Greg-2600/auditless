# Chat and On-Call Notifiers

Scheduled scans always emit one Auditless event (`scan.completed` or
`scan.digest`). Generic webhook receivers get that payload unchanged. If the
webhook URL points at Slack, Microsoft Teams or PagerDuty, Auditless wraps the
event in the provider's native envelope automatically, so existing schedules
need no new configuration.

| Receiver | URL pattern | Envelope |
| --- | --- | --- |
| Slack incoming webhook | `hooks.slack.com/services/...` | `{"text": ...}` |
| Microsoft Teams | `*.webhook.office.com` | MessageCard |
| PagerDuty Events API v2 | `events.pagerduty.com/v2` | trigger |
| Anything else | any other URL | raw Auditless JSON |

Teams webhooks on `outlook.office.com` are detected too. PagerDuty URLs
must carry a `routing_key` query parameter; see below.

## Slack

Create an incoming webhook in Slack and pass its URL as the schedule's
`webhook_url`. Auditless posts a one-line summary with the hardening-index
movement and fixed/regressed counts.

```bash
api.create_schedule(
    host_id,
    "nightly",
    "0 3 * * *",
    webhook_url="https://hooks.slack.com/services/T000/B000/XXXX",
    notify_on="regression",
)
```

## Microsoft Teams

Use the incoming-webhook URL from the Teams channel connector. Auditless posts
a MessageCard with a green, amber or red theme depending on severity.

## PagerDuty

PagerDuty's Events API v2 endpoint is fixed, so its routing key is carried in
the URL query string. The URL is stored encrypted with the rest of the
webhook URL and is never returned by the API or written to logs.

```text
https://events.pagerduty.com/v2/enqueue?routing_key=YOUR_ROUTING_KEY
```

A digest or regression event becomes a `trigger` with a stable `dedup_key` of
`auditless:<schedule-id>`, so repeated runs update the same incident instead
of opening a new one. The summary, severity and aggregate metrics are sent as
PagerDuty custom details. `routing_key` is required: without it the URL falls
back to the generic payload rather than silently dropping an alert.

## Signing

When `AUDITLESS_WEBHOOK_SECRET` is set, the HMAC signature still covers the
exact provider-specific body that is sent. Slack, Teams and PagerDuty ignore
the extra `X-Auditless-Signature` header; generic receivers can verify it as
described in [WEBHOOK_VERIFICATION.md](WEBHOOK_VERIFICATION.md).

## Maintenance windows

Scheduled alerts can be quieted during planned work without skipping the
scan or its persisted report. Configure recurring UTC windows in
`AUDITLESS_MAINTENANCE_WINDOWS` as semicolon-separated `DAYS HH:MM-HH:MM`
entries:

```bash
AUDITLESS_MAINTENANCE_WINDOWS="sat,sun 02:00-05:00;mon-fri 23:00-00:30"
```

`DAYS` accepts `daily`/`*`, day names, ranges and comma lists; overnight
windows include the next day's early minutes. While a window is active,
webhook delivery is suppressed and recorded as an `alert.suppressed`
audit event, and digest delivery is retried after the window ends.
`GET /api/scheduler/status` shows configured windows, the active window
and any configuration error. Invalid configuration is ignored so alerts
fail open rather than silently disappearing.
