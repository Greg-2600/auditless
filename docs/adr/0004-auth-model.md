# 0004 — Bearer tokens are the dashboard authentication model

- Status: Accepted
- Date: 2026-12-07

## Context

The dashboard started as a loopback-only tool with no login. Operators
then began exposing it through reverse proxies and automating it from
CI. Cookie sessions would add CSRF, session storage, and browser login
flows that do not fit a machine-first API.

## Decision

Authenticate API requests with bearer tokens:

- `AUDITLESS_TOKEN` is the deployment-wide fallback token and maps to
  the actor `env-token`.
- Named tokens are created through the API and stored as SHA-256
  hashes. The plaintext is returned exactly once; list responses expose
  only metadata and `last_used`.
- Token comparisons use `hmac.compare_digest` so verification does not
  leak timing information.
- With no token configured and no stored tokens, the historical
  loopback-only mode remains available with the actor `anonymous`.
- The server binds to `127.0.0.1` by default. Binding to a non-loopback
  address prints an explicit warning to put authentication and TLS in
  front of it.

There are no cookie sessions, so the dashboard does not need CSRF
tokens. The browser UI keeps the token in session storage only.

## Consequences

- Every guarded route shares one dependency, which keeps coverage
  uniform and easy to audit.
- Tokens can be revoked without restarting the server.
- A reverse proxy can add SSO or mTLS in front without changing the
  application protocol.
- Plaintext tokens must never be logged, rendered in HTML, or returned
  after creation; tests enforce that boundary.
