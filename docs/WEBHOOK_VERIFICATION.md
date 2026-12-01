# Webhook Signature Verification

Auditless can sign every scheduled-scan webhook so receivers can reject
forged or modified deliveries before parsing them.

## Enable signing

Set a strong secret on the Auditless server that runs the scheduler:

```bash
export AUDITLESS_WEBHOOK_SECRET="$(openssl rand -hex 32)"
```

When the variable is set, every webhook POST includes:

```text
X-Auditless-Signature: sha256=<hex digest>
```

The digest is HMAC-SHA256 over the exact request body bytes, keyed with
`AUDITLESS_WEBHOOK_SECRET`. The header is absent when signing is off, so
receivers should require it explicitly when they expect signed traffic.

## Verify before parsing

Pull the raw body bytes first, then compare in constant time:

```python
import hashlib
import hmac

secret = b"same value as AUDITLESS_WEBHOOK_SECRET"
raw_body = request.get_data()  # exact bytes, before JSON decoding
expected = "sha256=" + hmac.new(secret, raw_body, hashlib.sha256).hexdigest()
provided = request.headers.get("X-Auditless-Signature", "")
if not hmac.compare_digest(expected, provided):
    abort(401)
payload = json.loads(raw_body)
```

Node.js equivalent using the untouched body string:

```javascript
const crypto = require("crypto");

const expected =
  "sha256=" +
  crypto.createHmac("sha256", process.env.AUDITLESS_WEBHOOK_SECRET)
    .update(rawBody)
    .digest("hex");
const provided = req.get("X-Auditless-Signature") || "";
if (
  provided.length !== expected.length ||
  !crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected))
) {
  res.status(401).end();
  return;
}
```

## Operational notes

- Rotate the secret by updating the environment and restarting the
  server; deliveries in flight may still use the previous value.
- The signature covers the body only. If replay protection matters,
  reject duplicate `report_id` values or add a timestamp at the receiver.
- Never log the secret or the full signature header at rest.
