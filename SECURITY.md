# Security Policy

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected version of `react-hook-form-paymos` and Node.js / React / React Hook Form versions.
- Minimal reproduction steps or test vector.
- Impact assessment.

Paymos Labs acknowledges reports promptly and coordinates responsible disclosure.

## Security Boundaries

- **Browser Entrypoint (`react-hook-form-paymos`)**: 100% browser-safe with zero `node:*`, `Buffer`, or `process` imports. Paymos API keys (`pk_*`, `rk_*`), signing secrets (`sk_*`), and webhook secrets (`whsec_*`) MUST NEVER be embedded in frontend bundles or browser form state.
- **Server Entrypoint (`react-hook-form-paymos/server`)**: Keep all Paymos HMAC-SHA256 signing, Merchant API BFF calls, and `X-Webhook-Signature` verification strictly on your server.
- **Hosted Checkout URL Validation**: `PaymosCheckoutRedirectButton` and invoice sanitizers strictly validate `payment_url` against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` bound to the exact `invoice_id`.
- **RFC 9457 Problem Details**: Error mappers scrub secrets and guard against prototype-polluting keys (`__proto__`, `constructor`, `prototype`) before calling React Hook Form `setError`.
