# Changelog

All notable changes to `react-hook-form-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Browser-safe React Hook Form v7 resolvers (`paymosInvoiceResolver`, `paymosWithdrawalResolver`, `paymosRefundResolver`, `paymosPaymentChannelResolver`, `paymosCancelReasonResolver`) enforcing exact Paymos Merchant API v1 domain rules.
- Field-level React Hook Form `RegisterOptions` rule builders (`paymosAmountRules`, `paymosNetworkRules`, `paymosExternalOrderIdRules`, `paymosDestinationAddressRules`, `paymosCustomerFeePercentRules`, `paymosProductItemRules`).
- Pure `React.createElement` checkout and form components (`PaymosInvoiceFieldset`, `PaymosCurrencySelect`, `PaymosNetworkSelect`, `PaymosAmountInput`, `PaymosCheckoutRedirectButton`) with strict Hosted Checkout URL allowlist validation bound to `invoice_id`.
- RFC 9457 Problem Details parser, formatter, and `applyPaymosProblemToForm` mapper to React Hook Form `setError` with secret redaction and prototype-pollution guards.
- Strictly O(N) browser-safe secret redactor (`PaymosRedactor` / `redactSecrets` / `sanitizeForDisplay`).
- Server-only `react-hook-form-paymos/server` entrypoint with `PaymosMerchantSigner` (20/20 `contract.json` conformance vectors), `PaymosServerBffClient` (SSRF protection, proxy bypass, 1 MiB response cap), constant-time dual-secret `verifyPaymosWebhook` & `createPaymosWebhookHandler`, bounded O(1) TTL replay store with 128-bit CSPRNG lease ownership tokens, and invoice reorg/paid-late reconciler.
