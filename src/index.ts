/**
 * `react-hook-form-paymos` — 100% browser-safe default entrypoint.
 *
 * Exports:
 * - React Hook Form v7 resolvers (`paymosInvoiceResolver`, `paymosWithdrawalResolver`,
 *   `paymosRefundResolver`, `paymosPaymentChannelResolver`, `paymosCancelReasonResolver`)
 * - Field-level React Hook Form `RegisterOptions` rule builders (`paymosAmountRules`,
 *   `paymosNetworkRules`, `paymosExternalOrderIdRules`, `paymosDestinationAddressRules`,
 *   `paymosCustomerFeePercentRules`, `paymosProductItemRules`, and more)
 * - RFC 9457 Problem Details -> React Hook Form `setError` mapper (`applyPaymosProblemToForm`)
 * - Pure React checkout & form components (`PaymosInvoiceFieldset`, `PaymosCurrencySelect`,
 *   `PaymosNetworkSelect`, `PaymosAmountInput`, `PaymosCheckoutRedirectButton`)
 * - Canonical Paymos domain catalog, decimal/address/checkout-URL validators, and O(N) `PaymosRedactor`
 *
 * ZERO `node:*`, `Buffer`, or `process` imports. ZERO API secrets in browser bundles.
 * Server-side HMAC-SHA256 signing, BFF client, and webhook verification live strictly under
 * `react-hook-form-paymos/server`.
 */

export * from "./catalog.js";
export * from "./types.js";
export * from "./redactor.js";
export * from "./problemDetails.js";
export * from "./resolver.js";
export * from "./rules.js";
export * from "./components.js";
