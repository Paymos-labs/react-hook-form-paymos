# react-hook-form-paymos

Zero-runtime-dependency [React Hook Form v7](https://react-hook-form.com/) resolvers, field-level `RegisterOptions` rule builders, RFC 9457 Problem Details error mappers, pure React checkout components, and server-side HMAC-SHA256 BFF & webhook verification utilities for [Paymos](https://paymos.io/).

## Highlights

- **100% browser-safe default entrypoint (`react-hook-form-paymos`)** — zero `node:*`, `Buffer`, or `process` imports and zero API secrets in browser bundles.
- **Zero runtime dependencies** — `"dependencies": {}` with `react` (`>=18 <20`) and `react-hook-form` (`^7`) as `peerDependencies`. Dual ESM + CJS with purely structural TypeScript declarations.
- **Exact Paymos Merchant API v1 validation**:
  - **50 invoice currencies**: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals), gold-backed `XAUT` (6 invoice decimals, strictly separate from stablecoins), and **45 ISO 4217 fiat currencies** (`0` dp: `JPY`, `KRW`, `VND`, `CLP`; `3` dp: `BHD`, `KWD`; `2` dp: remaining 39).
  - **String-only decimal amounts**: rejects JavaScript numbers, floating-point values, zero, negative values, and excess fractional precision.
  - **Exact network rules**: **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) vs **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only). `network` is strictly forbidden on fiat invoices and validated against asset compatibility on crypto invoices.
  - **Per-family destination address validation**: EVM (`0x` + 40 hex), TRON (`T` + 33 Base58), TON (raw workchain-0 `0:` + 64 hex or 48-char mainnet `EQ`/`UQ` Base64/Base64url with CRC16-CCITT verification), and Solana (32-byte Base58).
  - **Line-item (`useFieldArray`) validation**: `products[]` (`1..50` items, `null` allowed, non-negative `unit_amount` up to 18 decimals, whitespace-only `description` omitted).
  - **Case-sensitive `wgt_` prefix rule**: rejects lowercase `wgt_*` on invoice `external_order_id` (`1..128` chars) while permitting uppercase `WGT_*`, and allows `1..200` chars without a `wgt_` ban on withdrawals and refunds.
- **RFC 9457 Problem Details -> `setError` mapper (`applyPaymosProblemToForm`)** — maps both flat (`field` + `detail`) and multi-field (`errors: [...]`) Paymos error payloads onto React Hook Form field paths (normalizing `products[i].title` -> `products.i.title`) plus `root.paymos`, with built-in secret scrubbing and prototype-pollution guards.
- **Pure React (`React.createElement`) components** — `PaymosInvoiceFieldset`, `PaymosCurrencySelect`, `PaymosNetworkSelect`, `PaymosAmountInput`, and fail-closed `PaymosCheckoutRedirectButton` (strictly locked to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` bound to `invoiceId`).
- **Server-only BFF & webhook entrypoint (`react-hook-form-paymos/server`)** — `PaymosMerchantSigner` (`Authorization: HMAC-SHA256 {api_key}:{signature}` + `X-Request-Timestamp`), `PaymosServerBffClient` (SSRF-protected direct transport bypassing proxy env vars, `<= 1 MiB` response cap, `GET /v1/time` unsigned, `GET /v1/balances` top-level JSON array, `confirmed_from`-bound deposit pagination), and `createPaymosWebhookHandler` (constant-time dual-secret HMAC-SHA256, `405`/`413`/`415`/`400`/`401`/`403`/`409` precedence, bounded O(1) TTL replay store with 128-bit lease tokens, and reorg-safe invoice lifecycle transitions).

## About Paymos

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up:

- **Incoming fee**: 1.0% standard, down to 0.3% on request for high-volume merchants, with configurable `0-100%` integer `customer_fee_percent` pass-through ([Pricing](https://paymos.io/pricing)).
- **Withdrawals**: 0% Paymos withdrawal commission (disclosed subsidised network fee only).
- **Single API host**: `https://api.paymos.io` serves both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) ([Testing](https://paymos.io/docs/testing)).

## Installation

```bash
npm install react-hook-form-paymos react react-hook-form
```

## Quick Start (Browser Form + Resolver + RFC 9457 Error Mapping)

```tsx
import { useState } from "react";
import { useForm } from "react-hook-form";
import {
  applyPaymosProblemToForm,
  PaymosCheckoutRedirectButton,
  PaymosInvoiceFieldset,
  paymosInvoiceResolver,
  type PaymosCreateInvoiceFormValues,
} from "react-hook-form-paymos";

export function CheckoutInvoiceForm() {
  const [created, setCreated] = useState<{ invoice_id: string; payment_url: string } | null>(null);

  const {
    control,
    watch,
    handleSubmit,
    setError,
    formState: { errors, isSubmitting },
  } = useForm<PaymosCreateInvoiceFormValues>({
    resolver: paymosInvoiceResolver(),
    defaultValues: {
      project_id: "prj_demo",
      currency: "USD",
      amount: "49.99",
      network: "",
      external_order_id: "order-1001",
    },
  });

  const selectedCurrency = watch("currency");

  const onSubmit = handleSubmit(async (values) => {
    const res = await fetch("/api/paymos/invoices", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(values),
    });

    if (!res.ok) {
      const problem = await res.json();
      applyPaymosProblemToForm(problem, setError);
      return;
    }

    const invoice = await res.json();
    setCreated({ invoice_id: invoice.invoice_id, payment_url: invoice.payment_url });
  });

  return (
    <form onSubmit={onSubmit}>
      <PaymosInvoiceFieldset
        control={control}
        errors={errors}
        selectedCurrency={selectedCurrency}
        legend="Create Paymos Invoice"
        showCustomerFeePercent
      />
      <button type="submit" disabled={isSubmitting}>
        Create Invoice
      </button>

      {created && (
        <PaymosCheckoutRedirectButton
          invoiceId={created.invoice_id}
          paymentUrl={created.payment_url}
          label="Pay on Paymos Hosted Checkout"
        />
      )}
    </form>
  );
}
```

## Field-Level `RegisterOptions` Rules

Every domain constraint is also available as standalone `RegisterOptions` for `register()` or `<Controller rules={...}>`:

```ts
import {
  paymosAmountRules,
  paymosCustomerFeePercentRules,
  paymosDestinationAddressRules,
  paymosExternalOrderIdRules,
  paymosNetworkRules,
  paymosProductItemRules,
} from "react-hook-form-paymos";

const amountRules = paymosAmountRules((form) => form.currency);
const networkRules = paymosNetworkRules((form) => form.currency, "deposit");
const orderIdRules = paymosExternalOrderIdRules("invoice");
const addressRules = paymosDestinationAddressRules((form) => form.network);
const feeRules = paymosCustomerFeePercentRules();
const productRules = paymosProductItemRules();
```

## All 5 React Hook Form v7 Resolvers

| Resolver | Target Paymos Endpoint | Key Rules Enforced |
| --- | --- | --- |
| `paymosInvoiceResolver(options?)` | `POST /v1/invoices` | 50 currencies (45 fiats, 4 stablecoins 2dp, gold-backed `XAUT` 6dp), `network` forbidden on fiat, 13 deposit networks + asset matrix, `1..128` `external_order_id` with case-sensitive `wgt_` ban, strict integer `0..100` `customer_fee_percent`, `useFieldArray` `products[]` (`1..50`) |
| `paymosWithdrawalResolver()` | `POST /v1/withdrawals` | Exact 5-field schema (`project_id` rejected), 5 crypto assets, 11 withdrawal networks (rejects deposit-only `NEAR`/`SUI`), EVM/TRON/TON/SOL address validation, on-chain decimal precision, `1..200` `external_order_id` (no `wgt_` ban) |
| `paymosRefundResolver()` | `POST /v1/refunds` | Exact 3-field schema (`invoice_id`, `mode: "full" \| "overpayment"`, `external_order_id` `1..200`), rejects server-calculated `amount`/`currency`/`network`/`destination_address`/`address`/`parts` |
| `paymosPaymentChannelResolver(options?)` | `POST /v1/payment-channels` | Exact 2-field schema (`project_id`, `external_id` `1..128`) |
| `paymosCancelReasonResolver()` | `POST /v1/invoices/{id}/cancel` & `POST /v1/withdrawals/{id}/cancel` | Exact `{ reason }` (`1..500` UTF-16 code units) |

## Server-Only BFF Client & Webhook Handler (`react-hook-form-paymos/server`)

Never expose Paymos API keys (`pk_*`, `sk_*`, `rk_*`, `rs_*`) or webhook secrets in browser code. Import server helpers strictly from `react-hook-form-paymos/server`:

```ts
import {
  createPaymosServerBffClient,
  createPaymosWebhookHandler,
} from "react-hook-form-paymos/server";

const paymos = createPaymosServerBffClient({
  payment: {
    apiKey: process.env.PAYMOS_PAYMENT_API_KEY!,
    apiSecret: process.env.PAYMOS_PAYMENT_API_SECRET!,
  },
  payout: {
    apiKey: process.env.PAYMOS_PAYOUT_API_KEY!,
    apiSecret: process.env.PAYMOS_PAYOUT_API_SECRET!,
  },
});

// Forward validated form payload from your BFF route handler:
async function handleCreateInvoice(rawBody: string) {
  try {
    const body = paymos.parseBffRequestBody(rawBody);
    const invoice = await paymos.createInvoice(body as never);
    return { status: 201, body: JSON.stringify(invoice) };
  } catch (caught) {
    // Returns hardened RFC 9457 application/problem+json ready for applyPaymosProblemToForm()
    return paymos.toProblemDetailsResponse(caught);
  }
}

// Hardened webhook handler (constant-time dual-secret HMAC, 405/413/415/400/401/403/409):
export const webhook = createPaymosWebhookHandler({
  secrets: [process.env.PAYMOS_WEBHOOK_SECRET!],
  expectedEnvironment: "live",
  onEvent: async (envelope) => {
    // Handle verified Paymos webhook event
    void envelope;
  },
});
```

## Documentation Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)

## License

MIT © Paymos Labs
