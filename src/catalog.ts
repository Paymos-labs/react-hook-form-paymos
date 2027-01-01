/**
 * Canonical Paymos Merchant API v1 catalog:
 * - Hosts, headers, and transport bounds
 * - 4 stablecoins (USDT, USDC, USD1, DAI; 2 invoice dp) strictly separated from
 *   gold-backed XAUT (6 invoice dp)
 * - 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks
 *   (NEAR and SUI are deposit-only)
 * - Exact mainnet asset-to-network compatibility and on-chain token decimals
 * - 45 ISO 4217 fiat currencies with exact minor-unit decimals (0, 2, or 3 dp)
 * - Pure browser-safe withdrawal destination address validators (EVM, TRON, TON, SOL)
 * - 9 canonical invoice statuses with reorg rewind support and terminal immutability
 * - 7 withdrawal statuses, 2 refund modes, 18 webhook events, RFC 9457 error categories
 * - Fixed-decimal string amount validation and strict Hosted Checkout URL allowlist
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero Buffer/process).
 *
 * Paymos (https://paymos.io/) is a custodial crypto payment processor with
 * unified double-entry merchant balances per asset and self-serve onboarding
 * with no KYC/KYB gating Sandbox or Production at sign-up.
 */

import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
} from "./redactor.js";

export const PACKAGE_NAME = "react-hook-form-paymos" as const;
export const PACKAGE_VERSION = "1.0.1" as const;

/** Canonical User-Agent header value (prefixed with `paymos-` per contract). */
export const PAYMOS_USER_AGENT = `paymos-react-hook-form/${PACKAGE_VERSION}` as const;

/** Single shared Paymos Merchant API host for both Production and Sandbox. */
export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;

/** Canonical Paymos Hosted Checkout origin (`https://checkout.paymos.io/invoice/{id}`). */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io" as const;

/** Canonical Paymos short Hosted Checkout origin (`https://pay.paymos.io/i/{id}`). */
export const PAYMOS_PAY_ORIGIN = "https://pay.paymos.io" as const;

/** Canonical Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = "https://app.paymos.io" as const;

/** Canonical Paymos RFC 9457 ProblemDetails `type` base URI. */
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

/** Canonical unsigned public system-time endpoint path. */
export const PAYMOS_TIME_PATH = "/v1/time" as const;

/** Canonical HTTP Authorization scheme for signed Paymos Merchant API requests. */
export const PAYMOS_AUTH_SCHEME = "HMAC-SHA256" as const;

/** Canonical request Unix timestamp header for signed Paymos Merchant API requests. */
export const PAYMOS_REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;

/** Canonical webhook HMAC signature header (`t={unix},v1={64-lower-hex}[,v1=...]`). */
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/** Transport and webhook safety bounds. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const MAX_WEBHOOK_PAYLOAD_BYTES = MAX_PAYLOAD_BYTES;
export const MAX_ROTATION_SECRETS = 8;
export const MIN_UNIX_TIMESTAMP_SECONDS = 1;
export const MAX_UNIX_TIMESTAMP_SECONDS = 999_999_999_999; // max 12-digit Unix seconds

/**
 * Supported Paymos stablecoins (4 assets, 2 invoice decimal places).
 * Gold-backed `XAUT` is strictly separate in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"] as const);

/** Supported Paymos gold-backed asset (1 asset, 6 invoice decimal places). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"] as const);

/**
 * All 5 accepted Paymos crypto settlement assets:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
 */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const);

/** Canonical invoice decimal precision per crypto asset (2dp stablecoins, 6dp gold-backed XAUT). */
export const PAYMOS_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
} as const);

/** All 13 mainnet networks supported for invoice deposits (`NEAR` and `SUI` are deposit-only). */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const);

/**
 * All 11 mainnet networks supported for withdrawals and Payment Channels.
 * Deposit-only networks (`NEAR`, `SUI`) are excluded.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const);

/** Alias of the 11 canonical mainnet Payment Channel networks (`NEAR` and `SUI` excluded). */
export const PAYMOS_PAYMENT_CHANNEL_NETWORKS = PAYMOS_WITHDRAWAL_NETWORKS;

/** Mainnet networks accepted for invoice deposits only. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"] as const);

/** EVM withdrawal/deposit networks using 0x + 40 hex character addresses. */
export const PAYMOS_EVM_NETWORKS = Object.freeze([
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "AVAX",
  "PLASMA",
] as const);

/** Signed negative chain IDs assigned to non-EVM networks in Paymos. */
export const PAYMOS_SIGNED_NON_EVM_CHAIN_IDS = Object.freeze({
  TON: -239,
  SOL: -2,
  NEAR: -15,
  SUI: -21,
} as const);

/** Complete canonical Paymos chain ID mapping across all 13 mainnet networks. */
export const PAYMOS_NETWORK_CHAIN_IDS = Object.freeze({
  ERC20: 1,
  BEP20: 56,
  POLYGON: 137,
  ARBITRUM: 42161,
  OPTIMISM: 10,
  BASE: 8453,
  AVAX: 43114,
  PLASMA: 9745,
  TRC20: 728126428,
  TON: -239,
  SOL: -2,
  NEAR: -15,
  SUI: -21,
} as const);

/** Exact mainnet deposit network matrix per crypto settlement asset. */
export const PAYMOS_ASSET_DEPOSIT_NETWORKS: Readonly<
  Record<PaymosCryptoAsset, readonly PaymosDepositNetwork[]>
> = Object.freeze({
  USDT: Object.freeze([
    "TRC20",
    "BEP20",
    "ERC20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
  ] as const),
  USDC: Object.freeze([
    "ERC20",
    "BASE",
    "ARBITRUM",
    "OPTIMISM",
    "POLYGON",
    "BEP20",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
  ] as const),
  USD1: Object.freeze(["ERC20", "SOL"] as const),
  DAI: Object.freeze(["ERC20"] as const),
  XAUT: Object.freeze(["ERC20"] as const),
});

/** Exact mainnet withdrawal network matrix per crypto settlement asset (deposit-only NEAR/SUI excluded). */
export const PAYMOS_ASSET_WITHDRAWAL_NETWORKS: Readonly<
  Record<PaymosCryptoAsset, readonly PaymosWithdrawalNetwork[]>
> = Object.freeze({
  USDT: Object.freeze([
    "TRC20",
    "BEP20",
    "ERC20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
  ] as const),
  USDC: Object.freeze([
    "ERC20",
    "BASE",
    "ARBITRUM",
    "OPTIMISM",
    "POLYGON",
    "BEP20",
    "AVAX",
    "SOL",
  ] as const),
  USD1: Object.freeze(["ERC20", "SOL"] as const),
  DAI: Object.freeze(["ERC20"] as const),
  XAUT: Object.freeze(["ERC20"] as const),
});

/** Exact on-chain token decimal precision per (asset, network) pair used for withdrawals. */
export const PAYMOS_TOKEN_ONCHAIN_DECIMALS: Readonly<
  Record<PaymosCryptoAsset, Readonly<Partial<Record<PaymosDepositNetwork, number>>>>
> = Object.freeze({
  USDT: Object.freeze({
    TRC20: 6,
    BEP20: 18,
    ERC20: 6,
    POLYGON: 6,
    ARBITRUM: 6,
    OPTIMISM: 6,
    TON: 6,
    AVAX: 6,
    SOL: 6,
    NEAR: 6,
    PLASMA: 6,
  }),
  USDC: Object.freeze({
    ERC20: 6,
    BASE: 6,
    ARBITRUM: 6,
    OPTIMISM: 6,
    POLYGON: 6,
    BEP20: 18,
    AVAX: 6,
    SOL: 6,
    NEAR: 6,
    SUI: 6,
  }),
  USD1: Object.freeze({
    ERC20: 18,
    SOL: 6,
  }),
  DAI: Object.freeze({
    ERC20: 18,
  }),
  XAUT: Object.freeze({
    ERC20: 6,
  }),
});

/** Human-readable labels for the 13 canonical mainnet networks. */
export const PAYMOS_NETWORK_DISPLAY_NAMES = Object.freeze({
  TRC20: "Tron (TRC20)",
  ERC20: "Ethereum (ERC20)",
  BEP20: "BNB Smart Chain (BEP20)",
  POLYGON: "Polygon",
  ARBITRUM: "Arbitrum",
  OPTIMISM: "Optimism",
  BASE: "Base",
  TON: "TON",
  AVAX: "Avalanche",
  SOL: "Solana",
  NEAR: "NEAR",
  SUI: "Sui",
  PLASMA: "Plasma",
} as const);

/**
 * Exact 45 ISO 4217 fiat currencies supported for Paymos invoice pricing,
 * mapped to exact minor-unit decimals (4 zero-decimal, 2 three-decimal, 39 two-decimal).
 */
export const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  // Zero-decimal fiat currencies (4)
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  // Three-decimal fiat currencies (2)
  BHD: 3,
  KWD: 3,
  // Two-decimal fiat currencies (39)
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

/** All 45 supported ISO 4217 fiat currency codes. */
export const PAYMOS_FIAT_CURRENCIES: readonly PaymosFiatCurrency[] = Object.freeze(
  Object.keys(PAYMOS_FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** Zero-decimal ISO 4217 fiat currencies (4). */
export const PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES = Object.freeze([
  "JPY",
  "KRW",
  "VND",
  "CLP",
] as const);

/** Three-decimal ISO 4217 fiat currencies (2). */
export const PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES = Object.freeze(["BHD", "KWD"] as const);

/** All 50 supported Paymos invoice pricing currencies (5 crypto assets + 45 ISO 4217 fiats). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const);

/** Combined minor-unit decimal map for all 50 supported Paymos invoice currencies. */
export const PAYMOS_CURRENCY_DECIMALS = Object.freeze({
  ...PAYMOS_ASSET_DECIMALS,
  ...PAYMOS_FIAT_MINOR_UNITS,
} as const);

/** Exact 9 canonical Paymos wire invoice statuses. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Human-readable display labels for the 9 canonical wire invoice statuses. */
export const PAYMOS_INVOICE_STATUS_LABELS = Object.freeze({
  awaiting_client: "Awaiting client",
  awaiting_payment: "Awaiting payment",
  confirming: "Confirming",
  underpaid_waiting: "Underpaid (waiting)",
  paid: "Paid",
  paid_over: "Paid over",
  underpaid: "Underpaid",
  expired: "Expired",
  cancelled: "Cancelled",
} as const);

/** Terminal invoice statuses (5) that MUST NEVER regress to open statuses. */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = Object.freeze([
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Settled terminal invoice statuses (2). */
export const PAYMOS_SETTLED_INVOICE_STATUSES = Object.freeze(["paid", "paid_over"] as const);

/** Terminal statuses eligible to carry a write-once `paid_late_at` timestamp. */
export const PAYMOS_PAID_LATE_ELIGIBLE_STATUSES = Object.freeze([
  "expired",
  "underpaid",
  "cancelled",
] as const);

/** Non-terminal (open) invoice statuses (4). */
export const PAYMOS_OPEN_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
] as const);

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const);

/** Canonical Paymos Payment Channel statuses (3). */
export const PAYMOS_PAYMENT_CHANNEL_STATUSES = Object.freeze([
  "active",
  "blocked",
  "provisioning",
] as const);

/** Canonical Paymos refund modes (2). */
export const PAYMOS_REFUND_MODES = Object.freeze(["full", "overpayment"] as const);

/** Fields explicitly rejected on `POST /v1/refunds` (refund amounts and routing are server-calculated). */
export const PAYMOS_REFUND_FORBIDDEN_FIELDS = Object.freeze([
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const);

/** Canonical Paymos HTTP status-to-error category mapping from `contract.json`. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: "validation",
  401: "authentication",
  403: "permission",
  404: "not_found",
  409: "conflict",
  410: "gone",
  429: "rate_limit",
  500: "server",
  503: "unavailable",
} as const);

/** Frozen canonical Paymos product and protocol metadata catalog. */
export const PAYMOS_CATALOG = Object.freeze({
  model: "custodial" as const,
  apiBaseUrl: PAYMOS_API_BASE_URL,
  checkoutOrigins: Object.freeze([PAYMOS_CHECKOUT_ORIGIN, PAYMOS_PAY_ORIGIN] as const),
  appOrigin: PAYMOS_APP_ORIGIN,
  authScheme: PAYMOS_AUTH_SCHEME,
  requestTimestampHeader: PAYMOS_REQUEST_TIMESTAMP_HEADER,
  webhookSignatureHeader: PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  problemTypeBase: PAYMOS_PROBLEM_TYPE_BASE,
  fees: Object.freeze({
    incomingStandardPercent: "1.0%" as const,
    incomingHighVolumeFloorPercent: "0.3%" as const,
    payerPassThroughRange: "0-100%" as const,
    withdrawalPaymosCommission:
      "0% Paymos withdrawal commission (disclosed subsidised network fee only)" as const,
  }),
  onboarding:
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up." as const,
  assetsSummary: "4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT" as const,
  stablecoins: PAYMOS_STABLECOINS,
  goldBackedAssets: PAYMOS_GOLD_BACKED_ASSETS,
  cryptoAssets: PAYMOS_CRYPTO_ASSETS,
  assetDecimals: PAYMOS_ASSET_DECIMALS,
  depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
  withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
  paymentChannelNetworks: PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  depositOnlyNetworks: PAYMOS_DEPOSIT_ONLY_NETWORKS,
  assetDepositNetworks: PAYMOS_ASSET_DEPOSIT_NETWORKS,
  assetWithdrawalNetworks: PAYMOS_ASSET_WITHDRAWAL_NETWORKS,
  tokenOnchainDecimals: PAYMOS_TOKEN_ONCHAIN_DECIMALS,
  signedNonEvmChainIds: PAYMOS_SIGNED_NON_EVM_CHAIN_IDS,
  networkChainIds: PAYMOS_NETWORK_CHAIN_IDS,
  fiatCurrencies: PAYMOS_FIAT_CURRENCIES,
  fiatMinorUnits: PAYMOS_FIAT_MINOR_UNITS,
  zeroDecimalFiatCurrencies: PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  threeDecimalFiatCurrencies: PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  currencies: PAYMOS_CURRENCIES,
  currencyDecimals: PAYMOS_CURRENCY_DECIMALS,
  invoiceStatuses: PAYMOS_INVOICE_STATUSES,
  terminalInvoiceStatuses: PAYMOS_TERMINAL_INVOICE_STATUSES,
  settledInvoiceStatuses: PAYMOS_SETTLED_INVOICE_STATUSES,
  paidLateEligibleStatuses: PAYMOS_PAID_LATE_ELIGIBLE_STATUSES,
  openInvoiceStatuses: PAYMOS_OPEN_INVOICE_STATUSES,
  withdrawalStatuses: PAYMOS_WITHDRAWAL_STATUSES,
  paymentChannelStatuses: PAYMOS_PAYMENT_CHANNEL_STATUSES,
  refundModes: PAYMOS_REFUND_MODES,
  webhookEvents: PAYMOS_WEBHOOK_EVENTS,
  invoiceWebhookEvents: PAYMOS_INVOICE_WEBHOOK_EVENTS,
  withdrawalWebhookEvents: PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  paymentChannelWebhookEvents: PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  httpErrorCategories: PAYMOS_HTTP_ERROR_CATEGORIES,
  docs: Object.freeze({
    homepage: "https://paymos.io/" as const,
    pricing: "https://paymos.io/pricing" as const,
    overview: "https://paymos.io/docs/overview" as const,
    serverSdks: "https://paymos.io/docs/server-sdks" as const,
    supportedCurrencies: "https://paymos.io/docs/supported-currencies" as const,
    webhooks: "https://paymos.io/docs/webhooks" as const,
    webhookVerify: "https://paymos.io/docs/webhooks/verify" as const,
    testing: "https://paymos.io/docs/testing" as const,
    errorCodes: "https://paymos.io/docs/errors/codes" as const,
  }),
});

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosPaymentChannelNetwork = PaymosWithdrawalNetwork;
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosEvmNetwork = (typeof PAYMOS_EVM_NETWORKS)[number];
export type PaymosFiatCurrency = keyof typeof PAYMOS_FIAT_MINOR_UNITS;
export type PaymosCurrency = PaymosCryptoAsset | PaymosFiatCurrency;
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosSettledInvoiceStatus = (typeof PAYMOS_SETTLED_INVOICE_STATUSES)[number];
export type PaymosPaidLateEligibleStatus = (typeof PAYMOS_PAID_LATE_ELIGIBLE_STATUSES)[number];
export type PaymosOpenInvoiceStatus = (typeof PAYMOS_OPEN_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosPaymentChannelStatus = (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});
export type PaymosHttpErrorCategory =
  (typeof PAYMOS_HTTP_ERROR_CATEGORIES)[keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const EVM_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_EVM_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);
const SETTLED_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_SETTLED_INVOICE_STATUSES);
const PAID_LATE_ELIGIBLE_STATUS_SET: ReadonlySet<string> = new Set(
  PAYMOS_PAID_LATE_ELIGIBLE_STATUSES,
);
const WITHDRAWAL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_STATUSES);
const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_PAYMENT_CHANNEL_STATUSES);
const REFUND_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_MODES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
const INVOICE_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_WEBHOOK_EVENTS);

export function isPaymosStablecoin(value: unknown): value is PaymosStablecoin {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: unknown): value is PaymosGoldBackedAsset {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: unknown): value is PaymosCryptoAsset {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: unknown): value is PaymosFiatCurrency {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosCurrency(value: unknown): value is PaymosCurrency {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: unknown): value is PaymosDepositNetwork {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: unknown): value is PaymosWithdrawalNetwork {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosPaymentChannelNetwork(
  value: unknown,
): value is PaymosPaymentChannelNetwork {
  return isPaymosWithdrawalNetwork(value);
}

export function isPaymosDepositOnlyNetwork(value: unknown): value is PaymosDepositOnlyNetwork {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosEvmNetwork(value: unknown): value is PaymosEvmNetwork {
  return typeof value === "string" && EVM_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: unknown): value is PaymosInvoiceStatus {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isTerminalInvoiceStatus(value: unknown): value is PaymosTerminalInvoiceStatus {
  return typeof value === "string" && TERMINAL_INVOICE_STATUS_SET.has(value);
}

export function isSettledInvoiceStatus(value: unknown): value is PaymosSettledInvoiceStatus {
  return typeof value === "string" && SETTLED_INVOICE_STATUS_SET.has(value);
}

export function isPaidLateEligibleStatus(value: unknown): value is PaymosPaidLateEligibleStatus {
  return typeof value === "string" && PAID_LATE_ELIGIBLE_STATUS_SET.has(value);
}

export function isPaymosWithdrawalStatus(value: unknown): value is PaymosWithdrawalStatus {
  return typeof value === "string" && WITHDRAWAL_STATUS_SET.has(value);
}

export function isPaymosPaymentChannelStatus(
  value: unknown,
): value is PaymosPaymentChannelStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_STATUS_SET.has(value);
}

export function isPaymosRefundMode(value: unknown): value is PaymosRefundMode {
  return typeof value === "string" && REFUND_MODE_SET.has(value);
}

export function isKnownPaymosWebhookEvent(value: unknown): value is PaymosKnownWebhookEventType {
  return typeof value === "string" && WEBHOOK_EVENT_SET.has(value);
}

export function isPaymosInvoiceWebhookEvent(
  value: unknown,
): value is PaymosInvoiceWebhookEventType {
  return typeof value === "string" && INVOICE_WEBHOOK_EVENT_SET.has(value);
}

/**
 * Returns the compatible mainnet networks for a given Paymos crypto asset.
 * For fiat currencies, returns an empty array because `network` MUST be omitted on fiat invoices.
 */
export function getCompatibleNetworksForAsset(
  currency: string,
  kind: "deposit" | "withdrawal" = "deposit",
): readonly PaymosDepositNetwork[] {
  if (!isPaymosCryptoAsset(currency)) {
    return Object.freeze([]);
  }
  return kind === "withdrawal"
    ? PAYMOS_ASSET_WITHDRAWAL_NETWORKS[currency]
    : PAYMOS_ASSET_DEPOSIT_NETWORKS[currency];
}

/**
 * Checks whether a crypto asset is supported on the specified network for deposit or withdrawal.
 */
export function isAssetCompatibleWithNetwork(
  currency: string,
  network: string,
  kind: "deposit" | "withdrawal" = "deposit",
): boolean {
  if (!isPaymosCryptoAsset(currency)) {
    return false;
  }
  const allowed = getCompatibleNetworksForAsset(currency, kind);
  return allowed.includes(network as PaymosDepositNetwork);
}

/**
 * Returns exact minor-unit decimal places for any supported Paymos invoice currency
 * (0, 2, or 3 for fiats; 2 for the 4 stablecoins; 6 for gold-backed XAUT).
 */
export function getCurrencyDecimals(currency: string): number {
  if (!isPaymosCurrency(currency)) {
    throw new RangeError(
      `Unsupported Paymos currency "${currency}". Expected one of the 5 crypto assets or 45 ISO 4217 fiats.`,
    );
  }
  return PAYMOS_CURRENCY_DECIMALS[currency];
}

/**
 * Returns exact on-chain decimal places for a (crypto asset, withdrawal network) pair.
 */
export function getWithdrawalTokenDecimals(currency: string, network: string): number {
  if (!isPaymosCryptoAsset(currency)) {
    throw new RangeError(
      `Unsupported Paymos withdrawal currency "${currency}". Expected USDT, USDC, USD1, DAI, or XAUT.`,
    );
  }
  if (!isPaymosWithdrawalNetwork(network)) {
    if (isPaymosDepositOnlyNetwork(network)) {
      throw new RangeError(
        `Network "${network}" is deposit-only and not supported for Paymos withdrawals.`,
      );
    }
    throw new RangeError(`Unsupported Paymos withdrawal network "${network}".`);
  }
  const decimals = PAYMOS_TOKEN_ONCHAIN_DECIMALS[currency][network];
  if (typeof decimals !== "number") {
    throw new RangeError(
      `Asset "${currency}" is not supported on withdrawal network "${network}".`,
    );
  }
  return decimals;
}

/**
 * Returns whether an invoice status transition is a valid blockchain-reorg rewind.
 * Per Paymos `Invoice` domain rules, only `confirming -> awaiting_payment` and
 * `underpaid_waiting -> awaiting_payment` are valid reorg rewinds.
 */
export function isReorgRewindTransition(
  from: PaymosInvoiceStatus,
  to: PaymosInvoiceStatus,
): boolean {
  return (from === "confirming" || from === "underpaid_waiting") && to === "awaiting_payment";
}

/**
 * Checks whether an invoice status transition is valid under Paymos lifecycle rules:
 * - Idempotent self-transition (`from === to`) is allowed.
 * - Terminal statuses (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) never transition to any other status.
 * - Reorg rewinds (`confirming -> awaiting_payment` and `underpaid_waiting -> awaiting_payment`) are allowed.
 * - `awaiting_client` may progress to `awaiting_payment`, `confirming`, `underpaid_waiting`, or any terminal status.
 * - `awaiting_payment` may progress to `confirming`, `underpaid_waiting`, or any terminal status (never back to `awaiting_client`).
 * - `confirming` and `underpaid_waiting` may transition between each other, rewind to `awaiting_payment`, or settle/terminate.
 */
export function canTransitionInvoiceStatus(
  from: PaymosInvoiceStatus,
  to: PaymosInvoiceStatus,
): boolean {
  if (from === to) {
    return true;
  }
  if (isTerminalInvoiceStatus(from)) {
    return false;
  }
  if (to === "awaiting_client") {
    return false;
  }
  // Paymos Invoice domain invariant: only `awaiting_client` invoices may transition to `cancelled`.
  if (to === "cancelled") {
    return from === "awaiting_client";
  }
  if (isReorgRewindTransition(from, to)) {
    return true;
  }
  return true;
}

export function getHttpErrorCategory(status: number): PaymosHttpErrorCategory | undefined {
  return (PAYMOS_HTTP_ERROR_CATEGORIES as Record<number, PaymosHttpErrorCategory | undefined>)[
    status
  ];
}

// ---------------------------------------------------------------------------
// Fixed-decimal string amount validation (ZERO IEEE-754 float math)
// ---------------------------------------------------------------------------

const CANONICAL_DECIMAL_RE = /^(?:0|[1-9][0-9]*)(?:\.([0-9]+))?$/;
const MAX_INTEGER_DIGITS = 13; // up to 9,999,999,999,999
const MAX_UNIT_AMOUNT_INTEGER_DIGITS = 20;

export interface ParsedDecimalAmount {
  readonly raw: string;
  readonly currency: PaymosCurrency;
  readonly decimals: number;
  readonly minorUnits: bigint;
  readonly normalized: string;
}

export interface DecimalValidationResult {
  readonly valid: boolean;
  readonly reason?: string;
  readonly parsed?: ParsedDecimalAmount;
}

/**
 * Parses and validates a Paymos invoice monetary amount strictly as a canonical
 * positive decimal string against the currency's exact minor-unit decimals.
 * Rejects numbers, floats, scientific notation, signs, whitespace, zero, and excess decimals.
 */
export function parseDecimalAmount(
  amount: unknown,
  currency: string,
): ParsedDecimalAmount {
  if (typeof amount !== "string") {
    throw new TypeError("Monetary amount must be a decimal string (never a JavaScript number).");
  }
  if (!isPaymosCurrency(currency)) {
    throw new RangeError(`Unsupported Paymos currency "${currency}".`);
  }
  if (amount.length === 0 || amount !== amount.trim() || containsControlChar(amount)) {
    throw new RangeError("Monetary amount must be a trimmed decimal string without whitespace.");
  }
  const match = CANONICAL_DECIMAL_RE.exec(amount);
  if (!match) {
    throw new RangeError(
      `Invalid decimal amount "${amount}". Use canonical positive digits with an optional "." decimal separator.`,
    );
  }

  const dotIndex = amount.indexOf(".");
  const intPart = dotIndex === -1 ? amount : amount.slice(0, dotIndex);
  const fracPart = match[1] ?? "";
  if (intPart.length > MAX_INTEGER_DIGITS) {
    throw new RangeError("Monetary amount exceeds the supported magnitude bound.");
  }

  const maxDecimals = PAYMOS_CURRENCY_DECIMALS[currency];
  if (fracPart.length > maxDecimals) {
    throw new RangeError(
      maxDecimals === 0
        ? `Currency ${currency} accepts 0 decimal places (whole units only).`
        : `Currency ${currency} accepts at most ${maxDecimals} decimal places (received ${fracPart.length}).`,
    );
  }

  const paddedFrac = fracPart.padEnd(maxDecimals, "0");
  const minorUnits = BigInt(intPart + paddedFrac);
  if (minorUnits <= 0n) {
    throw new RangeError("Monetary amount must be strictly greater than zero.");
  }

  const normalized = maxDecimals === 0 ? intPart : `${intPart}.${paddedFrac}`;
  return Object.freeze({
    raw: amount,
    currency,
    decimals: maxDecimals,
    minorUnits,
    normalized,
  });
}

export function validateDecimalAmount(amount: unknown, currency: string): DecimalValidationResult {
  try {
    const parsed = parseDecimalAmount(amount, currency);
    return { valid: true, parsed };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Invalid monetary amount.",
    };
  }
}

export interface WithdrawalAmountValidationResult {
  readonly valid: boolean;
  readonly reason?: string;
  readonly decimals?: number;
  readonly normalized?: string;
}

/**
 * Validates a withdrawal decimal amount string against the exact on-chain token decimals
 * for the `(currency, network)` pair (e.g., 18dp on BEP20 USDT/USDC or ERC20 USD1/DAI, 6dp elsewhere).
 */
export function validateWithdrawalDecimalAmount(
  amount: unknown,
  currency: string,
  network: string,
): WithdrawalAmountValidationResult {
  if (typeof amount !== "string") {
    return {
      valid: false,
      reason: "Withdrawal amount must be a decimal string (never a JavaScript number).",
    };
  }
  if (amount.length === 0 || amount !== amount.trim() || containsControlChar(amount)) {
    return {
      valid: false,
      reason: "Withdrawal amount must be a trimmed decimal string without whitespace.",
    };
  }
  let maxDecimals: number;
  try {
    maxDecimals = getWithdrawalTokenDecimals(currency, network);
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Unsupported withdrawal currency/network.",
    };
  }
  const match = CANONICAL_DECIMAL_RE.exec(amount);
  if (!match) {
    return {
      valid: false,
      reason:
        "Withdrawal amount must be a canonical positive decimal string (digits with optional decimal point).",
    };
  }
  const dotIndex = amount.indexOf(".");
  const intPart = dotIndex === -1 ? amount : amount.slice(0, dotIndex);
  const fracPart = match[1] ?? "";
  if (intPart.length > MAX_INTEGER_DIGITS) {
    return { valid: false, reason: "Withdrawal amount exceeds the supported magnitude bound." };
  }
  if (fracPart.length > maxDecimals) {
    return {
      valid: false,
      reason: `${currency} on ${network} accepts at most ${maxDecimals} decimal places (received ${fracPart.length}).`,
    };
  }
  const paddedFrac = fracPart.padEnd(maxDecimals, "0");
  if (BigInt(intPart + paddedFrac) <= 0n) {
    return { valid: false, reason: "Withdrawal amount must be strictly greater than zero." };
  }
  return { valid: true, decimals: maxDecimals, normalized: amount };
}

/** Formats non-negative minor-unit bigint back into a canonical decimal string. */
export function formatMinorAmount(minorUnits: bigint, currency: PaymosCurrency): string {
  if (typeof minorUnits !== "bigint" || minorUnits < 0n) {
    throw new RangeError("minorUnits must be a non-negative bigint.");
  }
  const decimals = getCurrencyDecimals(currency);
  const digits = minorUnits.toString();
  if (decimals === 0) {
    return digits;
  }
  if (digits.length <= decimals) {
    return `0.${digits.padStart(decimals, "0")}`;
  }
  const split = digits.length - decimals;
  return `${digits.slice(0, split)}.${digits.slice(split)}`;
}

/**
 * Checks whether a value is a canonical non-negative decimal string with up to 18 fractional digits.
 * Used for `products[].unit_amount` where `"0"` / `"0.00"` (free items) is explicitly valid.
 */
export function isCanonicalNonNegativeDecimal18(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value !== value.trim()) {
    return false;
  }
  if (containsControlChar(value)) {
    return false;
  }
  const match = CANONICAL_DECIMAL_RE.exec(value);
  if (!match) {
    return false;
  }
  const dotIndex = value.indexOf(".");
  const intPart = dotIndex === -1 ? value : value.slice(0, dotIndex);
  const fracPart = match[1] ?? "";
  return intPart.length <= MAX_UNIT_AMOUNT_INTEGER_DIGITS && fracPart.length <= 18;
}

/**
 * Checks whether a value is a canonical strictly positive decimal string with up to 18 fractional digits.
 */
export function isCanonicalPositiveDecimal18(value: unknown): value is string {
  if (!isCanonicalNonNegativeDecimal18(value)) {
    return false;
  }
  const dotIndex = value.indexOf(".");
  const intPart = dotIndex === -1 ? value : value.slice(0, dotIndex);
  const fracPart = dotIndex === -1 ? "" : value.slice(dotIndex + 1);
  return BigInt(intPart + fracPart) > 0n;
}

// ---------------------------------------------------------------------------
// Pure browser-safe withdrawal destination address validation (EVM, TRON, TON, SOL)
// ---------------------------------------------------------------------------

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const TRON_ADDRESS_RE = /^T[1-9A-HJ-NP-Za-km-z]{33}$/;
const TON_RAW_ADDRESS_RE = /^0:[0-9a-fA-F]{64}$/;
const TON_B64URL_RE = /^[A-Za-z0-9_-]{48}$/;
const TON_B64STD_RE = /^[A-Za-z0-9+/]{48}$/;
const SOL_BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_LOOKUP: ReadonlyMap<string, bigint> = (() => {
  const map = new Map<string, bigint>();
  for (let i = 0; i < BASE58_ALPHABET.length; i++) {
    map.set(BASE58_ALPHABET.charAt(i), BigInt(i));
  }
  return map;
})();

const BASE64_STD_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function decodeTon48Base64(input: string, urlSafe: boolean): Uint8Array | null {
  if (input.length !== 48) {
    return null;
  }
  const alphabet = urlSafe ? BASE64_URL_CHARS : BASE64_STD_CHARS;
  const out = new Uint8Array(36);
  let outIdx = 0;
  for (let i = 0; i < 48; i += 4) {
    const c0 = alphabet.indexOf(input.charAt(i));
    const c1 = alphabet.indexOf(input.charAt(i + 1));
    const c2 = alphabet.indexOf(input.charAt(i + 2));
    const c3 = alphabet.indexOf(input.charAt(i + 3));
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      return null;
    }
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (triple >>> 16) & 0xff;
    out[outIdx++] = (triple >>> 8) & 0xff;
    out[outIdx++] = triple & 0xff;
  }
  return out;
}

function crc16CcittXmodem(bytes: Uint8Array, length: number): number {
  let crc = 0x0000;
  for (let i = 0; i < length; i++) {
    crc ^= bytes[i]! << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

// Pure browser-safe synchronous SHA-256 (FIPS 180-4) for TRON Base58Check verification
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Bytes(input: Uint8Array): Uint8Array {
  const len = input.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = ((len + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(input);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^
        ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^
        (w[i - 15]! >>> 3);
      const s1 =
        ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^
        ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^
        (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

function decodeBase58Bytes(input: string): Uint8Array | null {
  let leadingZeros = 0;
  while (leadingZeros < input.length && input.charAt(leadingZeros) === "1") {
    leadingZeros++;
  }
  let value = 0n;
  for (let i = leadingZeros; i < input.length; i++) {
    const digit = BASE58_LOOKUP.get(input.charAt(i));
    if (digit === undefined) {
      return null;
    }
    value = value * 58n + digit;
  }
  const revBytes: number[] = [];
  let remaining = value;
  while (remaining > 0n) {
    revBytes.push(Number(remaining & 0xffn));
    remaining >>= 8n;
  }
  const out = new Uint8Array(leadingZeros + revBytes.length);
  for (let i = 0; i < revBytes.length; i++) {
    out[leadingZeros + i] = revBytes[revBytes.length - 1 - i]!;
  }
  return out;
}

export interface DestinationAddressValidationResult {
  readonly valid: boolean;
  readonly family?: "evm" | "tron" | "ton" | "solana";
  readonly format?: string;
  readonly reason?: string;
}

/**
 * Pure browser-safe withdrawal destination address validator matching Paymos backend rules:
 * - EVM (`ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`): `0x` + 40 hex chars.
 * - TRON (`TRC20`): `T` + 33 Base58 chars.
 * - TON (`TON`): raw workchain-0 (`0:` + 64 hex) OR 48-char mainnet user-friendly Base64/Base64url
 *   with CRC16-CCITT checksum, workchain `0`, and mainnet tag `0x11` (EQ) / `0x51` (UQ).
 * - Solana (`SOL`): Base58 decoding to exactly 32 bytes.
 * - Deposit-only networks (`NEAR`, `SUI`): always rejected for withdrawals.
 */
export function validateDestinationAddress(
  address: unknown,
  network: string,
): DestinationAddressValidationResult {
  if (typeof address !== "string" || address.length === 0) {
    return { valid: false, reason: "Destination address is required." };
  }
  if (address !== address.trim() || containsControlChar(address) || containsLoneSurrogate(address)) {
    return {
      valid: false,
      reason: "Destination address must not contain leading/trailing whitespace or control characters.",
    };
  }
  if (containsAnchoredSecretPrefix(address)) {
    return {
      valid: false,
      reason: "Destination address must not look like a Paymos API or webhook credential.",
    };
  }
  if (isPaymosDepositOnlyNetwork(network)) {
    return {
      valid: false,
      reason: `Network ${network} is deposit-only and does not support withdrawals.`,
    };
  }
  if (!isPaymosWithdrawalNetwork(network)) {
    return {
      valid: false,
      reason: `Unsupported Paymos withdrawal network "${network}".`,
    };
  }

  if (isPaymosEvmNetwork(network)) {
    if (!EVM_ADDRESS_RE.test(address)) {
      return {
        valid: false,
        family: "evm",
        reason: `${network} requires a 42-character EVM address starting with "0x" followed by 40 hex characters.`,
      };
    }
    return { valid: true, family: "evm", format: "hex40" };
  }

  if (network === "TRC20") {
    if (!TRON_ADDRESS_RE.test(address)) {
      return {
        valid: false,
        family: "tron",
        reason: 'TRC20 requires a 34-character TRON Base58Check address starting with "T".',
      };
    }
    const decoded = decodeBase58Bytes(address);
    if (!decoded || decoded.length !== 25 || decoded[0] !== 0x41) {
      return {
        valid: false,
        family: "tron",
        reason: "Invalid TRON Base58Check address payload (expected 25 bytes with 0x41 mainnet prefix).",
      };
    }
    const checksum = sha256Bytes(sha256Bytes(decoded.subarray(0, 21)));
    if (
      checksum[0] !== decoded[21] ||
      checksum[1] !== decoded[22] ||
      checksum[2] !== decoded[23] ||
      checksum[3] !== decoded[24]
    ) {
      return {
        valid: false,
        family: "tron",
        reason: "Invalid TRON Base58Check SHA-256d checksum.",
      };
    }
    return { valid: true, family: "tron", format: "tron_base58check" };
  }

  if (network === "TON") {
    if (TON_RAW_ADDRESS_RE.test(address)) {
      return { valid: true, family: "ton", format: "ton_raw_wc0" };
    }
    if (address.startsWith("-1:") || /^-?[0-9]+:/.test(address)) {
      return {
        valid: false,
        family: "ton",
        reason: 'TON raw address must be on workchain 0 ("0:" followed by 64 hex characters).',
      };
    }
    const isUrlSafe = TON_B64URL_RE.test(address);
    const isStd = TON_B64STD_RE.test(address);
    if (!isUrlSafe && !isStd) {
      return {
        valid: false,
        family: "ton",
        reason:
          'TON requires either a workchain-0 raw address ("0:" + 64 hex) or a 48-character mainnet user-friendly address (EQ.../UQ...).',
      };
    }
    // Reject mixed Base64url + standard Base64 characters (both regexes reject mixing unless pure alphanumeric)
    const decoded = decodeTon48Base64(address, isUrlSafe && !address.includes("+") && !address.includes("/"));
    if (!decoded) {
      return { valid: false, family: "ton", reason: "Invalid TON user-friendly Base64 encoding." };
    }
    const tag = decoded[0]!;
    const workchain = decoded[1]!;
    if (tag !== 0x11 && tag !== 0x51) {
      return {
        valid: false,
        family: "ton",
        reason: "TON user-friendly address must be a mainnet address (EQ... or UQ...; testnet tags are rejected).",
      };
    }
    if (workchain !== 0x00) {
      return {
        valid: false,
        family: "ton",
        reason: "TON user-friendly address must target basechain workchain 0.",
      };
    }
    const expectedCrc = (decoded[34]! << 8) | decoded[35]!;
    const actualCrc = crc16CcittXmodem(decoded, 34);
    if (expectedCrc !== actualCrc) {
      return {
        valid: false,
        family: "ton",
        reason: "Invalid TON user-friendly address CRC16-CCITT checksum.",
      };
    }
    return {
      valid: true,
      family: "ton",
      format: tag === 0x11 ? "ton_mainnet_bounceable" : "ton_mainnet_non_bounceable",
    };
  }

  // SOL
  if (!SOL_BASE58_RE.test(address)) {
    return {
      valid: false,
      family: "solana",
      reason: "SOL requires a 32-byte Base58 Solana public key (32-44 Base58 characters).",
    };
  }
  const decodedSol = decodeBase58Bytes(address);
  if (!decodedSol || decodedSol.length !== 32) {
    return {
      valid: false,
      family: "solana",
      reason: "SOL destination address must decode to exactly 32 bytes.",
    };
  }
  return { valid: true, family: "solana", format: "solana_base58_32" };
}

// ---------------------------------------------------------------------------
// Strict Hosted Checkout URL allowlist validator
// ---------------------------------------------------------------------------

const INVOICE_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{3,127}$/;

export interface CheckoutUrlValidationResult {
  readonly valid: boolean;
  readonly normalizedUrl?: string;
  readonly invoiceId?: string;
  readonly origin?: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
  readonly reason?: string;
}

/**
 * Strictly validates a Paymos Hosted Checkout URL against the exact canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{invoiceId}`
 * - `https://pay.paymos.io/i/{invoiceId}`
 *
 * Rejects any other scheme, host, port, userinfo, query string, hash fragment,
 * percent-encoded path, path traversal, trailing slash, or mismatched `expectedInvoiceId`.
 */
export function validateCheckoutUrl(
  url: unknown,
  expectedInvoiceId?: string,
): CheckoutUrlValidationResult {
  if (typeof url !== "string" || url.length === 0) {
    return { valid: false, reason: "Checkout URL is required." };
  }
  if (
    url !== url.trim() ||
    containsControlChar(url) ||
    !isWellFormedUtf8String(url) ||
    url.includes("\\") ||
    url.includes("%")
  ) {
    return {
      valid: false,
      reason: "Checkout URL contains forbidden characters, whitespace, or percent-encoding.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { valid: false, reason: "Checkout URL is not a valid URL." };
  }

  if (parsed.protocol !== "https:") {
    return { valid: false, reason: "Checkout URL must use https:." };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { valid: false, reason: "Checkout URL must not contain userinfo." };
  }
  if (parsed.port !== "") {
    return { valid: false, reason: "Checkout URL must not specify an explicit port." };
  }
  if (parsed.search !== "" || parsed.hash !== "" || url.includes("?") || url.includes("#")) {
    return { valid: false, reason: "Checkout URL must not contain query parameters or fragments." };
  }

  let origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
  let prefix: string;
  if (parsed.origin === PAYMOS_CHECKOUT_ORIGIN) {
    origin = PAYMOS_CHECKOUT_ORIGIN;
    prefix = "/invoice/";
  } else if (parsed.origin === PAYMOS_PAY_ORIGIN) {
    origin = PAYMOS_PAY_ORIGIN;
    prefix = "/i/";
  } else {
    return {
      valid: false,
      reason:
        "Checkout URL origin must be https://checkout.paymos.io or https://pay.paymos.io.",
    };
  }

  if (!parsed.pathname.startsWith(prefix)) {
    return {
      valid: false,
      reason: `Checkout URL path on ${origin} must start with "${prefix}".`,
    };
  }

  const invoiceId = parsed.pathname.slice(prefix.length);
  if (invoiceId.includes("/") || !INVOICE_ID_SEGMENT_RE.test(invoiceId)) {
    return {
      valid: false,
      reason: "Checkout URL must contain a single valid Paymos invoice_id path segment.",
    };
  }

  const canonical = `${origin}${prefix}${invoiceId}`;
  if (url !== canonical) {
    return {
      valid: false,
      reason: "Checkout URL does not match canonical exact form.",
    };
  }

  if (expectedInvoiceId !== undefined) {
    if (typeof expectedInvoiceId !== "string" || expectedInvoiceId.length === 0) {
      return { valid: false, reason: "Expected invoice_id must be a non-empty string." };
    }
    if (invoiceId !== expectedInvoiceId) {
      return {
        valid: false,
        reason: "Checkout URL invoice_id does not match the bound invoice_id.",
      };
    }
  }

  return { valid: true, normalizedUrl: canonical, invoiceId, origin };
}

export function isValidCheckoutUrl(url: unknown, expectedInvoiceId?: string): boolean {
  return validateCheckoutUrl(url, expectedInvoiceId).valid;
}

export function assertCheckoutUrl(url: unknown, expectedInvoiceId?: string): string {
  const result = validateCheckoutUrl(url, expectedInvoiceId);
  if (!result.valid || !result.normalizedUrl) {
    throw new RangeError(result.reason ?? "Invalid Paymos Hosted Checkout URL.");
  }
  return result.normalizedUrl;
}
