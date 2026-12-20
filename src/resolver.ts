/**
 * React Hook Form v7 resolvers and canonical Paymos form/domain validators:
 * - `paymosInvoiceResolver` (45 fiats, 4 stablecoins, gold-backed XAUT 6dp, 13 deposit networks,
 *   network forbidden on fiat, case-sensitive ordinal `wgt_` ban, strict int `customer_fee_percent`,
 *   `useFieldArray` `products[]` validation & normalization)
 * - `paymosWithdrawalResolver` (exact 5-field schema, rejects `project_id`, 11 withdrawal networks
 *   rejecting deposit-only NEAR/SUI, EVM/TRON/TON/SOL address validation, `1..200` external_order_id)
 * - `paymosRefundResolver` (`{ invoice_id, mode, external_order_id }`, rejects server-calculated fields)
 * - `paymosPaymentChannelResolver` (`{ project_id, external_id }`)
 * - `paymosCancelReasonResolver` (`{ reason }` 1..500 UTF-16 code units)
 * - Invoice state sanitizer & reorg-safe reconciler (`reconcilePaymosInvoiceState`)
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero Buffer/process).
 */

import {
  canTransitionInvoiceStatus,
  getCompatibleNetworksForAsset,
  isAssetCompatibleWithNetwork,
  isCanonicalNonNegativeDecimal18,
  isPaidLateEligibleStatus,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosInvoiceStatus,
  isPaymosRefundMode,
  isPaymosWithdrawalNetwork,
  PAYMOS_REFUND_FORBIDDEN_FIELDS,
  validateCheckoutUrl,
  validateDecimalAmount,
  validateDestinationAddress,
  validateWithdrawalDecimalAmount,
  type PaymosCryptoAsset,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
  type PaymosRefundMode,
  type PaymosWithdrawalNetwork,
} from "./catalog.js";
import { PaymosPartitionConflictError, PaymosStateError } from "./problemDetails.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isWellFormedUtf8String,
} from "./redactor.js";
import type {
  PaymosCancelReasonFormValues,
  PaymosCancelReasonInput,
  PaymosCreateInvoiceFormValues,
  PaymosCreateInvoiceInput,
  PaymosCreatePaymentChannelFormValues,
  PaymosCreatePaymentChannelInput,
  PaymosCreateRefundFormValues,
  PaymosCreateRefundInput,
  PaymosCreateWithdrawalFormValues,
  PaymosCreateWithdrawalInput,
  PaymosInvoiceProductWireItem,
  PaymosInvoiceState,
  PaymosWebhookEnvelope,
  RhfFieldError,
  RhfFieldErrors,
  RhfResolver,
  RhfResolverResult,
} from "./types.js";

const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,124}$/;
const INVOICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{3,127}$/;
const CANONICAL_UINT_RE = /^(?:0|[1-9][0-9]*)$/;
const CANONICAL_POSITIVE_INT_RE = /^[1-9][0-9]{0,9}$/;
const MAX_INT32_QUANTITY = 2_147_483_647;
const MULTILINE_FORBIDDEN_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/;

function makeError(type: string, message: string): RhfFieldError {
  return { type, message };
}

function hasNonEmptyValue(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value === "string") return value.trim().length > 0;
  return true;
}

// ---------------------------------------------------------------------------
// Reusable Paymos field validators (throw RangeError/TypeError or return clean values)
// ---------------------------------------------------------------------------

export function validateProjectIdValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return { valid: false, code: "required", message: "project_id is required." };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: false, code: "required", message: "project_id is required." };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "project_id must not contain control characters.",
    };
  }
  if (containsAnchoredSecretPrefix(trimmed)) {
    return {
      valid: false,
      code: "credential_forbidden",
      message: "project_id must not contain an API key, secret, or webhook credential.",
    };
  }
  if (!PROJECT_ID_RE.test(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: 'project_id must start with "prj_" and contain only letters, digits, "_", or "-".',
    };
  }
  return { valid: true, normalized: trimmed };
}

export function assertValidProjectId(value: unknown): string {
  const res = validateProjectIdValue(value);
  if (!res.valid || !res.normalized) {
    throw new RangeError(res.message ?? "Invalid project_id.");
  }
  return res.normalized;
}

export function validateInvoiceIdValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return { valid: false, code: "required", message: "invoice_id is required." };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: false, code: "required", message: "invoice_id is required." };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "invoice_id must not contain control characters.",
    };
  }
  if (containsAnchoredSecretPrefix(trimmed)) {
    return {
      valid: false,
      code: "credential_forbidden",
      message: "invoice_id must not contain an API key or secret.",
    };
  }
  if (!INVOICE_ID_RE.test(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "invoice_id must be 4-128 characters using letters, digits, '_', or '-'.",
    };
  }
  return { valid: true, normalized: trimmed };
}

export function assertValidInvoiceId(value: unknown): string {
  const res = validateInvoiceIdValue(value);
  if (!res.valid || !res.normalized) {
    throw new RangeError(res.message ?? "Invalid invoice_id.");
  }
  return res.normalized;
}

export type ExternalOrderIdKind = "invoice" | "withdrawal" | "refund";

export function validateExternalOrderIdValue(
  value: unknown,
  kind: ExternalOrderIdKind = "invoice",
): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return { valid: false, code: "required", message: "external_order_id is required." };
  }
  const maxLen = kind === "invoice" ? 128 : 200;
  if (value.length > maxLen) {
    return {
      valid: false,
      code: "max_length",
      message: `external_order_id must be at most ${maxLen} characters.`,
    };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: false, code: "required", message: "external_order_id is required." };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "external_order_id must not contain control characters.",
    };
  }
  if (containsNonWidgetSecretPrefix(trimmed)) {
    return {
      valid: false,
      code: "credential_forbidden",
      message: "external_order_id must not contain an API key, secret, or webhook credential.",
    };
  }
  if (trimmed.length > maxLen) {
    return {
      valid: false,
      code: "max_length",
      message: `external_order_id must be at most ${maxLen} characters.`,
    };
  }
  // Exact Paymos WidgetInvoiceRules: case-sensitive ordinal "wgt_" ban applies ONLY to invoices.
  // "WGT_*" is valid on invoices; "wgt_*" is valid on withdrawals and refunds.
  if (kind === "invoice" && trimmed.startsWith("wgt_")) {
    return {
      valid: false,
      code: "reserved_prefix",
      message:
        'Invoice external_order_id must not start with lowercase "wgt_" (reserved for Paymos Widget invoices).',
    };
  }
  return { valid: true, normalized: trimmed };
}

export function assertValidExternalOrderId(
  value: unknown,
  kind: ExternalOrderIdKind = "invoice",
): string {
  const res = validateExternalOrderIdValue(value, kind);
  if (!res.valid || !res.normalized) {
    throw new RangeError(res.message ?? "Invalid external_order_id.");
  }
  return res.normalized;
}

export function validateCustomerFeePercentValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: number | undefined;
  readonly code?: string;
  readonly message?: string;
} {
  if (value === undefined || value === null || value === "") {
    return { valid: true, normalized: undefined };
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || value > 100) {
      return {
        valid: false,
        code: "invalid_integer",
        message: "customer_fee_percent must be an integer between 0 and 100.",
      };
    }
    return { valid: true, normalized: value };
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length === 0) {
      return { valid: true, normalized: undefined };
    }
    if (!CANONICAL_UINT_RE.test(trimmed)) {
      return {
        valid: false,
        code: "invalid_integer",
        message: "customer_fee_percent must be a whole integer between 0 and 100 (no decimals).",
      };
    }
    const parsed = Number(trimmed);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 100) {
      return {
        valid: false,
        code: "out_of_range",
        message: "customer_fee_percent must be between 0 and 100.",
      };
    }
    return { valid: true, normalized: parsed };
  }
  return {
    valid: false,
    code: "invalid_type",
    message: "customer_fee_percent must be an integer between 0 and 100.",
  };
}

export function assertValidCustomerFeePercent(value: unknown): number | undefined {
  const res = validateCustomerFeePercentValue(value);
  if (!res.valid) {
    throw new RangeError(res.message ?? "Invalid customer_fee_percent.");
  }
  return res.normalized;
}

export function validateClientIdValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string | undefined;
  readonly code?: string;
  readonly message?: string;
} {
  if (value === undefined || value === null) {
    return { valid: true, normalized: undefined };
  }
  if (typeof value !== "string") {
    return { valid: false, code: "invalid_type", message: "client_id must be a string." };
  }
  if (value.length > 200) {
    return {
      valid: false,
      code: "max_length",
      message: "client_id must be at most 200 characters.",
    };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: true, normalized: undefined };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "client_id must not contain control characters.",
    };
  }
  if (containsAnchoredSecretPrefix(trimmed)) {
    return {
      valid: false,
      code: "credential_forbidden",
      message: "client_id must not contain an API key or secret.",
    };
  }
  if (trimmed.length > 200) {
    return {
      valid: false,
      code: "max_length",
      message: "client_id must be at most 200 characters.",
    };
  }
  return { valid: true, normalized: trimmed };
}

export function assertValidClientId(value: unknown): string | undefined {
  const res = validateClientIdValue(value);
  if (!res.valid) {
    throw new RangeError(res.message ?? "Invalid client_id.");
  }
  return res.normalized;
}

export function validateExternalIdValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return { valid: false, code: "required", message: "external_id is required." };
  }
  if (value.length > 128) {
    return {
      valid: false,
      code: "max_length",
      message: "external_id must be at most 128 characters.",
    };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: false, code: "required", message: "external_id is required." };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "external_id must not contain control characters.",
    };
  }
  if (containsAnchoredSecretPrefix(trimmed)) {
    return {
      valid: false,
      code: "credential_forbidden",
      message: "external_id must not contain an API key or secret.",
    };
  }
  if (trimmed.length > 128) {
    return {
      valid: false,
      code: "max_length",
      message: "external_id must be at most 128 characters.",
    };
  }
  return { valid: true, normalized: trimmed };
}

export function assertValidExternalId(value: unknown): string {
  const res = validateExternalIdValue(value);
  if (!res.valid || !res.normalized) {
    throw new RangeError(res.message ?? "Invalid external_id.");
  }
  return res.normalized;
}

export function validateCancelReasonValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return { valid: false, code: "required", message: "reason is required." };
  }
  // Exact backend bound: 1..500 UTF-16 code units (reject untrimmed oversized inputs too)
  if (value.length > 500) {
    return {
      valid: false,
      code: "max_length",
      message: "reason must be at most 500 UTF-16 code units.",
    };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: false, code: "required", message: "reason must be 1 to 500 characters." };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "reason must not contain control characters or invalid Unicode surrogates.",
    };
  }
  if (containsAnchoredSecretPrefix(trimmed)) {
    return {
      valid: false,
      code: "credential_forbidden",
      message: "reason must not contain an API key or secret.",
    };
  }
  // Exact backend bound: 1..500 UTF-16 code units (JavaScript string `.length`)
  if (trimmed.length > 500) {
    return {
      valid: false,
      code: "max_length",
      message: "reason must be at most 500 UTF-16 code units.",
    };
  }
  return { valid: true, normalized: trimmed };
}

export function assertValidCancelReason(value: unknown): string {
  const res = validateCancelReasonValue(value);
  if (!res.valid || !res.normalized) {
    throw new RangeError(res.message ?? "Invalid cancel reason.");
  }
  return res.normalized;
}

export function validateProductTitleValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return { valid: false, code: "required", message: "Product title is required." };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { valid: false, code: "required", message: "Product title is required." };
  }
  if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "Product title must not contain control characters.",
    };
  }
  if (Array.from(trimmed).length > 200) {
    return {
      valid: false,
      code: "max_length",
      message: "Product title must be at most 200 characters.",
    };
  }
  return { valid: true, normalized: trimmed };
}

export function validateProductQuantityValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: number;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 1 || value > MAX_INT32_QUANTITY) {
      return {
        valid: false,
        code: "invalid_quantity",
        message: "Product quantity must be an integer between 1 and 2147483647.",
      };
    }
    return { valid: true, normalized: value };
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!CANONICAL_POSITIVE_INT_RE.test(trimmed)) {
      return {
        valid: false,
        code: "invalid_quantity",
        message: "Product quantity must be a whole integer >= 1.",
      };
    }
    const parsed = Number(trimmed);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_INT32_QUANTITY) {
      return {
        valid: false,
        code: "invalid_quantity",
        message: "Product quantity must be an integer between 1 and 2147483647.",
      };
    }
    return { valid: true, normalized: parsed };
  }
  return {
    valid: false,
    code: "invalid_quantity",
    message: "Product quantity must be an integer >= 1.",
  };
}

export function validateProductUnitAmountValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string;
  readonly code?: string;
  readonly message?: string;
} {
  if (typeof value !== "string") {
    return {
      valid: false,
      code: "invalid_type",
      message: "Product unit_amount must be a decimal string (never a JavaScript number).",
    };
  }
  if (!isCanonicalNonNegativeDecimal18(value)) {
    return {
      valid: false,
      code: "invalid_amount",
      message:
        'Product unit_amount must be a non-negative decimal string ("0", "0.00", or positive) with up to 18 decimal places.',
    };
  }
  return { valid: true, normalized: value };
}

export function validateProductDescriptionValue(value: unknown): {
  readonly valid: boolean;
  readonly normalized?: string | undefined;
  readonly code?: string;
  readonly message?: string;
} {
  if (value === undefined || value === null) {
    return { valid: true, normalized: undefined };
  }
  if (typeof value !== "string") {
    return {
      valid: false,
      code: "invalid_type",
      message: "Product description must be a string.",
    };
  }
  if (!isWellFormedUtf8String(value) || MULTILINE_FORBIDDEN_CONTROL_RE.test(value)) {
    return {
      valid: false,
      code: "invalid_format",
      message: "Product description must not contain disallowed control characters.",
    };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    // Whitespace-only descriptions are omitted cleanly per Paymos invoice products contract
    return { valid: true, normalized: undefined };
  }
  if (Array.from(trimmed).length > 2000) {
    return {
      valid: false,
      code: "max_length",
      message: "Product description must be at most 2000 characters.",
    };
  }
  return { valid: true, normalized: trimmed };
}

export interface NormalizedProductsResult {
  readonly valid: boolean;
  readonly value?: readonly PaymosInvoiceProductWireItem[] | null | undefined;
  readonly arrayError?: RhfFieldError;
  readonly itemErrors?: Array<Record<string, RhfFieldError> | undefined>;
}

/**
 * Validates and normalizes `products[]` line items for Paymos invoice creation:
 * - `undefined` -> omitted; `null` -> preserved as `null`
 * - `[]` or `> 50` items -> rejected
 * - Each item validated (`title` 1..200, integer `quantity >= 1`, string `unit_amount >= 0` up to 18dp,
 *   optional trimmed `description <= 2000` with whitespace-only omitted)
 */
export function normalizeInvoiceProducts(products: unknown): NormalizedProductsResult {
  if (products === undefined) {
    return { valid: true, value: undefined };
  }
  if (products === null) {
    return { valid: true, value: null };
  }
  if (!Array.isArray(products)) {
    return {
      valid: false,
      arrayError: makeError("invalid_type", "products must be an array of 1 to 50 line items."),
    };
  }
  if (products.length === 0) {
    return {
      valid: false,
      arrayError: makeError(
        "min_items",
        "products must contain at least 1 item when provided (omit or pass null if unused).",
      ),
    };
  }
  if (products.length > 50) {
    return {
      valid: false,
      arrayError: makeError("max_items", "products supports at most 50 line items."),
    };
  }

  const normalized: PaymosInvoiceProductWireItem[] = [];
  const itemErrors: Array<Record<string, RhfFieldError> | undefined> = [];
  let hasItemError = false;

  for (let i = 0; i < products.length; i++) {
    const raw = products[i];
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      hasItemError = true;
      itemErrors[i] = {
        title: makeError("invalid_type", "Product item must be an object."),
      };
      continue;
    }
    const rec = raw as Record<string, unknown>;
    const rowErrors: Record<string, RhfFieldError> = {};

    const titleRes = validateProductTitleValue(rec.title);
    if (!titleRes.valid) {
      rowErrors.title = makeError(titleRes.code ?? "invalid_title", titleRes.message!);
    }

    const qtyRes = validateProductQuantityValue(rec.quantity);
    if (!qtyRes.valid) {
      rowErrors.quantity = makeError(qtyRes.code ?? "invalid_quantity", qtyRes.message!);
    }

    const unitRes = validateProductUnitAmountValue(rec.unit_amount);
    if (!unitRes.valid) {
      rowErrors.unit_amount = makeError(unitRes.code ?? "invalid_amount", unitRes.message!);
    }

    const descRes = validateProductDescriptionValue(rec.description);
    if (!descRes.valid) {
      rowErrors.description = makeError(descRes.code ?? "invalid_description", descRes.message!);
    }

    if (Object.keys(rowErrors).length > 0) {
      hasItemError = true;
      itemErrors[i] = rowErrors;
    } else {
      itemErrors[i] = undefined;
      normalized.push(
        Object.freeze({
          title: titleRes.normalized!,
          quantity: qtyRes.normalized!,
          unit_amount: unitRes.normalized!,
          ...(descRes.normalized !== undefined ? { description: descRes.normalized } : {}),
        }),
      );
    }
  }

  if (hasItemError) {
    return { valid: false, itemErrors };
  }
  return { valid: true, value: Object.freeze(normalized) };
}

/**
 * Guard verifying that monetary fields (`amount`, `unit_amount`) are strings and never JS numbers.
 */
export function assertNoNumericFinancialFields(payload: Record<string, unknown>): void {
  if (typeof payload.amount === "number") {
    throw new TypeError("Monetary amount must be a decimal string, never a JavaScript number.");
  }
  if (Array.isArray(payload.products)) {
    for (const item of payload.products) {
      if (item && typeof item === "object" && typeof (item as Record<string, unknown>).unit_amount === "number") {
        throw new TypeError(
          "Product unit_amount must be a decimal string, never a JavaScript number.",
        );
      }
    }
  }
}

// ---------------------------------------------------------------------------
// React Hook Form v7 Resolvers
// ---------------------------------------------------------------------------

export interface PaymosInvoiceResolverOptions {
  /** Fallback `project_id` used if the form field is omitted. */
  readonly defaultProjectId?: string;
  /** When `true`, requires `network` to be selected whenever `currency` is a crypto asset. Defaults to `false`. */
  readonly requireNetworkForCrypto?: boolean;
}

/**
 * Full React Hook Form v7 `Resolver<PaymosCreateInvoiceFormValues>` validating
 * Paymos `POST /v1/invoices` forms against the exact Paymos domain catalog:
 * - `project_id` (`prj_*`)
 * - `currency` (45 ISO-4217 fiats, 4 stablecoins 2dp, gold-backed `XAUT` 6dp)
 * - `amount` (canonical string decimal matching exact currency decimals; rejects floats/zero/excess dp)
 * - `network` (FORBIDDEN on fiat currencies; compatible deposit network from 13 mainnet networks on crypto)
 * - `external_order_id` (`1..128`, case-sensitive ordinal `wgt_` ban while allowing `WGT_*`)
 * - `customer_fee_percent` (optional strict integer `0..100`)
 * - `client_id` (optional `<= 200`)
 * - `products[]` (optional `useFieldArray` line items `1..50`, `null` preserved)
 */
export function paymosInvoiceResolver(
  options: PaymosInvoiceResolverOptions = {},
): RhfResolver<PaymosCreateInvoiceFormValues> {
  const requireNetworkForCrypto = options.requireNetworkForCrypto === true;

  return async (
    rawValues: PaymosCreateInvoiceFormValues,
  ): Promise<RhfResolverResult<PaymosCreateInvoiceFormValues>> => {
    const input =
      rawValues !== null && typeof rawValues === "object"
        ? rawValues
        : ({} as PaymosCreateInvoiceFormValues);
    const fieldErrors: RhfFieldErrors<PaymosCreateInvoiceFormValues> = {};

    // 1. project_id
    const rawProjectId =
      hasNonEmptyValue(input.project_id) ? input.project_id : options.defaultProjectId;
    const projectRes = validateProjectIdValue(rawProjectId);
    if (!projectRes.valid) {
      fieldErrors.project_id = makeError(projectRes.code ?? "invalid_project_id", projectRes.message!);
    }

    // 2. currency
    const rawCurrency = typeof input.currency === "string" ? input.currency.trim() : "";
    let validCurrency: PaymosCurrency | undefined;
    if (rawCurrency.length === 0) {
      fieldErrors.currency = makeError("required", "Currency is required.");
    } else if (!isPaymosCurrency(rawCurrency)) {
      fieldErrors.currency = makeError(
        "invalid_currency",
        `Unsupported Paymos currency "${rawCurrency}". Select one of the 5 crypto assets or 45 ISO 4217 fiats.`,
      );
    } else {
      validCurrency = rawCurrency;
    }

    // 3. amount (strict string decimal checked against currency minor-unit decimals)
    if (input.amount === undefined || input.amount === null || input.amount === "") {
      fieldErrors.amount = makeError("required", "Amount is required.");
    } else if (typeof input.amount !== "string") {
      fieldErrors.amount = makeError(
        "invalid_type",
        "Amount must be a decimal string (never a JavaScript number).",
      );
    } else if (validCurrency) {
      const amountRes = validateDecimalAmount(input.amount, validCurrency);
      if (!amountRes.valid) {
        fieldErrors.amount = makeError(
          "invalid_amount",
          amountRes.reason ?? "Invalid monetary amount.",
        );
      }
    } else {
      // Currency invalid; still catch obviously malformed amounts
      if (input.amount !== input.amount.trim() || !/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(input.amount)) {
        fieldErrors.amount = makeError(
          "invalid_amount",
          "Amount must be a canonical positive decimal string.",
        );
      }
    }

    // 4. network (FORBIDDEN for fiat; validated against 13 deposit networks + asset compatibility for crypto)
    const rawNetwork =
      typeof input.network === "string" ? input.network.trim() : "";
    let validNetwork: PaymosDepositNetwork | undefined;
    if (validCurrency && isPaymosFiatCurrency(validCurrency)) {
      if (rawNetwork.length > 0) {
        fieldErrors.network = makeError(
          "network_forbidden_for_fiat",
          `Network must be omitted for fiat currency ${validCurrency} (network is only allowed for crypto-denominated invoices).`,
        );
      }
    } else if (validCurrency && isPaymosCryptoAsset(validCurrency)) {
      if (rawNetwork.length === 0) {
        if (requireNetworkForCrypto) {
          fieldErrors.network = makeError(
            "required",
            `Network is required for ${validCurrency} invoices.`,
          );
        }
      } else if (!isPaymosDepositNetwork(rawNetwork)) {
        fieldErrors.network = makeError(
          "invalid_network",
          `Unsupported Paymos deposit network "${rawNetwork}".`,
        );
      } else if (!isAssetCompatibleWithNetwork(validCurrency, rawNetwork, "deposit")) {
        const compatible = getCompatibleNetworksForAsset(validCurrency, "deposit").join(", ");
        fieldErrors.network = makeError(
          "incompatible_network",
          `${validCurrency} is not supported on ${rawNetwork}. Compatible deposit networks: ${compatible}.`,
        );
      } else {
        validNetwork = rawNetwork;
      }
    } else if (rawNetwork.length > 0 && !isPaymosDepositNetwork(rawNetwork)) {
      fieldErrors.network = makeError(
        "invalid_network",
        `Unsupported Paymos deposit network "${rawNetwork}".`,
      );
    }

    // 5. external_order_id (1..128, case-sensitive ordinal "wgt_" ban)
    const orderRes = validateExternalOrderIdValue(input.external_order_id, "invoice");
    if (!orderRes.valid) {
      fieldErrors.external_order_id = makeError(
        orderRes.code ?? "invalid_external_order_id",
        orderRes.message!,
      );
    }

    // 6. customer_fee_percent (optional strict integer 0..100)
    const feeRes = validateCustomerFeePercentValue(input.customer_fee_percent);
    if (!feeRes.valid) {
      fieldErrors.customer_fee_percent = makeError(
        feeRes.code ?? "invalid_customer_fee_percent",
        feeRes.message!,
      );
    }

    // 7. client_id (optional <= 200)
    const clientRes = validateClientIdValue(input.client_id);
    if (!clientRes.valid) {
      fieldErrors.client_id = makeError(clientRes.code ?? "invalid_client_id", clientRes.message!);
    }

    // 8. products[] (optional useFieldArray 1..50 items; null preserved)
    const productsRes = normalizeInvoiceProducts(input.products);
    if (!productsRes.valid) {
      if (productsRes.arrayError) {
        fieldErrors.products = productsRes.arrayError;
      } else if (productsRes.itemErrors) {
        fieldErrors.products = productsRes.itemErrors;
      }
    }

    if (Object.keys(fieldErrors).length > 0) {
      return {
        values: {} as Record<string, never>,
        errors: fieldErrors as RhfFieldErrors<Record<string, unknown>>,
      };
    }

    const cleanOutput: PaymosCreateInvoiceInput = {
      project_id: projectRes.normalized!,
      amount: input.amount,
      currency: validCurrency!,
      ...(validNetwork !== undefined ? { network: validNetwork } : {}),
      external_order_id: orderRes.normalized!,
      ...(feeRes.normalized !== undefined ? { customer_fee_percent: feeRes.normalized } : {}),
      ...(clientRes.normalized !== undefined ? { client_id: clientRes.normalized } : {}),
      ...(productsRes.value !== undefined ? { products: productsRes.value } : {}),
    };

    return {
      values: cleanOutput as unknown as PaymosCreateInvoiceFormValues,
      errors: {} as Record<string, never>,
    };
  };
}

/**
 * Full React Hook Form v7 `Resolver<PaymosCreateWithdrawalFormValues>` for the exact 5-field
 * Paymos `POST /v1/withdrawals` contract (`amount`, `currency`, `network`, `destination_address`,
 * `external_order_id`). Rejects `project_id` and deposit-only networks (`NEAR`, `SUI`).
 */
export function paymosWithdrawalResolver(): RhfResolver<PaymosCreateWithdrawalFormValues> {
  return async (
    rawValues: PaymosCreateWithdrawalFormValues,
  ): Promise<RhfResolverResult<PaymosCreateWithdrawalFormValues>> => {
    const input =
      rawValues !== null && typeof rawValues === "object"
        ? rawValues
        : ({} as PaymosCreateWithdrawalFormValues);
    const fieldErrors: RhfFieldErrors<PaymosCreateWithdrawalFormValues> = {};

    // Withdrawals draw from unified merchant balances and MUST NOT carry project_id
    const rawRecord = input as unknown as Record<string, unknown>;
    if (hasNonEmptyValue(rawRecord.project_id)) {
      fieldErrors.project_id = makeError(
        "forbidden_field",
        "project_id is not accepted on Paymos withdrawals (withdrawals draw from the unified merchant balance).",
      );
    }

    // 1. currency (5 crypto assets only)
    const rawCurrency = typeof input.currency === "string" ? input.currency.trim() : "";
    let validCurrency: PaymosCryptoAsset | undefined;
    if (rawCurrency.length === 0) {
      fieldErrors.currency = makeError("required", "Withdrawal currency is required.");
    } else if (!isPaymosCryptoAsset(rawCurrency)) {
      fieldErrors.currency = makeError(
        "invalid_currency",
        `Unsupported Paymos withdrawal currency "${rawCurrency}". Expected USDT, USDC, USD1, DAI, or XAUT.`,
      );
    } else {
      validCurrency = rawCurrency;
    }

    // 2. network (11 withdrawal networks; explicitly reject deposit-only NEAR and SUI)
    const rawNetwork = typeof input.network === "string" ? input.network.trim() : "";
    let validNetwork: PaymosWithdrawalNetwork | undefined;
    if (rawNetwork.length === 0) {
      fieldErrors.network = makeError("required", "Withdrawal network is required.");
    } else if (isPaymosDepositOnlyNetwork(rawNetwork)) {
      fieldErrors.network = makeError(
        "deposit_only_network",
        `Network ${rawNetwork} is deposit-only and not supported for Paymos withdrawals.`,
      );
    } else if (!isPaymosWithdrawalNetwork(rawNetwork)) {
      fieldErrors.network = makeError(
        "invalid_network",
        `Unsupported Paymos withdrawal network "${rawNetwork}".`,
      );
    } else if (validCurrency && !isAssetCompatibleWithNetwork(validCurrency, rawNetwork, "withdrawal")) {
      const compatible = getCompatibleNetworksForAsset(validCurrency, "withdrawal").join(", ");
      fieldErrors.network = makeError(
        "incompatible_network",
        `${validCurrency} withdrawals are not supported on ${rawNetwork}. Compatible networks: ${compatible}.`,
      );
    } else {
      validNetwork = rawNetwork;
    }

    // 3. amount (strict string decimal checked against on-chain token decimals for (currency, network))
    if (input.amount === undefined || input.amount === null || input.amount === "") {
      fieldErrors.amount = makeError("required", "Withdrawal amount is required.");
    } else if (typeof input.amount !== "string") {
      fieldErrors.amount = makeError(
        "invalid_type",
        "Withdrawal amount must be a decimal string (never a JavaScript number).",
      );
    } else if (validCurrency && validNetwork) {
      const amtRes = validateWithdrawalDecimalAmount(input.amount, validCurrency, validNetwork);
      if (!amtRes.valid) {
        fieldErrors.amount = makeError(
          "invalid_amount",
          amtRes.reason ?? "Invalid withdrawal amount.",
        );
      }
    } else {
      if (input.amount !== input.amount.trim() || !/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(input.amount)) {
        fieldErrors.amount = makeError(
          "invalid_amount",
          "Withdrawal amount must be a canonical positive decimal string.",
        );
      }
    }

    // 4. destination_address (validated per network family: EVM, TRON, TON, SOL)
    const rawAddress = typeof input.destination_address === "string"
      ? input.destination_address.trim()
      : "";
    if (rawAddress.length === 0) {
      fieldErrors.destination_address = makeError("required", "destination_address is required.");
    } else if (
      typeof input.destination_address === "string" &&
      (containsControlChar(input.destination_address) || containsLoneSurrogate(input.destination_address))
    ) {
      fieldErrors.destination_address = makeError(
        "invalid_address",
        "destination_address must not contain control characters.",
      );
    } else if (validNetwork) {
      const addrRes = validateDestinationAddress(rawAddress, validNetwork);
      if (!addrRes.valid) {
        fieldErrors.destination_address = makeError(
          "invalid_address",
          addrRes.reason ?? "Invalid destination address.",
        );
      }
    }

    // 5. external_order_id (1..200 chars, NO wgt_ ban on withdrawals)
    const orderRes = validateExternalOrderIdValue(input.external_order_id, "withdrawal");
    if (!orderRes.valid) {
      fieldErrors.external_order_id = makeError(
        orderRes.code ?? "invalid_external_order_id",
        orderRes.message!,
      );
    }

    if (Object.keys(fieldErrors).length > 0) {
      return {
        values: {} as Record<string, never>,
        errors: fieldErrors as RhfFieldErrors<Record<string, unknown>>,
      };
    }

    const cleanOutput: PaymosCreateWithdrawalInput = {
      amount: input.amount,
      currency: validCurrency!,
      network: validNetwork!,
      destination_address: rawAddress,
      external_order_id: orderRes.normalized!,
    };

    return {
      values: cleanOutput as unknown as PaymosCreateWithdrawalFormValues,
      errors: {} as Record<string, never>,
    };
  };
}

/**
 * Full React Hook Form v7 `Resolver<PaymosCreateRefundFormValues>` for the exact 3-field
 * Paymos `POST /v1/refunds` contract (`invoice_id`, `mode`, `external_order_id`).
 * Rejects server-calculated forbidden fields (`amount`, `currency`, `network`,
 * `destination_address`, `address`, `parts`).
 */
export function paymosRefundResolver(): RhfResolver<PaymosCreateRefundFormValues> {
  return async (
    rawValues: PaymosCreateRefundFormValues,
  ): Promise<RhfResolverResult<PaymosCreateRefundFormValues>> => {
    const input =
      rawValues !== null && typeof rawValues === "object"
        ? rawValues
        : ({} as PaymosCreateRefundFormValues);
    const fieldErrors: RhfFieldErrors<PaymosCreateRefundFormValues> = {};

    const rawRecord = input as unknown as Record<string, unknown>;
    for (const forbidden of PAYMOS_REFUND_FORBIDDEN_FIELDS) {
      if (hasNonEmptyValue(rawRecord[forbidden])) {
        fieldErrors[forbidden] = makeError(
          "forbidden_field",
          `Field "${forbidden}" is not accepted on Paymos refunds (amounts and routing are server-calculated).`,
        );
      }
    }

    const invoiceRes = validateInvoiceIdValue(input.invoice_id);
    if (!invoiceRes.valid) {
      fieldErrors.invoice_id = makeError(
        invoiceRes.code ?? "invalid_invoice_id",
        invoiceRes.message!,
      );
    }

    const rawMode = typeof input.mode === "string" ? input.mode.trim() : "";
    let validMode: PaymosRefundMode | undefined;
    if (rawMode.length === 0) {
      fieldErrors.mode = makeError("required", "Refund mode is required.");
    } else if (!isPaymosRefundMode(rawMode)) {
      fieldErrors.mode = makeError(
        "invalid_mode",
        'Refund mode must be either "full" or "overpayment".',
      );
    } else {
      validMode = rawMode;
    }

    const orderRes = validateExternalOrderIdValue(input.external_order_id, "refund");
    if (!orderRes.valid) {
      fieldErrors.external_order_id = makeError(
        orderRes.code ?? "invalid_external_order_id",
        orderRes.message!,
      );
    }

    if (Object.keys(fieldErrors).length > 0) {
      return {
        values: {} as Record<string, never>,
        errors: fieldErrors as RhfFieldErrors<Record<string, unknown>>,
      };
    }

    const cleanOutput: PaymosCreateRefundInput = {
      invoice_id: invoiceRes.normalized!,
      mode: validMode!,
      external_order_id: orderRes.normalized!,
    };

    return {
      values: cleanOutput as unknown as PaymosCreateRefundFormValues,
      errors: {} as Record<string, never>,
    };
  };
}

export interface PaymosPaymentChannelResolverOptions {
  readonly defaultProjectId?: string;
}

/**
 * Full React Hook Form v7 `Resolver<PaymosCreatePaymentChannelFormValues>` for the exact 2-field
 * Paymos `POST /v1/payment-channels` contract (`project_id`, `external_id`).
 */
export function paymosPaymentChannelResolver(
  options: PaymosPaymentChannelResolverOptions = {},
): RhfResolver<PaymosCreatePaymentChannelFormValues> {
  return async (
    rawValues: PaymosCreatePaymentChannelFormValues,
  ): Promise<RhfResolverResult<PaymosCreatePaymentChannelFormValues>> => {
    const input =
      rawValues !== null && typeof rawValues === "object"
        ? rawValues
        : ({} as PaymosCreatePaymentChannelFormValues);
    const fieldErrors: RhfFieldErrors<PaymosCreatePaymentChannelFormValues> = {};

    const rawProjectId =
      hasNonEmptyValue(input.project_id) ? input.project_id : options.defaultProjectId;
    const projectRes = validateProjectIdValue(rawProjectId);
    if (!projectRes.valid) {
      fieldErrors.project_id = makeError(projectRes.code ?? "invalid_project_id", projectRes.message!);
    }

    const externalRes = validateExternalIdValue(input.external_id);
    if (!externalRes.valid) {
      fieldErrors.external_id = makeError(
        externalRes.code ?? "invalid_external_id",
        externalRes.message!,
      );
    }

    if (Object.keys(fieldErrors).length > 0) {
      return {
        values: {} as Record<string, never>,
        errors: fieldErrors as RhfFieldErrors<Record<string, unknown>>,
      };
    }

    const cleanOutput: PaymosCreatePaymentChannelInput = {
      project_id: projectRes.normalized!,
      external_id: externalRes.normalized!,
    };

    return {
      values: cleanOutput as unknown as PaymosCreatePaymentChannelFormValues,
      errors: {} as Record<string, never>,
    };
  };
}

/**
 * Full React Hook Form v7 `Resolver<PaymosCancelReasonFormValues>` for `POST /v1/invoices/{id}/cancel`
 * and `POST /v1/withdrawals/{id}/cancel` (`{ reason }` 1..500 UTF-16 code units).
 */
export function paymosCancelReasonResolver(): RhfResolver<PaymosCancelReasonFormValues> {
  return async (
    rawValues: PaymosCancelReasonFormValues,
  ): Promise<RhfResolverResult<PaymosCancelReasonFormValues>> => {
    const input =
      rawValues !== null && typeof rawValues === "object"
        ? rawValues
        : ({} as PaymosCancelReasonFormValues);
    const reasonRes = validateCancelReasonValue(input.reason);
    if (!reasonRes.valid) {
      return {
        values: {} as Record<string, never>,
        errors: {
          reason: makeError(reasonRes.code ?? "invalid_reason", reasonRes.message!),
        },
      };
    }

    const cleanOutput: PaymosCancelReasonInput = { reason: reasonRes.normalized! };
    return {
      values: cleanOutput as unknown as PaymosCancelReasonFormValues,
      errors: {} as Record<string, never>,
    };
  };
}

// ---------------------------------------------------------------------------
// Invoice State Sanitization & Reorg-Safe Reconciliation (`Invoice` domain rules)
// ---------------------------------------------------------------------------

function parseTimestampMs(
  value: unknown,
  fieldName: string,
): { raw: number | string; ms: number } {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 1 || value > 999_999_999_999) {
      throw new PaymosStateError(
        `${fieldName} must be a positive Unix timestamp in seconds.`,
        "invalid_timestamp",
      );
    }
    return { raw: value, ms: value * 1000 };
  }
  if (typeof value !== "string" || value.trim().length === 0 || containsControlChar(value)) {
    throw new PaymosStateError(
      `${fieldName} must be a Unix timestamp (seconds) or ISO-8601 timestamp string.`,
      "invalid_timestamp",
    );
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new PaymosStateError(
      `${fieldName} is not a parseable ISO-8601 timestamp.`,
      "invalid_timestamp",
    );
  }
  return { raw: value, ms };
}

/**
 * Validates and sanitizes a raw Paymos invoice state record:
 * - Verifies `invoice_id`, `status` (9 canonical wire statuses)
 * - Verifies `payment_url` against Hosted Checkout allowlist bound to `invoice_id`
 * - Verifies `paid_late_at` eligibility (`expired`/`underpaid`/`cancelled` only) and `paid_late_at >= expires_at`
 */
export function sanitizePaymosInvoiceState(raw: Record<string, unknown>): PaymosInvoiceState {
  const rawId = raw.invoice_id ?? raw.id;
  const invoiceId = assertValidInvoiceId(rawId);

  if (!isPaymosInvoiceStatus(raw.status)) {
    throw new PaymosStateError(
      `Unsupported Paymos invoice status "${String(raw.status)}".`,
      "invalid_status",
    );
  }
  const status: PaymosInvoiceStatus = raw.status;

  let paymentUrl: string | undefined;
  if (raw.payment_url !== undefined && raw.payment_url !== null) {
    const urlCheck = validateCheckoutUrl(raw.payment_url, invoiceId);
    if (!urlCheck.valid || !urlCheck.normalizedUrl) {
      throw new PaymosStateError(
        urlCheck.reason ?? "Invalid Hosted Checkout payment_url.",
        "invalid_checkout_url",
      );
    }
    paymentUrl = urlCheck.normalizedUrl;
  }

  let expiresAt: number | string | undefined;
  let expiresAtMs: number | undefined;
  if (raw.expires_at !== undefined && raw.expires_at !== null) {
    const parsed = parseTimestampMs(raw.expires_at, "expires_at");
    expiresAt = parsed.raw;
    expiresAtMs = parsed.ms;
  }

  let paidLateAt: number | string | undefined;
  if (raw.paid_late_at !== undefined && raw.paid_late_at !== null) {
    if (!isPaidLateEligibleStatus(status)) {
      throw new PaymosStateError(
        `paid_late_at is only valid on expired, underpaid, or cancelled invoices (received status "${status}").`,
        "invalid_paid_late_status",
      );
    }
    const parsed = parseTimestampMs(raw.paid_late_at, "paid_late_at");
    if (expiresAtMs !== undefined && parsed.ms < expiresAtMs) {
      throw new PaymosStateError(
        "paid_late_at must be greater than or equal to expires_at.",
        "invalid_paid_late_timestamp",
      );
    }
    paidLateAt = parsed.raw;
  }

  // Enforce atomic `(amount, currency)` pairing whenever either field is present
  const hasAmount = raw.amount !== undefined && raw.amount !== null;
  const hasCurrency = raw.currency !== undefined && raw.currency !== null;
  let validAmount: string | undefined;
  let validCurrency: string | undefined;
  if (hasAmount !== hasCurrency) {
    throw new PaymosStateError(
      "Invoice amount and currency must be provided together as an atomic pair.",
      "incomplete_monetary_pair",
    );
  }
  if (hasAmount && hasCurrency) {
    if (typeof raw.currency !== "string" || !isPaymosCurrency(raw.currency)) {
      throw new PaymosStateError(
        `Unsupported Paymos invoice currency "${String(raw.currency)}".`,
        "invalid_currency",
      );
    }
    const amtCheck = validateDecimalAmount(raw.amount, raw.currency);
    if (!amtCheck.valid) {
      throw new PaymosStateError(
        amtCheck.reason ?? "Invalid Paymos invoice amount.",
        "invalid_amount",
      );
    }
    validAmount = raw.amount as string;
    validCurrency = raw.currency;
  }

  let updatedAt: number | string | undefined;
  if (raw.updated_at !== undefined && raw.updated_at !== null) {
    updatedAt = parseTimestampMs(raw.updated_at, "updated_at").raw;
  }

  return Object.freeze({
    invoice_id: invoiceId,
    status,
    ...(paymentUrl !== undefined ? { payment_url: paymentUrl } : {}),
    ...(validAmount !== undefined ? { amount: validAmount } : {}),
    ...(validCurrency !== undefined ? { currency: validCurrency } : {}),
    ...(typeof raw.network === "string" ? { network: raw.network } : {}),
    ...(typeof raw.external_order_id === "string" ? { external_order_id: raw.external_order_id } : {}),
    ...(typeof raw.client_id === "string" ? { client_id: raw.client_id } : {}),
    ...(typeof raw.customer_fee_percent === "number"
      ? { customer_fee_percent: raw.customer_fee_percent }
      : {}),
    ...(typeof raw.is_test === "boolean" ? { is_test: raw.is_test } : {}),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(paidLateAt !== undefined ? { paid_late_at: paidLateAt } : {}),
    ...(updatedAt !== undefined ? { updated_at: updatedAt } : {}),
  });
}

/**
 * Reconciles a previous {@link PaymosInvoiceState} with an incoming state update:
 * - Enforces same `invoice_id` and same `is_test` environment partition
 * - Rejects stale out-of-order updates where `incoming.updated_at < previous.updated_at`
 * - Enforces atomic `(amount, currency)` pairing and blocks cross-domain fiat/crypto currency replacement
 * - Enforces `canTransitionInvoiceStatus` (including valid reorg rewinds
 *   `confirming -> awaiting_payment` and `underpaid_waiting -> awaiting_payment`,
 *   `cancelled` reachable only from `awaiting_client`, and terminal immutability)
 * - Enforces write-once `paid_late_at` (`paid_late_at >= expires_at`, never overwritten once set)
 */
export function reconcilePaymosInvoiceState(
  previous: PaymosInvoiceState | null | undefined,
  incomingRaw: PaymosInvoiceState | Record<string, unknown>,
): PaymosInvoiceState {
  const incoming = sanitizePaymosInvoiceState(incomingRaw as Record<string, unknown>);
  if (!previous) {
    return incoming;
  }

  if (previous.invoice_id !== incoming.invoice_id) {
    throw new PaymosStateError(
      `Cannot reconcile mismatched invoice_id ("${previous.invoice_id}" vs "${incoming.invoice_id}").`,
      "invoice_id_mismatch",
    );
  }
  if (
    previous.is_test !== undefined &&
    incoming.is_test !== undefined &&
    previous.is_test !== incoming.is_test
  ) {
    throw new PaymosPartitionConflictError(
      "Cannot reconcile invoice states across Sandbox (is_test=true) and Production (is_test=false).",
    );
  }

  // Reject stale out-of-order updates based on updated_at timestamps (on non-terminal & same-terminal transitions)
  if (previous.updated_at !== undefined && incoming.updated_at !== undefined) {
    const prevUpdatedMs = parseTimestampMs(previous.updated_at, "updated_at").ms;
    const incUpdatedMs = parseTimestampMs(incoming.updated_at, "updated_at").ms;
    if (incUpdatedMs < prevUpdatedMs) {
      throw new PaymosStateError(
        "Stale invoice update rejected: incoming updated_at is older than previous state.",
        "stale_update",
      );
    }
  }

  // Enforce monetary currency immutability / forbid fiat-vs-crypto cross-domain replacement
  if (previous.currency !== undefined && incoming.currency !== undefined) {
    if (
      isPaymosFiatCurrency(previous.currency) !== isPaymosFiatCurrency(incoming.currency) ||
      previous.currency !== incoming.currency
    ) {
      throw new PaymosStateError(
        `Cannot replace invoice currency "${previous.currency}" with "${incoming.currency}".`,
        "currency_mismatch",
      );
    }
  }

  if (!canTransitionInvoiceStatus(previous.status, incoming.status)) {
    throw new PaymosStateError(
      `Invalid Paymos invoice status transition from "${previous.status}" to "${incoming.status}".`,
      "invalid_status_transition",
    );
  }

  // Enforce write-once `paid_late_at` and `paid_late_at >= expires_at`
  const effectiveExpiresAt = incoming.expires_at ?? previous.expires_at;
  let effectivePaidLateAt = previous.paid_late_at;
  if (incoming.paid_late_at !== undefined) {
    if (previous.paid_late_at !== undefined && previous.paid_late_at !== incoming.paid_late_at) {
      throw new PaymosStateError(
        "paid_late_at is write-once and cannot be overwritten with a different timestamp.",
        "paid_late_at_immutable",
      );
    }
    if (effectiveExpiresAt !== undefined) {
      const expMs = parseTimestampMs(effectiveExpiresAt, "expires_at").ms;
      const lateMs = parseTimestampMs(incoming.paid_late_at, "paid_late_at").ms;
      if (lateMs < expMs) {
        throw new PaymosStateError(
          "paid_late_at must be greater than or equal to expires_at.",
          "invalid_paid_late_timestamp",
        );
      }
    }
    effectivePaidLateAt = incoming.paid_late_at;
  }

  return Object.freeze({
    ...previous,
    ...incoming,
    ...(effectiveExpiresAt !== undefined ? { expires_at: effectiveExpiresAt } : {}),
    ...(effectivePaidLateAt !== undefined ? { paid_late_at: effectivePaidLateAt } : {}),
  });
}

/**
 * Reconciles an invoice state directly from a verified Paymos invoice webhook envelope.
 * Propagates `envelope.occurred_at` as fallback `updated_at` when `data.updated_at` is absent.
 */
export function reconcilePaymosInvoiceWebhook(
  previous: PaymosInvoiceState | null | undefined,
  envelope: PaymosWebhookEnvelope<Record<string, unknown>>,
): PaymosInvoiceState {
  if (!envelope || typeof envelope !== "object" || !envelope.data || typeof envelope.data !== "object") {
    throw new PaymosStateError("Webhook envelope data must be an object.", "invalid_webhook_data");
  }
  const effectiveIsTest =
    typeof envelope.data.is_test === "boolean" ? envelope.data.is_test : envelope.is_test;
  const effectiveUpdatedAt =
    envelope.data.updated_at !== undefined && envelope.data.updated_at !== null
      ? envelope.data.updated_at
      : envelope.occurred_at;
  const merged: Record<string, unknown> = {
    ...envelope.data,
    ...(typeof effectiveIsTest === "boolean" ? { is_test: effectiveIsTest } : {}),
    ...(effectiveUpdatedAt !== undefined ? { updated_at: effectiveUpdatedAt } : {}),
  };
  return reconcilePaymosInvoiceState(previous, merged);
}
