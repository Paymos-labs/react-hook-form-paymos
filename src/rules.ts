/**
 * Field-level React Hook Form v7 `RegisterOptions` rule builders for Paymos forms.
 *
 * Compatible with both `register(name, rules)` and `<Controller rules={rules}>`.
 * 100% browser-safe (zero Node built-ins, zero Buffer/process).
 */

import {
  getCompatibleNetworksForAsset,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosRefundMode,
  isPaymosWithdrawalNetwork,
  validateDecimalAmount,
  validateDestinationAddress,
  validateWithdrawalDecimalAmount,
} from "./catalog.js";
import {
  validateCancelReasonValue,
  validateClientIdValue,
  validateCustomerFeePercentValue,
  validateExternalIdValue,
  validateExternalOrderIdValue,
  validateInvoiceIdValue,
  validateProductDescriptionValue,
  validateProductQuantityValue,
  validateProductTitleValue,
  validateProductUnitAmountValue,
  validateProjectIdValue,
  type ExternalOrderIdKind,
} from "./resolver.js";
import type { RhfRegisterOptions } from "./types.js";

export type FieldValueSource<TFormValues = any> =
  | string
  | ((formValues: TFormValues) => string | null | undefined);

function resolveSource<TFormValues>(
  source: FieldValueSource<TFormValues>,
  formValues: TFormValues,
): string {
  const raw = typeof source === "function" ? source(formValues) : source;
  return typeof raw === "string" ? raw.trim() : "";
}

export interface PaymosAmountRulesOptions<TFormValues = any> {
  readonly kind?: "invoice" | "withdrawal" | undefined;
  readonly network?: FieldValueSource<TFormValues> | undefined;
}

/**
 * Field-level React Hook Form `RegisterOptions` for Paymos monetary `amount` inputs.
 * Validates strict canonical positive decimal strings against exact currency decimals
 * (45 fiats `0`/`2`/`3`dp, 4 stablecoins `2`dp, gold-backed `XAUT` `6`dp, or on-chain
 * token decimals for withdrawals).
 */
export function paymosAmountRules<TFormValues = any>(
  currency: FieldValueSource<TFormValues>,
  options: PaymosAmountRulesOptions<TFormValues> = {},
): RhfRegisterOptions<any, any> {
  const kind = options.kind ?? "invoice";
  return {
    required: "Amount is required.",
    validate: (value, formValues) => {
      if (typeof value !== "string") {
        return "Amount must be a decimal string (never a JavaScript number).";
      }
      const resolvedCurrency = resolveSource(currency, formValues);
      if (resolvedCurrency.length === 0) {
        return "Select a currency before entering an amount.";
      }
      if (kind === "withdrawal") {
        const resolvedNetwork = options.network
          ? resolveSource(options.network, formValues)
          : formValues && typeof formValues === "object" && typeof formValues.network === "string"
            ? formValues.network.trim()
            : "";
        if (resolvedNetwork.length === 0) {
          return "Select a withdrawal network before entering an amount.";
        }
        const res = validateWithdrawalDecimalAmount(value, resolvedCurrency, resolvedNetwork);
        return res.valid ? true : (res.reason ?? "Invalid withdrawal amount.");
      }
      const res = validateDecimalAmount(value, resolvedCurrency);
      return res.valid ? true : (res.reason ?? "Invalid monetary amount.");
    },
  };
}

export interface PaymosNetworkRulesOptions {
  /** Require network selection for crypto invoices (always required for withdrawals). Defaults to `false`. */
  readonly requiredForCrypto?: boolean | undefined;
}

/**
 * Field-level React Hook Form `RegisterOptions` for Paymos `network` inputs:
 * - On `"deposit"` invoices: FORBIDS `network` when `currency` is fiat; validates against
 *   the 13 mainnet deposit networks + asset compatibility when `currency` is crypto.
 * - On `"withdrawal"`: requires one of the 11 withdrawal networks (explicitly rejecting
 *   deposit-only `NEAR` and `SUI`) compatible with the selected crypto asset.
 */
export function paymosNetworkRules<TFormValues = any>(
  currency: FieldValueSource<TFormValues>,
  kind: "deposit" | "withdrawal" = "deposit",
  options: PaymosNetworkRulesOptions = {},
): RhfRegisterOptions<any, any> {
  const requiredForCrypto = kind === "withdrawal" || options.requiredForCrypto === true;

  return {
    validate: (value, formValues) => {
      const resolvedCurrency = resolveSource(currency, formValues);
      const rawNetwork = typeof value === "string" ? value.trim() : "";

      if (kind === "withdrawal") {
        if (rawNetwork.length === 0) {
          return "Withdrawal network is required.";
        }
        if (isPaymosDepositOnlyNetwork(rawNetwork)) {
          return `Network ${rawNetwork} is deposit-only and not supported for Paymos withdrawals.`;
        }
        if (!isPaymosWithdrawalNetwork(rawNetwork)) {
          return `Unsupported Paymos withdrawal network "${rawNetwork}".`;
        }
        if (
          resolvedCurrency.length > 0 &&
          isPaymosCryptoAsset(resolvedCurrency) &&
          !isAssetCompatibleWithNetwork(resolvedCurrency, rawNetwork, "withdrawal")
        ) {
          const compatible = getCompatibleNetworksForAsset(resolvedCurrency, "withdrawal").join(", ");
          return `${resolvedCurrency} withdrawals are not supported on ${rawNetwork}. Compatible networks: ${compatible}.`;
        }
        return true;
      }

      // Deposit invoice rules
      if (resolvedCurrency.length > 0 && isPaymosFiatCurrency(resolvedCurrency)) {
        if (rawNetwork.length > 0) {
          return `Network must be omitted for fiat currency ${resolvedCurrency}.`;
        }
        return true;
      }
      if (rawNetwork.length === 0) {
        if (requiredForCrypto && isPaymosCryptoAsset(resolvedCurrency)) {
          return `Network is required for ${resolvedCurrency} invoices.`;
        }
        return true;
      }
      if (!isPaymosDepositNetwork(rawNetwork)) {
        return `Unsupported Paymos deposit network "${rawNetwork}".`;
      }
      if (
        resolvedCurrency.length > 0 &&
        isPaymosCryptoAsset(resolvedCurrency) &&
        !isAssetCompatibleWithNetwork(resolvedCurrency, rawNetwork, "deposit")
      ) {
        const compatible = getCompatibleNetworksForAsset(resolvedCurrency, "deposit").join(", ");
        return `${resolvedCurrency} is not supported on ${rawNetwork}. Compatible deposit networks: ${compatible}.`;
      }
      return true;
    },
  };
}

/**
 * Field-level React Hook Form `RegisterOptions` for Paymos `external_order_id`:
 * - `"invoice"` (default): `1..128` chars + case-sensitive ordinal `wgt_` prefix ban (`WGT_*` allowed).
 * - `"withdrawal"` / `"refund"`: `1..200` chars, NO `wgt_` ban.
 */
export function paymosExternalOrderIdRules(
  kind: ExternalOrderIdKind = "invoice",
): RhfRegisterOptions<any, any> {
  return {
    required: "external_order_id is required.",
    validate: (value) => {
      const res = validateExternalOrderIdValue(value, kind);
      return res.valid ? true : (res.message ?? "Invalid external_order_id.");
    },
  };
}

/**
 * Field-level React Hook Form `RegisterOptions` for Paymos withdrawal `destination_address`.
 * Validates per network family (EVM `0x`+40 hex, TRON `T`+33 Base58Check, TON raw/mainnet user-friendly,
 * SOL 32-byte Base58) and rejects deposit-only `NEAR` and `SUI`.
 */
export function paymosDestinationAddressRules<TFormValues = any>(
  network: FieldValueSource<TFormValues>,
): RhfRegisterOptions<any, any> {
  return {
    required: "destination_address is required.",
    validate: (value, formValues) => {
      const resolvedNetwork = resolveSource(network, formValues);
      if (resolvedNetwork.length === 0) {
        return "Select a withdrawal network before entering destination_address.";
      }
      if (typeof value !== "string") {
        return "destination_address must be a string.";
      }
      const res = validateDestinationAddress(value.trim(), resolvedNetwork);
      return res.valid ? true : (res.reason ?? "Invalid destination address.");
    },
  };
}

/**
 * Field-level React Hook Form `RegisterOptions` for optional invoice `customer_fee_percent` (`0..100` strict integer).
 */
export function paymosCustomerFeePercentRules(): RhfRegisterOptions<any, any> {
  return {
    validate: (value) => {
      const res = validateCustomerFeePercentValue(value);
      return res.valid ? true : (res.message ?? "customer_fee_percent must be an integer 0..100.");
    },
  };
}

/**
 * Field-level React Hook Form `RegisterOptions` bundle for `useFieldArray` invoice `products[]` items.
 */
export interface PaymosProductItemRuleSet {
  readonly title: RhfRegisterOptions<any, any>;
  readonly quantity: RhfRegisterOptions<any, any>;
  readonly unit_amount: RhfRegisterOptions<any, any>;
  readonly description: RhfRegisterOptions<any, any>;
}

export function paymosProductItemRules(): PaymosProductItemRuleSet {
  return Object.freeze({
    title: {
      required: "Product title is required.",
      validate: (value: any) => {
        const res = validateProductTitleValue(value);
        return res.valid ? true : (res.message ?? "Invalid product title.");
      },
    },
    quantity: {
      required: "Product quantity is required.",
      validate: (value: any) => {
        const res = validateProductQuantityValue(value);
        return res.valid ? true : (res.message ?? "Invalid product quantity.");
      },
    },
    unit_amount: {
      required: "Product unit_amount is required.",
      validate: (value: any) => {
        const res = validateProductUnitAmountValue(value);
        return res.valid ? true : (res.message ?? "Invalid product unit_amount.");
      },
    },
    description: {
      validate: (value: any) => {
        const res = validateProductDescriptionValue(value);
        return res.valid ? true : (res.message ?? "Invalid product description.");
      },
    },
  });
}

export function paymosProjectIdRules(): RhfRegisterOptions<any, any> {
  return {
    required: "project_id is required.",
    validate: (value) => {
      const res = validateProjectIdValue(value);
      return res.valid ? true : (res.message ?? "Invalid project_id.");
    },
  };
}

export function paymosCurrencyRules(
  kind: "invoice" | "withdrawal" = "invoice",
): RhfRegisterOptions<any, any> {
  return {
    required: "Currency is required.",
    validate: (value) => {
      const trimmed = typeof value === "string" ? value.trim() : "";
      if (trimmed.length === 0) return "Currency is required.";
      if (kind === "withdrawal") {
        return isPaymosCryptoAsset(trimmed)
          ? true
          : `Unsupported withdrawal currency "${trimmed}". Expected USDT, USDC, USD1, DAI, or XAUT.`;
      }
      return isPaymosCurrency(trimmed)
        ? true
        : `Unsupported Paymos currency "${trimmed}".`;
    },
  };
}

export function paymosClientIdRules(): RhfRegisterOptions<any, any> {
  return {
    validate: (value) => {
      const res = validateClientIdValue(value);
      return res.valid ? true : (res.message ?? "Invalid client_id.");
    },
  };
}

export function paymosInvoiceIdRules(): RhfRegisterOptions<any, any> {
  return {
    required: "invoice_id is required.",
    validate: (value) => {
      const res = validateInvoiceIdValue(value);
      return res.valid ? true : (res.message ?? "Invalid invoice_id.");
    },
  };
}

export function paymosRefundModeRules(): RhfRegisterOptions<any, any> {
  return {
    required: "Refund mode is required.",
    validate: (value) => {
      const trimmed = typeof value === "string" ? value.trim() : "";
      return isPaymosRefundMode(trimmed)
        ? true
        : 'Refund mode must be either "full" or "overpayment".';
    },
  };
}

export function paymosPaymentChannelExternalIdRules(): RhfRegisterOptions<any, any> {
  return {
    required: "external_id is required.",
    validate: (value) => {
      const res = validateExternalIdValue(value);
      return res.valid ? true : (res.message ?? "Invalid external_id.");
    },
  };
}

export function paymosCancelReasonRules(): RhfRegisterOptions<any, any> {
  return {
    required: "reason is required.",
    validate: (value) => {
      const res = validateCancelReasonValue(value);
      return res.valid ? true : (res.message ?? "Invalid cancel reason.");
    },
  };
}
