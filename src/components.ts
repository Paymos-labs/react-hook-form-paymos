/**
 * Pure React (`React.createElement`, zero JSX) components compatible with
 * `react@18` / `react@19` and `react-hook-form@7` (`Controller`, `Control`, `register`).
 *
 * Components:
 * - `PaymosCurrencySelect` (4 stablecoins, gold-backed XAUT, 45 ISO 4217 fiats)
 * - `PaymosNetworkSelect` (13 deposit vs 11 withdrawal networks, auto-disables on fiat)
 * - `PaymosAmountInput` (string-only decimal `<input type="text" inputMode="decimal">`)
 * - `PaymosInvoiceFieldset` (complete accessible invoice fieldset wired to RHF `control` or `register`)
 * - `PaymosCheckoutRedirectButton` (strictly validates Hosted Checkout URL bound to `invoiceId`)
 *
 * 100% browser-safe (zero Node built-ins, zero Buffer/process, zero API secrets).
 */

import { createElement } from "react";
import { Controller } from "react-hook-form";

const h = createElement as (...args: unknown[]) => PaymosReactElement;
import {
  getCompatibleNetworksForAsset,
  getCurrencyDecimals,
  getWithdrawalTokenDecimals,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosFiatCurrency,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_NETWORK_DISPLAY_NAMES,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  validateCheckoutUrl,
  type PaymosDepositNetwork,
} from "./catalog.js";
import {
  paymosAmountRules,
  paymosClientIdRules,
  paymosCurrencyRules,
  paymosCustomerFeePercentRules,
  paymosExternalOrderIdRules,
  paymosNetworkRules,
  paymosProjectIdRules,
} from "./rules.js";
import type {
  PaymosReactElement,
  PaymosReactNode,
  RhfControlLike,
  RhfControllerRenderProps,
  RhfErrorsLike,
  RhfFieldError,
  RhfRegisterFn,
  RhfRegisterOptions,
} from "./types.js";

const RhfControllerComponent = Controller as unknown as (
  props: Record<string, unknown>,
) => PaymosReactElement;

function extractEventValue(eventOrValue: unknown): string {
  if (typeof eventOrValue === "string") {
    return eventOrValue;
  }
  if (
    eventOrValue !== null &&
    typeof eventOrValue === "object" &&
    "target" in eventOrValue &&
    (eventOrValue as { target?: { value?: unknown } }).target
  ) {
    const val = (eventOrValue as { target: { value?: unknown } }).target.value;
    return typeof val === "string" ? val : val == null ? "" : String(val);
  }
  return eventOrValue == null ? "" : String(eventOrValue);
}

function readErrorMessage(
  directError?: string | RhfFieldError | undefined,
  errorsMap?: RhfErrorsLike | undefined,
  name?: string | undefined,
): string | undefined {
  if (typeof directError === "string" && directError.length > 0) {
    return directError;
  }
  if (directError && typeof directError === "object" && typeof directError.message === "string") {
    return directError.message;
  }
  if (errorsMap && name) {
    const entry = errorsMap[name];
    if (entry && typeof entry === "object" && "message" in entry && typeof entry.message === "string") {
      return entry.message;
    }
  }
  return undefined;
}

function renderFieldWrapper(params: {
  readonly id: string;
  readonly label?: string | undefined;
  readonly helperText?: string | undefined;
  readonly errorMessage?: string | undefined;
  readonly className?: string | undefined;
  readonly controlElement: PaymosReactElement;
}): PaymosReactElement {
  const errorId = `${params.id}-error`;
  const helperId = `${params.id}-help`;
  const children: PaymosReactNode[] = [];

  if (params.label) {
    children.push(
      h(
        "label",
        { key: "label", htmlFor: params.id, "data-paymos-label": "true" },
        params.label,
      ),
    );
  }

  children.push(params.controlElement);

  if (params.helperText && !params.errorMessage) {
    children.push(
      h(
        "span",
        { key: "help", id: helperId, "data-paymos-helper": "true" },
        params.helperText,
      ),
    );
  }

  if (params.errorMessage) {
    children.push(
      h(
        "span",
        {
          key: "error",
          id: errorId,
          role: "alert",
          "data-paymos-error": "true",
        },
        params.errorMessage,
      ),
    );
  }

  return h(
    "div",
    { className: params.className, "data-paymos-field": params.id },
    ...children,
  );
}

function formatExamplePlaceholder(decimals: number): string {
  if (decimals <= 0) return "1000";
  if (decimals === 2) return "49.99";
  if (decimals === 3) return "10.500";
  if (decimals === 6) return "0.015000";
  return `1.${"0".repeat(Math.min(decimals, 6))}`;
}

// ---------------------------------------------------------------------------
// 1. PaymosCurrencySelect
// ---------------------------------------------------------------------------

export interface PaymosCurrencySelectProps {
  readonly name?: string | undefined;
  readonly id?: string | undefined;
  readonly label?: string | undefined;
  readonly mode?: "invoice" | "withdrawal" | undefined;
  readonly control?: RhfControlLike | undefined;
  readonly register?: RhfRegisterFn | undefined;
  readonly rules?: RhfRegisterOptions<any, any> | undefined;
  readonly value?: string | undefined;
  readonly defaultValue?: string | undefined;
  readonly onChange?: ((currency: string) => void) | undefined;
  readonly onBlur?: (() => void) | undefined;
  readonly error?: string | RhfFieldError | undefined;
  readonly errors?: RhfErrorsLike | undefined;
  readonly disabled?: boolean | undefined;
  readonly includePlaceholder?: boolean | undefined;
  readonly placeholder?: string | undefined;
  readonly className?: string | undefined;
  readonly selectClassName?: string | undefined;
}

/**
 * Currency `<select>` organizing Paymos supported assets cleanly:
 * - 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * - Gold-backed `XAUT` (strictly separate from stablecoins)
 * - 45 ISO 4217 fiat currencies (for `mode="invoice"` only)
 */
export function PaymosCurrencySelect(props: PaymosCurrencySelectProps): PaymosReactElement {
  const name = props.name ?? "currency";
  const id = props.id ?? `paymos-${name}`;
  const mode = props.mode ?? "invoice";
  const includePlaceholder = props.includePlaceholder ?? true;
  const placeholder = props.placeholder ?? "Select currency";
  const rules = props.rules ?? paymosCurrencyRules(mode);

  const buildOptions = (): PaymosReactElement[] => {
    const groups: PaymosReactElement[] = [];
    if (includePlaceholder) {
      groups.push(h("option", { key: "__empty", value: "" }, placeholder));
    }
    groups.push(
      h(
        "optgroup",
        { key: "stablecoins", label: "Stablecoins (2 decimals)" },
        ...PAYMOS_STABLECOINS.map((code) => h("option", { key: code, value: code }, code)),
      ),
    );
    groups.push(
      h(
        "optgroup",
        { key: "gold-backed", label: "Gold-backed (6 decimals)" },
        ...PAYMOS_GOLD_BACKED_ASSETS.map((code) =>
          h("option", { key: code, value: code }, `${code} (Gold-backed)`),
        ),
      ),
    );
    if (mode === "invoice") {
      groups.push(
        h(
          "optgroup",
          { key: "fiat", label: "Fiat currencies (45 ISO 4217)" },
          ...PAYMOS_FIAT_CURRENCIES.map((code) => {
            const dp = PAYMOS_FIAT_MINOR_UNITS[code];
            return h("option", { key: code, value: code }, `${code} (${dp} dp)`);
          }),
        ),
      );
    }
    return groups;
  };

  if (props.control) {
    return h(RhfControllerComponent, {
      control: props.control,
      name,
      rules,
      defaultValue: props.defaultValue ?? "",
      render: ({ field, fieldState }: RhfControllerRenderProps) => {
        const errorMessage = readErrorMessage(props.error ?? fieldState.error, props.errors, name);
        const selectEl = h(
          "select",
          {
            key: "control",
            id,
            name: field.name,
            value: typeof field.value === "string" ? field.value : "",
            disabled: props.disabled || field.disabled,
            className: props.selectClassName,
            "aria-invalid": errorMessage ? "true" : "false",
            "aria-describedby": errorMessage ? `${id}-error` : undefined,
            "data-paymos-currency-mode": mode,
            ref: field.ref,
            onBlur: () => {
              field.onBlur();
              props.onBlur?.();
            },
            onChange: (event: unknown) => {
              const next = extractEventValue(event);
              field.onChange(next);
              props.onChange?.(next);
            },
          },
          ...buildOptions(),
        );

        return renderFieldWrapper({
          id,
          label: props.label,
          errorMessage,
          className: props.className,
          controlElement: selectEl,
        });
      },
    });
  }

  const reg = props.register ? props.register(name, rules) : undefined;
  const errorMessage = readErrorMessage(props.error, props.errors, name);
  const selectProps: Record<string, unknown> = {
    key: "control",
    id,
    name,
    disabled: props.disabled,
    className: props.selectClassName,
    "aria-invalid": errorMessage ? "true" : "false",
    "aria-describedby": errorMessage ? `${id}-error` : undefined,
    "data-paymos-currency-mode": mode,
    ...(reg ?? {}),
    ...(props.value !== undefined ? { value: props.value } : {}),
    ...(props.value === undefined && props.defaultValue !== undefined
      ? { defaultValue: props.defaultValue }
      : {}),
  };
  if (props.onChange) {
    const regOnChange = reg?.onChange;
    selectProps.onChange = (event: unknown) => {
      regOnChange?.(event);
      props.onChange?.(extractEventValue(event));
    };
  }
  if (props.onBlur) {
    const regOnBlur = reg?.onBlur;
    selectProps.onBlur = (event: unknown) => {
      regOnBlur?.(event);
      props.onBlur?.();
    };
  }

  const selectEl = h("select", selectProps, ...buildOptions());
  return renderFieldWrapper({
    id,
    label: props.label,
    errorMessage,
    className: props.className,
    controlElement: selectEl,
  });
}

// ---------------------------------------------------------------------------
// 2. PaymosNetworkSelect
// ---------------------------------------------------------------------------

export interface PaymosNetworkSelectProps {
  readonly name?: string | undefined;
  readonly id?: string | undefined;
  readonly label?: string | undefined;
  readonly kind?: "deposit" | "withdrawal" | undefined;
  readonly currency?: string | undefined;
  readonly control?: RhfControlLike | undefined;
  readonly register?: RhfRegisterFn | undefined;
  readonly rules?: RhfRegisterOptions<any, any> | undefined;
  readonly value?: string | undefined;
  readonly defaultValue?: string | undefined;
  readonly onChange?: ((network: string) => void) | undefined;
  readonly onBlur?: (() => void) | undefined;
  readonly error?: string | RhfFieldError | undefined;
  readonly errors?: RhfErrorsLike | undefined;
  readonly disabled?: boolean | undefined;
  readonly placeholder?: string | undefined;
  readonly className?: string | undefined;
  readonly selectClassName?: string | undefined;
}

/**
 * Network `<select>` respecting exact Paymos network rules:
 * - For `kind="deposit"` with a fiat `currency`: automatically disables selection because
 *   Paymos forbids `network` on fiat invoices.
 * - For `kind="deposit"` with a crypto `currency`: renders only the compatible deposit networks
 *   from the 13 mainnet deposit networks.
 * - For `kind="withdrawal"`: renders only the compatible withdrawal networks from the 11
 *   withdrawal networks (deposit-only `NEAR` and `SUI` are always excluded).
 */
export function PaymosNetworkSelect(props: PaymosNetworkSelectProps): PaymosReactElement {
  const name = props.name ?? "network";
  const id = props.id ?? `paymos-${name}`;
  const kind = props.kind ?? "deposit";
  const currency = typeof props.currency === "string" ? props.currency.trim() : "";
  const isFiatDeposit = kind === "deposit" && isPaymosFiatCurrency(currency);
  const dynamicCurrency = (fv: Record<string, unknown>) =>
    currency || (fv && typeof fv.currency === "string" ? fv.currency.trim() : "");
  const rules = props.rules ?? paymosNetworkRules(dynamicCurrency, kind);

  let networks: readonly PaymosDepositNetwork[];
  if (isFiatDeposit) {
    networks = Object.freeze([]);
  } else if (isPaymosCryptoAsset(currency)) {
    networks = getCompatibleNetworksForAsset(currency, kind);
  } else {
    networks = kind === "withdrawal" ? PAYMOS_WITHDRAWAL_NETWORKS : PAYMOS_DEPOSIT_NETWORKS;
  }

  const placeholder = isFiatDeposit
    ? "Omitted for fiat invoices (selected on checkout)"
    : (props.placeholder ??
      (kind === "withdrawal"
        ? "Select withdrawal network"
        : "Optional (customer chooses on checkout)"));

  const buildOptions = (): PaymosReactElement[] => {
    const items: PaymosReactElement[] = [
      h("option", { key: "__empty", value: "" }, placeholder),
    ];
    for (const net of networks) {
      const displayName = PAYMOS_NETWORK_DISPLAY_NAMES[net];
      const optionLabel = displayName.includes(`(${net})`) ? displayName : `${displayName} (${net})`;
      items.push(h("option", { key: net, value: net }, optionLabel));
    }
    return items;
  };

  const helperText = isFiatDeposit
    ? `Network must be omitted for fiat currency ${currency}.`
    : undefined;

  if (props.control) {
    return h(RhfControllerComponent, {
      control: props.control,
      name,
      rules,
      defaultValue: props.defaultValue ?? "",
      render: ({ field, fieldState }: RhfControllerRenderProps) => {
        const errorMessage = readErrorMessage(props.error ?? fieldState.error, props.errors, name);
        const selectEl = h(
          "select",
          {
            key: "control",
            id,
            name: field.name,
            value: isFiatDeposit ? "" : typeof field.value === "string" ? field.value : "",
            disabled: props.disabled || field.disabled || isFiatDeposit,
            className: props.selectClassName,
            "aria-invalid": errorMessage ? "true" : "false",
            "aria-describedby": errorMessage ? `${id}-error` : helperText ? `${id}-help` : undefined,
            "data-paymos-network-kind": kind,
            "data-paymos-fiat-network-disabled": isFiatDeposit ? "true" : "false",
            ref: field.ref,
            onBlur: () => {
              field.onBlur();
              props.onBlur?.();
            },
            onChange: (event: unknown) => {
              const next = isFiatDeposit ? "" : extractEventValue(event);
              field.onChange(next);
              props.onChange?.(next);
            },
          },
          ...buildOptions(),
        );

        return renderFieldWrapper({
          id,
          label: props.label,
          helperText,
          errorMessage,
          className: props.className,
          controlElement: selectEl,
        });
      },
    });
  }

  const reg = props.register ? props.register(name, rules) : undefined;
  const errorMessage = readErrorMessage(props.error, props.errors, name);
  const selectProps: Record<string, unknown> = {
    key: "control",
    id,
    name,
    disabled: props.disabled || isFiatDeposit,
    className: props.selectClassName,
    "aria-invalid": errorMessage ? "true" : "false",
    "aria-describedby": errorMessage ? `${id}-error` : helperText ? `${id}-help` : undefined,
    "data-paymos-network-kind": kind,
    "data-paymos-fiat-network-disabled": isFiatDeposit ? "true" : "false",
    ...(reg ?? {}),
    ...(isFiatDeposit
      ? { value: "" }
      : props.value !== undefined
        ? { value: props.value }
        : props.defaultValue !== undefined
          ? { defaultValue: props.defaultValue }
          : {}),
  };
  if (props.onChange) {
    const regOnChange = reg?.onChange;
    selectProps.onChange = (event: unknown) => {
      regOnChange?.(event);
      props.onChange?.(isFiatDeposit ? "" : extractEventValue(event));
    };
  }
  if (props.onBlur) {
    const regOnBlur = reg?.onBlur;
    selectProps.onBlur = (event: unknown) => {
      regOnBlur?.(event);
      props.onBlur?.();
    };
  }

  const selectEl = h("select", selectProps, ...buildOptions());
  return renderFieldWrapper({
    id,
    label: props.label,
    helperText,
    errorMessage,
    className: props.className,
    controlElement: selectEl,
  });
}

// ---------------------------------------------------------------------------
// 3. PaymosAmountInput
// ---------------------------------------------------------------------------

export interface PaymosAmountInputProps {
  readonly name?: string | undefined;
  readonly id?: string | undefined;
  readonly label?: string | undefined;
  readonly currency?: string | undefined;
  readonly network?: string | undefined;
  readonly kind?: "invoice" | "withdrawal" | undefined;
  readonly control?: RhfControlLike | undefined;
  readonly register?: RhfRegisterFn | undefined;
  readonly rules?: RhfRegisterOptions<any, any> | undefined;
  readonly value?: string | undefined;
  readonly defaultValue?: string | undefined;
  readonly onChange?: ((amount: string) => void) | undefined;
  readonly onBlur?: (() => void) | undefined;
  readonly error?: string | RhfFieldError | undefined;
  readonly errors?: RhfErrorsLike | undefined;
  readonly disabled?: boolean | undefined;
  readonly placeholder?: string | undefined;
  readonly className?: string | undefined;
  readonly inputClassName?: string | undefined;
}

/**
 * String-only decimal amount `<input type="text" inputMode="decimal">` enforcing
 * exact minor-unit precision for the selected Paymos currency (never `<input type="number">`).
 */
export function PaymosAmountInput(props: PaymosAmountInputProps): PaymosReactElement {
  const name = props.name ?? "amount";
  const id = props.id ?? `paymos-${name}`;
  const kind = props.kind ?? "invoice";
  const currency = typeof props.currency === "string" ? props.currency.trim() : "";
  const network = typeof props.network === "string" ? props.network.trim() : "";

  let decimals: number | undefined;
  if (kind === "withdrawal" && currency && network) {
    try {
      decimals = getWithdrawalTokenDecimals(currency, network);
    } catch {
      decimals = undefined;
    }
  } else if (isPaymosCurrency(currency)) {
    decimals = getCurrencyDecimals(currency);
  }

  const dynamicCurrency = (fv: Record<string, unknown>) =>
    currency || (fv && typeof fv.currency === "string" ? fv.currency.trim() : "");
  const dynamicNetwork = (fv: Record<string, unknown>) =>
    network || (fv && typeof fv.network === "string" ? fv.network.trim() : "");

  const rules =
    props.rules ??
    paymosAmountRules(dynamicCurrency, {
      kind,
      network: dynamicNetwork,
    });

  const placeholder =
    props.placeholder ?? (decimals !== undefined ? formatExamplePlaceholder(decimals) : "49.99");
  const helperText =
    decimals !== undefined
      ? decimals === 0
        ? `${currency}: whole units only (0 decimal places)`
        : `${currency}: up to ${decimals} decimal places`
      : undefined;

  if (props.control) {
    return h(RhfControllerComponent, {
      control: props.control,
      name,
      rules,
      defaultValue: props.defaultValue ?? "",
      render: ({ field, fieldState }: RhfControllerRenderProps) => {
        const errorMessage = readErrorMessage(props.error ?? fieldState.error, props.errors, name);
        const inputEl = h("input", {
          key: "control",
          id,
          name: field.name,
          type: "text",
          inputMode: decimals === 0 ? "numeric" : "decimal",
          autoComplete: "off",
          spellCheck: false,
          placeholder,
          value: typeof field.value === "string" ? field.value : "",
          disabled: props.disabled || field.disabled,
          className: props.inputClassName,
          "aria-invalid": errorMessage ? "true" : "false",
          "aria-describedby": errorMessage ? `${id}-error` : helperText ? `${id}-help` : undefined,
          "data-paymos-currency": currency || undefined,
          "data-paymos-decimals": decimals !== undefined ? String(decimals) : undefined,
          ref: field.ref,
          onBlur: () => {
            field.onBlur();
            props.onBlur?.();
          },
          onChange: (event: unknown) => {
            const next = extractEventValue(event);
            field.onChange(next);
            props.onChange?.(next);
          },
        });

        return renderFieldWrapper({
          id,
          label: props.label,
          helperText,
          errorMessage,
          className: props.className,
          controlElement: inputEl,
        });
      },
    });
  }

  const reg = props.register ? props.register(name, rules) : undefined;
  const errorMessage = readErrorMessage(props.error, props.errors, name);
  const inputProps: Record<string, unknown> = {
    key: "control",
    id,
    name,
    type: "text",
    inputMode: decimals === 0 ? "numeric" : "decimal",
    autoComplete: "off",
    spellCheck: false,
    placeholder,
    disabled: props.disabled,
    className: props.inputClassName,
    "aria-invalid": errorMessage ? "true" : "false",
    "aria-describedby": errorMessage ? `${id}-error` : helperText ? `${id}-help` : undefined,
    "data-paymos-currency": currency || undefined,
    "data-paymos-decimals": decimals !== undefined ? String(decimals) : undefined,
    ...(reg ?? {}),
    ...(props.value !== undefined ? { value: props.value } : {}),
    ...(props.value === undefined && props.defaultValue !== undefined
      ? { defaultValue: props.defaultValue }
      : {}),
  };
  if (props.onChange) {
    const regOnChange = reg?.onChange;
    inputProps.onChange = (event: unknown) => {
      regOnChange?.(event);
      props.onChange?.(extractEventValue(event));
    };
  }
  if (props.onBlur) {
    const regOnBlur = reg?.onBlur;
    inputProps.onBlur = (event: unknown) => {
      regOnBlur?.(event);
      props.onBlur?.();
    };
  }

  const inputEl = h("input", inputProps);
  return renderFieldWrapper({
    id,
    label: props.label,
    helperText,
    errorMessage,
    className: props.className,
    controlElement: inputEl,
  });
}

// ---------------------------------------------------------------------------
// 4. PaymosInvoiceFieldset
// ---------------------------------------------------------------------------

export interface PaymosInvoiceFieldsetProps {
  readonly control?: RhfControlLike | undefined;
  readonly register?: RhfRegisterFn | undefined;
  readonly errors?: RhfErrorsLike | undefined;
  /** Currently selected currency (e.g. from `watch("currency")`) to constrain amount decimals and network options. */
  readonly selectedCurrency?: string | undefined;
  readonly legend?: string | undefined;
  readonly hideProjectId?: boolean | undefined;
  readonly showCustomerFeePercent?: boolean | undefined;
  readonly showClientId?: boolean | undefined;
  readonly disabled?: boolean | undefined;
  readonly className?: string | undefined;
  readonly fieldClassName?: string | undefined;
  readonly inputClassName?: string | undefined;
  readonly selectClassName?: string | undefined;
  readonly onCurrencyChange?: ((currency: string) => void) | undefined;
  readonly onNetworkChange?: ((network: string) => void) | undefined;
  readonly onAmountChange?: ((amount: string) => void) | undefined;
}

/**
 * Accessible `<fieldset>` composing Paymos `POST /v1/invoices` fields with React Hook Form v7
 * (`control` via `<Controller>` or `register` + `errors`).
 */
export function PaymosInvoiceFieldset(props: PaymosInvoiceFieldsetProps): PaymosReactElement {
  const children: PaymosReactNode[] = [];

  if (props.legend) {
    children.push(h("legend", { key: "legend" }, props.legend));
  }

  const renderTextInput = (cfg: {
    readonly key: string;
    readonly name: string;
    readonly label: string;
    readonly placeholder: string;
    readonly helperText?: string;
    readonly maxLength?: number;
    readonly inputMode?: "text" | "numeric";
    readonly rules: RhfRegisterOptions<any, any>;
  }): PaymosReactElement => {
    const id = `paymos-${cfg.name}`;
    if (props.control) {
      return h(RhfControllerComponent, {
        key: cfg.key,
        control: props.control,
        name: cfg.name,
        rules: cfg.rules,
        defaultValue: "",
        render: ({ field, fieldState }: RhfControllerRenderProps) => {
          const errorMessage = readErrorMessage(fieldState.error, props.errors, cfg.name);
          const inputEl = h("input", {
            key: "control",
            id,
            name: field.name,
            type: "text",
            inputMode: cfg.inputMode ?? "text",
            autoComplete: "off",
            placeholder: cfg.placeholder,
            maxLength: cfg.maxLength,
            value: field.value == null ? "" : String(field.value),
            disabled: props.disabled || field.disabled,
            className: props.inputClassName,
            "aria-invalid": errorMessage ? "true" : "false",
            "aria-describedby": errorMessage ? `${id}-error` : cfg.helperText ? `${id}-help` : undefined,
            ref: field.ref,
            onBlur: field.onBlur,
            onChange: (event: unknown) => field.onChange(extractEventValue(event)),
          });

          return renderFieldWrapper({
            id,
            label: cfg.label,
            helperText: cfg.helperText,
            errorMessage,
            className: props.fieldClassName,
            controlElement: inputEl,
          });
        },
      });
    }

    const reg = props.register ? props.register(cfg.name, cfg.rules) : undefined;
    const errorMessage = readErrorMessage(undefined, props.errors, cfg.name);
    const inputEl = h("input", {
      key: "control",
      id,
      name: cfg.name,
      type: "text",
      inputMode: cfg.inputMode ?? "text",
      autoComplete: "off",
      placeholder: cfg.placeholder,
      maxLength: cfg.maxLength,
      disabled: props.disabled,
      className: props.inputClassName,
      "aria-invalid": errorMessage ? "true" : "false",
      "aria-describedby": errorMessage ? `${id}-error` : cfg.helperText ? `${id}-help` : undefined,
      ...(reg ?? {}),
    });

    return renderFieldWrapper({
      id,
      label: cfg.label,
      helperText: cfg.helperText,
      errorMessage,
      className: props.fieldClassName,
      controlElement: inputEl,
    });
  };

  if (!props.hideProjectId) {
    children.push(
      renderTextInput({
        key: "project_id",
        name: "project_id",
        label: "Project ID",
        placeholder: "prj_...",
        maxLength: 128,
        rules: paymosProjectIdRules(),
      }),
    );
  }

  children.push(
    h(PaymosCurrencySelect, {
      key: "currency",
      name: "currency",
      label: "Currency",
      mode: "invoice",
      control: props.control,
      register: props.register,
      errors: props.errors,
      disabled: props.disabled,
      className: props.fieldClassName,
      selectClassName: props.selectClassName,
      onChange: props.onCurrencyChange,
    }),
  );

  children.push(
    h(PaymosAmountInput, {
      key: "amount",
      name: "amount",
      label: "Amount",
      kind: "invoice",
      currency: props.selectedCurrency,
      control: props.control,
      register: props.register,
      errors: props.errors,
      disabled: props.disabled,
      className: props.fieldClassName,
      inputClassName: props.inputClassName,
      onChange: props.onAmountChange,
    }),
  );

  children.push(
    h(PaymosNetworkSelect, {
      key: "network",
      name: "network",
      label: "Network",
      kind: "deposit",
      currency: props.selectedCurrency,
      control: props.control,
      register: props.register,
      errors: props.errors,
      disabled: props.disabled,
      className: props.fieldClassName,
      selectClassName: props.selectClassName,
      onChange: props.onNetworkChange,
    }),
  );

  children.push(
    renderTextInput({
      key: "external_order_id",
      name: "external_order_id",
      label: "External Order ID",
      placeholder: "order-1001",
      helperText: '1-128 characters (lowercase "wgt_" prefix is reserved).',
      maxLength: 128,
      rules: paymosExternalOrderIdRules("invoice"),
    }),
  );

  if (props.showCustomerFeePercent) {
    children.push(
      renderTextInput({
        key: "customer_fee_percent",
        name: "customer_fee_percent",
        label: "Customer Fee Pass-Through (%)",
        placeholder: "0",
        helperText: "Optional integer from 0 to 100.",
        maxLength: 3,
        inputMode: "numeric",
        rules: paymosCustomerFeePercentRules(),
      }),
    );
  }

  if (props.showClientId) {
    children.push(
      renderTextInput({
        key: "client_id",
        name: "client_id",
        label: "Client ID",
        placeholder: "cust-42",
        maxLength: 200,
        rules: paymosClientIdRules(),
      }),
    );
  }

  // Render form-level server error (`root.paymos`) if present in `errors`
  const rootErrors = props.errors?.root;
  const rootPaymosError =
    rootErrors && typeof rootErrors === "object" ? rootErrors.paymos : undefined;
  if (rootPaymosError && typeof rootPaymosError.message === "string" && rootPaymosError.message.length > 0) {
    children.push(
      h(
        "div",
        {
          key: "root-paymos-error",
          role: "alert",
          "data-paymos-root-error": "true",
        },
        rootPaymosError.message,
      ),
    );
  }

  return h(
    "fieldset",
    {
      className: props.className,
      disabled: props.disabled,
      "data-paymos-invoice-fieldset": "true",
    },
    ...children,
  );
}

// ---------------------------------------------------------------------------
// 5. PaymosCheckoutRedirectButton
// ---------------------------------------------------------------------------

export interface PaymosCheckoutRedirectButtonProps {
  /** Paymos Hosted Checkout URL returned by your server BFF (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`). */
  readonly paymentUrl: string | null | undefined;
  /** Expected Paymos `invoice_id` bound to `paymentUrl`. Missing/empty/mismatched values are strictly blocked. */
  readonly invoiceId: string;
  readonly label?: string | undefined;
  readonly invalidLabel?: string | undefined;
  readonly as?: "button" | "link" | undefined;
  readonly target?: "_self" | "_blank" | undefined;
  readonly disabled?: boolean | undefined;
  readonly className?: string | undefined;
  readonly onRedirect?: ((validatedUrl: string) => void) | undefined;
  readonly onInvalidUrl?: ((reason: string) => void) | undefined;
  readonly children?: PaymosReactNode | undefined;
}

/**
 * Fail-closed Paymos Hosted Checkout redirect button/link.
 *
 * Strictly validates `paymentUrl` against:
 * - `https://checkout.paymos.io/invoice/{invoiceId}`
 * - `https://pay.paymos.io/i/{invoiceId}`
 *
 * NEVER renders an untrusted `href` or opens arbitrary URLs. If `invoiceId` or `paymentUrl`
 * is missing, empty, malformed, points to any other origin/path, or does not match `invoiceId`,
 * renders a disabled `<button type="button" disabled>` and refuses navigation.
 */
export function PaymosCheckoutRedirectButton(
  props: PaymosCheckoutRedirectButtonProps,
): PaymosReactElement {
  const hasValidInvoiceId =
    typeof props.invoiceId === "string" && props.invoiceId.trim().length > 0;
  const check = hasValidInvoiceId
    ? validateCheckoutUrl(props.paymentUrl, props.invoiceId)
    : { valid: false as const, reason: "Expected invoice_id must be a non-empty string." };
  const content = props.children ?? props.label ?? "Continue to Paymos Checkout";

  if (!check.valid || !check.normalizedUrl) {
    const reason = check.reason ?? "Invalid Paymos Hosted Checkout URL.";
    return h(
      "button",
      {
        type: "button",
        disabled: true,
        className: props.className,
        "aria-disabled": "true",
        "data-paymos-checkout-valid": "false",
        "data-paymos-checkout-error": reason,
        onClick: (event: unknown) => {
          if (
            event &&
            typeof event === "object" &&
            "preventDefault" in event &&
            typeof (event as { preventDefault?: unknown }).preventDefault === "function"
          ) {
            (event as { preventDefault: () => void }).preventDefault();
          }
          props.onInvalidUrl?.(reason);
        },
      },
      props.invalidLabel ?? content,
    );
  }

  const safeUrl = check.normalizedUrl;
  const target = props.target ?? "_self";

  if (props.as === "link" && !props.disabled) {
    return h(
      "a",
      {
        href: safeUrl,
        target,
        rel: "noopener noreferrer",
        className: props.className,
        "data-paymos-checkout-valid": "true",
        "data-paymos-invoice-id": props.invoiceId,
        onClick: () => {
          props.onRedirect?.(safeUrl);
        },
      },
      content,
    );
  }

  return h(
    "button",
    {
      type: "button",
      disabled: props.disabled === true,
      className: props.className,
      "data-paymos-checkout-valid": "true",
      "data-paymos-invoice-id": props.invoiceId,
      onClick: () => {
        if (props.disabled) return;
        // Re-verify before acting (defense in depth)
        const recheck = validateCheckoutUrl(safeUrl, props.invoiceId);
        if (!recheck.valid || !recheck.normalizedUrl) {
          props.onInvalidUrl?.(recheck.reason ?? "Invalid Paymos Hosted Checkout URL.");
          return;
        }
        if (props.onRedirect) {
          props.onRedirect(recheck.normalizedUrl);
          return;
        }
        const win = globalThis as unknown as {
          open?: (url: string, target?: string, features?: string) => unknown;
          location?: { assign?: (url: string) => void };
        };
        if (target === "_blank" && typeof win.open === "function") {
          win.open(recheck.normalizedUrl, "_blank", "noopener,noreferrer");
        } else if (win.location && typeof win.location.assign === "function") {
          win.location.assign(recheck.normalizedUrl);
        }
      },
    },
    content,
  );
}
