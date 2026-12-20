/**
 * Pure structural TypeScript types for `react-hook-form-paymos`.
 *
 * Compatible with `react@18` / `react@19` and `react-hook-form@7` WITHOUT importing
 * peer package types into emitted `.d.ts` / `.d.cts` declaration files.
 *
 * 100% browser-safe (zero Node built-ins).
 */

import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosRefundMode,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.js";

// ---------------------------------------------------------------------------
// Structural React & React Hook Form v7 types (zero peer type imports)
// ---------------------------------------------------------------------------

export interface PaymosReactElement<P = Record<string, any>> {
  readonly type: string | ((props: any) => any) | (new (props: any) => any);
  readonly props: P;
  readonly key: string | null;
}

export type PaymosReactNode =
  | PaymosReactElement<any>
  | string
  | number
  | boolean
  | null
  | undefined
  | readonly PaymosReactNode[];

export interface RhfFieldError {
  type: string;
  message?: string;
  ref?: any;
  types?: Record<string, string | boolean | string[]>;
}

export interface RhfRootError {
  type?: string;
  message?: string;
}

export type RhfFieldErrors<TFieldValues extends Record<string, any> = Record<string, any>> = {
  [K in keyof TFieldValues]?: any;
} & {
  root?: Record<string, RhfRootError> & RhfRootError;
  form?: RhfRootError;
  [key: string]: any;
};

export interface RhfResolverSuccess<TFieldValues extends Record<string, any>> {
  values: TFieldValues;
  errors: Record<string, never>;
}

export interface RhfResolverFailure<TFieldValues extends Record<string, any> = Record<string, any>> {
  values: Record<string, never>;
  errors: RhfFieldErrors<TFieldValues>;
}

export type RhfResolverResult<TFieldValues extends Record<string, any>> =
  | RhfResolverSuccess<TFieldValues>
  | RhfResolverFailure<TFieldValues>;

export type RhfResolver<
  TFieldValues extends Record<string, any> = Record<string, any>,
  TContext = any,
> = (
  values: TFieldValues,
  context?: TContext,
  options?: any,
) => Promise<RhfResolverResult<TFieldValues>> | RhfResolverResult<TFieldValues>;

export type RhfValidateResult = string | string[] | boolean | undefined;

export type RhfValidateFn<TValue = any, _TFormValues = any> = (
  value: TValue | undefined,
  formValues: any,
) => RhfValidateResult | Promise<RhfValidateResult>;

export interface RhfRegisterOptions<TValue = any, TFormValues = any> {
  required?: string | boolean | { value: boolean; message: string };
  min?: number | string | { value: number | string; message: string };
  max?: number | string | { value: number | string; message: string };
  minLength?: number | { value: number; message: string };
  maxLength?: number | { value: number; message: string };
  pattern?: RegExp | { value: RegExp; message: string };
  validate?:
    | RhfValidateFn<TValue, TFormValues>
    | Record<string, RhfValidateFn<TValue, TFormValues>>;
  disabled?: boolean;
}

export type RhfSetError<TFieldName extends string = any> = (
  name: TFieldName,
  error: { type?: string; message?: string },
  options?: { shouldFocus: boolean },
) => void;

export interface RhfRegisterReturn {
  readonly name: string;
  readonly onChange?: (...args: any[]) => any;
  readonly onBlur?: (...args: any[]) => any;
  readonly ref?: (...args: any[]) => any;
  readonly [key: string]: any;
}

export type RhfRegisterFn = (name: any, options?: any) => RhfRegisterReturn;

export type RhfErrorsLike = Readonly<Record<string, any>>;

/** Structural match for React Hook Form v7 `Control<TFieldValues>`. */
export interface RhfControlLike {
  readonly _subjects?: unknown;
  readonly _options?: unknown;
  readonly register?: unknown;
  readonly [key: string]: unknown;
}

export interface RhfControllerField {
  readonly name: string;
  readonly value: unknown;
  readonly onChange: (...event: unknown[]) => void;
  readonly onBlur: () => void;
  readonly ref: (instance: unknown) => void;
  readonly disabled?: boolean;
}

export interface RhfControllerFieldState {
  readonly invalid: boolean;
  readonly isTouched: boolean;
  readonly isDirty: boolean;
  readonly error?: RhfFieldError;
}

export interface RhfControllerRenderProps {
  readonly field: RhfControllerField;
  readonly fieldState: RhfControllerFieldState;
  readonly formState: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Paymos Form Values & Wire Payloads
// ---------------------------------------------------------------------------

export interface PaymosInvoiceProductFormItem {
  title: string;
  quantity: number | string;
  unit_amount: string;
  description?: string | null;
}

export interface PaymosInvoiceProductWireItem {
  readonly title: string;
  readonly quantity: number;
  readonly unit_amount: string;
  readonly description?: string;
}

export interface PaymosCreateInvoiceFormValues {
  project_id: string;
  amount: string;
  currency: PaymosCurrency | (string & {});
  network?: PaymosDepositNetwork | "" | null | undefined;
  external_order_id: string;
  customer_fee_percent?: number | string | "" | null | undefined;
  client_id?: string | null | undefined;
  products?: PaymosInvoiceProductFormItem[] | null | undefined;
}

export interface PaymosCreateInvoiceInput {
  readonly project_id: string;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly network?: PaymosDepositNetwork;
  readonly external_order_id: string;
  readonly customer_fee_percent?: number;
  readonly client_id?: string;
  readonly products?: readonly PaymosInvoiceProductWireItem[] | null;
}

export interface PaymosCreateWithdrawalFormValues {
  amount: string;
  currency: PaymosCryptoAsset | (string & {});
  network: PaymosWithdrawalNetwork | (string & {});
  destination_address: string;
  external_order_id: string;
}

export interface PaymosCreateWithdrawalInput {
  readonly amount: string;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosWithdrawalNetwork;
  readonly destination_address: string;
  readonly external_order_id: string;
}

export interface PaymosCreateRefundFormValues {
  invoice_id: string;
  mode: PaymosRefundMode | (string & {});
  external_order_id: string;
}

export interface PaymosCreateRefundInput {
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly external_order_id: string;
}

export interface PaymosCreatePaymentChannelFormValues {
  project_id: string;
  external_id: string;
}

export interface PaymosCreatePaymentChannelInput {
  readonly project_id: string;
  readonly external_id: string;
}

export interface PaymosCancelReasonFormValues {
  reason: string;
}

export interface PaymosCancelReasonInput {
  readonly reason: string;
}

// ---------------------------------------------------------------------------
// Paymos Normalized Domain & API Records
// ---------------------------------------------------------------------------

export interface PaymosInvoiceState {
  readonly invoice_id: string;
  readonly status: PaymosInvoiceStatus;
  readonly payment_url?: string;
  readonly amount?: string;
  readonly currency?: string;
  readonly network?: string;
  readonly external_order_id?: string;
  readonly client_id?: string;
  readonly customer_fee_percent?: number;
  readonly products?: readonly PaymosInvoiceProductWireItem[] | null;
  readonly is_test?: boolean;
  readonly expires_at?: number | string;
  readonly paid_late_at?: number | string;
  readonly updated_at?: number | string;
}

export interface PaymosWithdrawalRecord {
  readonly id: string;
  readonly status: PaymosWithdrawalStatus | string;
  readonly amount: string;
  readonly currency: string;
  readonly network: string;
  readonly destination_address?: string;
  readonly external_order_id?: string;
  readonly tx_hash?: string;
  readonly is_test?: boolean;
  readonly created_at?: string;
}

export interface PaymosRefundRecord {
  readonly id: string;
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode | string;
  readonly status: string;
  readonly external_order_id?: string;
  readonly is_test?: boolean;
  readonly created_at?: string;
}

export interface PaymosPaymentChannelRecord {
  readonly id: string;
  readonly project_id?: string;
  readonly external_id?: string;
  readonly status?: string;
  readonly addresses?: Record<string, string>;
  readonly is_test?: boolean;
  readonly created_at?: string;
}

export interface PaymosPaymentChannelDepositRecord {
  readonly id: string;
  readonly payment_channel_id?: string;
  readonly status?: string;
  readonly amount?: string;
  readonly currency?: string;
  readonly network?: string;
  readonly tx_hash?: string;
  readonly confirmed_at?: string;
  readonly is_test?: boolean;
}

export interface PaymosAssetBalance {
  readonly currency: string;
  readonly available: string;
  readonly pending?: string;
  readonly reserved?: string;
  readonly [key: string]: unknown;
}

export interface PaymosSystemTimeResult {
  readonly server_time: number;
  readonly timestamp_iso?: string;
}

export interface PaymosWebhookEnvelope<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly version: number;
  readonly occurred_at: number | string;
  readonly is_test?: boolean;
  readonly data: TData;
}
