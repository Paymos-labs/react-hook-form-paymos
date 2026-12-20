/**
 * Server-only Paymos webhook verifier and hardened HTTP handler (`verifyPaymosWebhook`,
 * `createPaymosWebhookHandler`, `InMemoryWebhookReplayStore`).
 *
 * Security invariants:
 * - Constant-time dual-secret HMAC-SHA256 verification (`t={unix},v1={64-lower-hex}[,v1=...]`)
 *   with zero-oracle constant-work verification across rotation secrets
 * - Strict HTTP status precedence:
 *   1. `405` + `Allow: POST` BEFORE body read (including `X-HTTP-Method*` headers & `_method` query)
 *   2. `413` streaming `<= 1 MiB` byte cap BEFORE `415`
 *   3. `415` strict `Content-Encoding: identity` & `Content-Type: application/json[; charset=utf-8]`
 *   4. `400` unexpected query strings, duplicate signature headers, strict RFC 8259 JSON,
 *      domain validation, Hosted Checkout URL bound to `invoice_id` (and rejected on non-invoice events),
 *      `Invoice` reorg transitions & `paid_late_at >= expires_at` write-once invariants
 *   5. `401` signature/timestamp failure
 *   6. `403` `is_test` Sandbox/Production environment isolation
 *   7. `409` bounded O(1) TTL replay store with 128-bit CSPRNG lease ownership tokens
 * - Hardened RFC 9457 `application/problem+json` error responses
 *
 * SERVER-ONLY: uses `node:crypto`. Never import in browser bundles.
 */

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from "node:http";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  isPaidLateEligibleStatus,
  isPaymosInvoiceStatus,
  isPaymosInvoiceWebhookEvent,
  MAX_ROTATION_SECRETS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_UNIX_TIMESTAMP_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  validateCheckoutUrl,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  parseStrictJsonObject,
  PaymosStateError,
  type PaymosHttpJsonResponse,
} from "./problemDetails.js";
import { containsControlChar, isWellFormedUtf8String } from "./redactor.js";
import { reconcilePaymosInvoiceWebhook, sanitizePaymosInvoiceState } from "./resolver.js";
import type { PaymosKeyEnvironment } from "./signer.js";
import type { PaymosInvoiceState, PaymosWebhookEnvelope } from "./types.js";

const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const TIMESTAMP_RE = /^[1-9][0-9]{0,11}$/;
const INVALID_PCT_ESCAPE_RE = /%(?![0-9A-Fa-f]{2})/;
const CONSTANT_WORK_PAD_KEY = "paymos-rhf-constant-work-pad";
const CONSTANT_WORK_ZERO_DIGEST = Buffer.alloc(32, 0);
const OPAQUE_AUTH_FAILURE_DETAIL = "Webhook authentication failed.";
const DEFAULT_BODY_TIMEOUT_MS = 10_000;
const MAX_EVICTION_SCAN = 16;

const METHOD_OVERRIDE_HEADERS = [
  "x-http-method-override",
  "x-http-method",
  "x-method-override",
] as const;

const WITHDRAWAL_EVENT_ALLOWED_STATUSES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "withdrawal.created": Object.freeze(["created"]),
  "withdrawal.processing": Object.freeze(["pending_review", "signed", "cancelling"]),
  "withdrawal.completed": Object.freeze(["completed"]),
  "withdrawal.failed": Object.freeze(["failed"]),
  "withdrawal.cancelled": Object.freeze(["cancelled"]),
  "withdrawal.completion_rewound": Object.freeze(["created", "pending_review", "signed", "failed"]),
});

const DEPOSIT_EVENT_EXPECTED_STATUS: Readonly<Record<string, string>> = Object.freeze({
  "payment_channel.deposit.confirming": "confirming",
  "payment_channel.deposit.reorged": "reorged",
  "payment_channel.deposit.confirmed": "confirmed",
});

// ---------------------------------------------------------------------------
// Constant-Time Dual-Secret HMAC-SHA256 Webhook Signature Verification
// ---------------------------------------------------------------------------

export interface VerifyPaymosWebhookSignatureOptions {
  readonly rawBody: string | Uint8Array | Buffer;
  readonly signatureHeader: string | null | undefined;
  readonly secrets: string | readonly string[];
  readonly toleranceSeconds?: number | undefined;
  readonly nowSeconds?: number | undefined;
}

export interface VerifyPaymosWebhookSignatureResult {
  readonly valid: boolean;
  readonly timestamp?: number;
  readonly matchedSecretIndex?: number;
  readonly reason?: string;
}

function normalizeSecrets(secrets: string | readonly string[]): readonly string[] {
  const list = typeof secrets === "string" ? [secrets] : Array.from(secrets);
  if (list.length === 0 || list.length > MAX_ROTATION_SECRETS) {
    throw new RangeError(
      `Webhook secrets must contain between 1 and ${MAX_ROTATION_SECRETS} non-empty secret strings.`,
    );
  }
  const clean: string[] = [];
  for (const secret of list) {
    if (
      typeof secret !== "string" ||
      secret.length === 0 ||
      containsControlChar(secret) ||
      !isWellFormedUtf8String(secret)
    ) {
      throw new RangeError("Each webhook secret must be a non-empty string without control chars.");
    }
    clean.push(secret);
  }
  return Object.freeze(clean);
}

function toBodyBuffer(rawBody: string | Uint8Array | Buffer): Buffer {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  throw new TypeError("Webhook rawBody must be a string, Uint8Array, or Buffer.");
}

interface ParsedSignatureHeader {
  readonly ok: boolean;
  readonly timestamp?: number;
  readonly timestampRaw?: string;
  readonly digests: readonly Buffer[];
}

function parseWebhookSignatureHeader(header: string | null | undefined): ParsedSignatureHeader {
  if (typeof header !== "string" || header.length === 0) {
    return { ok: false, digests: [] };
  }
  if (
    Buffer.byteLength(header, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    containsControlChar(header) ||
    !isWellFormedUtf8String(header)
  ) {
    return { ok: false, digests: [] };
  }

  let timestampRaw: string | undefined;
  const digests: Buffer[] = [];
  const parts = header.split(",");
  if (parts.length === 0 || parts.length > MAX_WEBHOOK_SIGNATURES + 2) {
    return { ok: false, digests: [] };
  }

  for (const rawPart of parts) {
    const part = rawPart.trim();
    if (part.length === 0) {
      return { ok: false, digests: [] };
    }
    const eq = part.indexOf("=");
    if (eq <= 0) {
      return { ok: false, digests: [] };
    }
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key === "t") {
      if (timestampRaw !== undefined || !TIMESTAMP_RE.test(val)) {
        return { ok: false, digests: [] };
      }
      const parsedTs = Number(val);
      if (parsedTs < MIN_UNIX_TIMESTAMP_SECONDS || parsedTs > MAX_UNIX_TIMESTAMP_SECONDS) {
        return { ok: false, digests: [] };
      }
      timestampRaw = val;
    } else if (key === "v1") {
      if (!HEX64_LOWER_RE.test(val)) {
        return { ok: false, digests: [] };
      }
      if (digests.length >= MAX_WEBHOOK_SIGNATURES) {
        return { ok: false, digests: [] };
      }
      digests.push(Buffer.from(val, "hex"));
    } else {
      // Reject unknown signature parameters to prevent ambiguity/smuggling
      return { ok: false, digests: [] };
    }
  }

  if (timestampRaw === undefined || digests.length === 0) {
    return { ok: false, digests: [] };
  }

  return {
    ok: true,
    timestamp: Number(timestampRaw),
    timestampRaw,
    digests,
  };
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`)
 * over the exact raw payload bytes using constant-time, constant-work HMAC-SHA256 comparison
 * across up to 8 rotation secrets.
 */
export function verifyPaymosWebhookSignature(
  options: VerifyPaymosWebhookSignatureOptions,
): VerifyPaymosWebhookSignatureResult {
  const secrets = normalizeSecrets(options.secrets);
  const rawBuf = toBodyBuffer(options.rawBody);
  const tolerance = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    typeof tolerance !== "number" ||
    !Number.isFinite(tolerance) ||
    tolerance < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    tolerance > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new RangeError(
      `toleranceSeconds must be between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  const parsed = parseWebhookSignatureHeader(options.signatureHeader);
  if (!parsed.ok || parsed.timestamp === undefined || !parsed.timestampRaw) {
    // Perform secrets.length dummy HMACs to match valid-header work count (zero timing oracle)
    for (let sIdx = 0; sIdx < secrets.length; sIdx++) {
      const dummy = createHmac("sha256", CONSTANT_WORK_PAD_KEY).update(rawBuf).digest();
      timingSafeEqual(dummy, CONSTANT_WORK_ZERO_DIGEST);
    }
    return Object.freeze({ valid: false, reason: OPAQUE_AUTH_FAILURE_DETAIL });
  }

  const signedPrefix = Buffer.from(`${parsed.timestampRaw}.`, "utf8");
  const signedPayload = Buffer.concat([signedPrefix, rawBuf]);

  // Evaluate EVERY secret against EVERY v1 candidate without short-circuiting
  let matchedSecretIndex = -1;
  let anyMatch = 0;
  for (let sIdx = 0; sIdx < secrets.length; sIdx++) {
    const expected = createHmac("sha256", secrets[sIdx]!).update(signedPayload).digest();
    for (let dIdx = 0; dIdx < parsed.digests.length; dIdx++) {
      const candidate = parsed.digests[dIdx]!;
      const eq = timingSafeEqual(expected, candidate) ? 1 : 0;
      if (eq === 1 && matchedSecretIndex === -1) {
        matchedSecretIndex = sIdx;
      }
      anyMatch |= eq;
    }
  }

  const skew = Math.abs(nowSeconds - parsed.timestamp);
  const withinTolerance = skew <= tolerance ? 1 : 0;
  if ((anyMatch & withinTolerance) !== 1) {
    // Emit ONE constant opaque detail string regardless of signature vs timestamp failure
    return Object.freeze({
      valid: false,
      reason: OPAQUE_AUTH_FAILURE_DETAIL,
    });
  }

  return Object.freeze({
    valid: true,
    timestamp: parsed.timestamp,
    matchedSecretIndex,
  });
}

// ---------------------------------------------------------------------------
// Bounded O(1) TTL Replay Store with 128-bit CSPRNG Lease Ownership Tokens
// ---------------------------------------------------------------------------

export interface WebhookReplayBeginResult {
  readonly accepted: boolean;
  readonly status: "acquired" | "in_flight" | "processed" | "saturated";
  readonly leaseToken?: Buffer;
}

export interface PaymosWebhookReplayStore {
  begin(eventId: string, nowSeconds?: number): Promise<WebhookReplayBeginResult> | WebhookReplayBeginResult;
  complete(eventId: string, leaseToken: Buffer, nowSeconds?: number): Promise<boolean> | boolean;
  release(eventId: string, leaseToken: Buffer): Promise<boolean> | boolean;
}

interface ReplayRecord {
  state: "in_flight" | "processed";
  expiresAt: number;
  leaseToken?: Buffer;
}

export interface InMemoryWebhookReplayStoreOptions {
  /** TTL for completed event IDs in seconds (default: 86,400 = 24 hours). */
  readonly ttlSeconds?: number;
  /** Lease TTL for in-flight deliveries in seconds (default: 120 seconds). */
  readonly leaseTtlSeconds?: number;
  /** Maximum tracked event IDs (default: 10,000). */
  readonly maxEntries?: number;
}

function tokensEqualConstantTime(a: Buffer | undefined, b: Buffer | undefined): boolean {
  if (!a || !b || a.byteLength !== 16 || b.byteLength !== 16) {
    return false;
  }
  return timingSafeEqual(a, b);
}

/**
 * Bounded O(1) amortized TTL webhook replay store with 128-bit CSPRNG lease ownership tokens
 * verified in constant time via `crypto.timingSafeEqual`.
 */
export class InMemoryWebhookReplayStore implements PaymosWebhookReplayStore {
  readonly #ttlSeconds: number;
  readonly #leaseTtlSeconds: number;
  readonly #maxEntries: number;
  readonly #entries = new Map<string, ReplayRecord>();

  constructor(options: InMemoryWebhookReplayStoreOptions = {}) {
    this.#ttlSeconds =
      typeof options.ttlSeconds === "number" && options.ttlSeconds >= 1
        ? Math.trunc(options.ttlSeconds)
        : 86_400;
    this.#leaseTtlSeconds =
      typeof options.leaseTtlSeconds === "number" && options.leaseTtlSeconds >= 1
        ? Math.trunc(options.leaseTtlSeconds)
        : 120;
    this.#maxEntries =
      typeof options.maxEntries === "number" && options.maxEntries >= 16
        ? Math.trunc(options.maxEntries)
        : 10_000;
  }

  get size(): number {
    return this.#entries.size;
  }

  #sweepBounded(nowSeconds: number): boolean {
    // O(1) amortized expiry sweep from oldest Map entries
    let checked = 0;
    for (const [key, rec] of this.#entries) {
      if (rec.expiresAt <= nowSeconds) {
        this.#entries.delete(key);
        checked++;
        if (checked >= 8) break;
      } else {
        checked++;
        if (checked >= 4) break;
      }
    }
    if (this.#entries.size < this.#maxEntries) {
      return true;
    }
    // Strictly O(1) bounded eviction scan (at most MAX_EVICTION_SCAN entries; never evict active in-flight leases)
    let scanned = 0;
    for (const [key, rec] of this.#entries) {
      scanned++;
      if (rec.expiresAt <= nowSeconds || rec.state === "processed") {
        this.#entries.delete(key);
        if (this.#entries.size < this.#maxEntries) {
          return true;
        }
      }
      if (scanned >= MAX_EVICTION_SCAN) {
        break;
      }
    }
    return this.#entries.size < this.#maxEntries;
  }

  begin(eventId: string, nowSeconds = Math.floor(Date.now() / 1000)): WebhookReplayBeginResult {
    const existing = this.#entries.get(eventId);
    if (existing) {
      if (existing.expiresAt > nowSeconds) {
        return Object.freeze({
          accepted: false,
          status: existing.state === "in_flight" ? "in_flight" : "processed",
        });
      }
      this.#entries.delete(eventId);
    }

    if (!this.#sweepBounded(nowSeconds)) {
      return Object.freeze({
        accepted: false,
        status: "saturated",
      });
    }
    // 128-bit CSPRNG lease ownership token
    const leaseToken = randomBytes(16);
    this.#entries.set(eventId, {
      state: "in_flight",
      expiresAt: nowSeconds + this.#leaseTtlSeconds,
      leaseToken,
    });
    return Object.freeze({
      accepted: true,
      status: "acquired",
      leaseToken: Buffer.from(leaseToken),
    });
  }

  complete(
    eventId: string,
    leaseToken: Buffer,
    nowSeconds = Math.floor(Date.now() / 1000),
  ): boolean {
    const existing = this.#entries.get(eventId);
    if (!existing || existing.state !== "in_flight") {
      return false;
    }
    if (!tokensEqualConstantTime(existing.leaseToken, leaseToken)) {
      return false;
    }
    this.#entries.delete(eventId);
    this.#entries.set(eventId, {
      state: "processed",
      expiresAt: nowSeconds + this.#ttlSeconds,
    });
    return true;
  }

  release(eventId: string, leaseToken: Buffer): boolean {
    const existing = this.#entries.get(eventId);
    if (!existing || existing.state !== "in_flight") {
      return false;
    }
    if (!tokensEqualConstantTime(existing.leaseToken, leaseToken)) {
      return false;
    }
    this.#entries.delete(eventId);
    return true;
  }
}

// ---------------------------------------------------------------------------
// Envelope Verification & Domain Invariants
// ---------------------------------------------------------------------------

export interface VerifyPaymosWebhookOptions {
  readonly rawBody: string | Uint8Array | Buffer;
  readonly signatureHeader: string | null | undefined;
  readonly secrets: string | readonly string[];
  readonly toleranceSeconds?: number;
  readonly nowSeconds?: number;
  /** Optional strict environment isolation (`"live"` requires `is_test === false`; `"test"` requires `is_test === true`). */
  readonly expectedEnvironment?: PaymosKeyEnvironment;
  /** Optional previous invoice state to verify reorg/terminal transitions & write-once `paid_late_at`. */
  readonly previousInvoiceState?: PaymosInvoiceState | null;
}

export interface VerifiedPaymosWebhookResult {
  readonly envelope: PaymosWebhookEnvelope<Record<string, unknown>>;
  readonly timestamp: number;
  readonly matchedSecretIndex: number;
  readonly reconciledInvoice?: PaymosInvoiceState;
}

export class PaymosWebhookVerificationError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title: string;

  constructor(status: number, code: string, title: string, detail: string) {
    super(detail);
    this.name = "PaymosWebhookVerificationError";
    this.status = status;
    this.code = code;
    this.title = title;
  }
}

function validateWebhookEnvelope(
  rawBuf: Buffer,
  expectedEnvironment?: PaymosKeyEnvironment,
  previousInvoiceState?: PaymosInvoiceState | null,
): {
  readonly envelope: PaymosWebhookEnvelope<Record<string, unknown>>;
  readonly reconciledInvoice?: PaymosInvoiceState;
} {
  let obj: Record<string, unknown>;
  try {
    obj = parseStrictJsonObject(rawBuf, { maxBytes: MAX_WEBHOOK_PAYLOAD_BYTES });
  } catch {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_json",
      "Bad Request",
      "Webhook body must be a valid strict RFC 8259 UTF-8 JSON object.",
    );
  }

  const eventId = obj.event_id;
  if (
    typeof eventId !== "string" ||
    eventId.trim().length === 0 ||
    eventId.length > 128 ||
    eventId !== eventId.trim() ||
    containsControlChar(eventId)
  ) {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_event_id",
      "Bad Request",
      "Webhook payload must include a valid string event_id.",
    );
  }

  const eventType = obj.event_type;
  if (
    typeof eventType !== "string" ||
    eventType.trim().length === 0 ||
    eventType.length > 128 ||
    containsControlChar(eventType)
  ) {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_event_type",
      "Bad Request",
      "Webhook payload must include a valid string event_type.",
    );
  }

  const version = obj.version;
  if (typeof version !== "number" || !Number.isInteger(version) || version < 1) {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_version",
      "Bad Request",
      "Webhook payload must include an integer version >= 1.",
    );
  }

  const occurredAt = obj.occurred_at;
  const validOccurredAt =
    (typeof occurredAt === "number" && Number.isSafeInteger(occurredAt) && occurredAt >= 1) ||
    (typeof occurredAt === "string" && occurredAt.trim().length > 0 && Number.isFinite(Date.parse(occurredAt)));
  if (!validOccurredAt) {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_occurred_at",
      "Bad Request",
      "Webhook payload must include a valid occurred_at timestamp.",
    );
  }

  const dataRaw = obj.data;
  if (dataRaw === null || typeof dataRaw !== "object" || Array.isArray(dataRaw)) {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_data",
      "Bad Request",
      "Webhook payload data must be a JSON object.",
    );
  }
  const data = dataRaw as Record<string, unknown>;

  // Environment flag consistency & `is_test` isolation (403)
  const topIsTest = obj.is_test;
  const dataIsTest = data.is_test;
  if (topIsTest !== undefined && typeof topIsTest !== "boolean") {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_is_test",
      "Bad Request",
      "Top-level is_test must be a boolean when provided.",
    );
  }
  if (dataIsTest !== undefined && typeof dataIsTest !== "boolean") {
    throw new PaymosWebhookVerificationError(
      400,
      "invalid_is_test",
      "Bad Request",
      "data.is_test must be a boolean when provided.",
    );
  }
  if (topIsTest !== undefined && dataIsTest !== undefined && topIsTest !== dataIsTest) {
    throw new PaymosWebhookVerificationError(
      400,
      "conflicting_is_test",
      "Bad Request",
      "Top-level is_test conflicts with data.is_test.",
    );
  }
  const effectiveIsTest = dataIsTest !== undefined ? dataIsTest : topIsTest;

  // Enforce `is_test` environment isolation (`403 Forbidden`) early
  if (expectedEnvironment !== undefined) {
    const wantTest = expectedEnvironment === "test";
    if (effectiveIsTest !== wantTest) {
      throw new PaymosWebhookVerificationError(
        403,
        "environment_mismatch",
        "Forbidden",
        `Webhook environment mismatch: endpoint expects ${expectedEnvironment} (is_test=${wantTest}).`,
      );
    }
  }

  const isInvoiceEvent = isPaymosInvoiceWebhookEvent(eventType);

  // Hosted Checkout URL domain invariant:
  // - On NON-invoice events: `data.payment_url` is strictly FORBIDDEN (400).
  // - On invoice events: if `data.payment_url` is present, it MUST match `checkout.paymos.io/invoice/{invoice_id}`
  //   or `pay.paymos.io/i/{invoice_id}` bound to `data.invoice_id`.
  if (!isInvoiceEvent && data.payment_url !== undefined && data.payment_url !== null) {
    throw new PaymosWebhookVerificationError(
      400,
      "unexpected_payment_url",
      "Bad Request",
      "payment_url is only permitted on Paymos invoice webhook events.",
    );
  }

  // Enforce 1-to-1 `event_type` <-> `data.status` alignment on withdrawal.* and payment_channel.deposit.* events
  if (Object.prototype.hasOwnProperty.call(WITHDRAWAL_EVENT_ALLOWED_STATUSES, eventType)) {
    const allowedStatuses = WITHDRAWAL_EVENT_ALLOWED_STATUSES[eventType]!;
    if (data.status !== undefined) {
      if (typeof data.status !== "string" || !allowedStatuses.includes(data.status)) {
        throw new PaymosWebhookVerificationError(
          400,
          "event_status_mismatch",
          "Bad Request",
          `Webhook event "${eventType}" does not match data.status "${String(data.status)}".`,
        );
      }
    }
  } else if (Object.prototype.hasOwnProperty.call(DEPOSIT_EVENT_EXPECTED_STATUS, eventType)) {
    const expectedDepositStatus = DEPOSIT_EVENT_EXPECTED_STATUS[eventType]!;
    if (data.status !== undefined && data.status !== expectedDepositStatus) {
      throw new PaymosWebhookVerificationError(
        400,
        "event_status_mismatch",
        "Bad Request",
        `Webhook event "${eventType}" requires data.status "${expectedDepositStatus}".`,
      );
    }
  }

  let reconciledInvoice: PaymosInvoiceState | undefined;
  if (isInvoiceEvent) {
    const invId = data.invoice_id;
    if (typeof invId !== "string" || invId.trim().length === 0) {
      throw new PaymosWebhookVerificationError(
        400,
        "invalid_invoice_id",
        "Bad Request",
        "Invoice webhook data must include invoice_id.",
      );
    }
    if (data.payment_url !== undefined && data.payment_url !== null) {
      const check = validateCheckoutUrl(data.payment_url, invId);
      if (!check.valid) {
        throw new PaymosWebhookVerificationError(
          400,
          "invalid_checkout_url",
          "Bad Request",
          check.reason ?? "Invoice webhook payment_url failed Hosted Checkout validation.",
        );
      }
    }

    // Strict 1-to-1 `event_type` <-> `data.status` alignment for invoice events
    if (eventType === "invoice.paid_late") {
      if (data.status !== "expired" && data.status !== "underpaid") {
        throw new PaymosWebhookVerificationError(
          400,
          "event_status_mismatch",
          "Bad Request",
          'invoice.paid_late requires data.status to be "expired" or "underpaid".',
        );
      }
      if (data.is_final === false) {
        throw new PaymosWebhookVerificationError(
          400,
          "invalid_paid_late_finality",
          "Bad Request",
          "invoice.paid_late must not have is_final === false.",
        );
      }
      if (data.paid_late_at === undefined || data.paid_late_at === null) {
        throw new PaymosWebhookVerificationError(
          400,
          "missing_paid_late_at",
          "Bad Request",
          "invoice.paid_late requires a valid paid_late_at timestamp.",
        );
      }
    } else {
      const expectedInvoiceStatus = eventType.slice("invoice.".length);
      if (data.status !== undefined && data.status !== expectedInvoiceStatus) {
        throw new PaymosWebhookVerificationError(
          400,
          "event_status_mismatch",
          "Bad Request",
          `Webhook event "${eventType}" requires data.status "${expectedInvoiceStatus}".`,
        );
      }
    }

    if (data.status !== undefined) {
      if (!isPaymosInvoiceStatus(data.status)) {
        throw new PaymosWebhookVerificationError(
          400,
          "invalid_invoice_status",
          "Bad Request",
          `Unsupported Paymos invoice status "${String(data.status)}".`,
        );
      }
      if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
        if (!isPaidLateEligibleStatus(data.status)) {
          throw new PaymosWebhookVerificationError(
            400,
            "invalid_paid_late_status",
            "Bad Request",
            `paid_late_at is only valid on expired, underpaid, or cancelled invoices (got "${data.status}").`,
          );
        }
      }
      try {
        const envelopeForState: PaymosWebhookEnvelope<Record<string, unknown>> = {
          event_id: eventId,
          event_type: eventType,
          version,
          occurred_at: occurredAt,
          ...(effectiveIsTest !== undefined ? { is_test: effectiveIsTest } : {}),
          data,
        };
        reconciledInvoice = previousInvoiceState
          ? reconcilePaymosInvoiceWebhook(previousInvoiceState, envelopeForState)
          : sanitizePaymosInvoiceState({
              ...data,
              ...(effectiveIsTest !== undefined ? { is_test: effectiveIsTest } : {}),
              ...(data.updated_at === undefined || data.updated_at === null
                ? { updated_at: occurredAt }
                : {}),
            });
      } catch (stateErr) {
        const code = stateErr instanceof PaymosStateError ? stateErr.code : "invalid_invoice_state";
        throw new PaymosWebhookVerificationError(
          400,
          code,
          "Bad Request",
          "Invoice webhook failed lifecycle or paid_late_at validation.",
        );
      }
    } else if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
      // paid_late_at without a valid terminal status cannot satisfy domain invariant
      throw new PaymosWebhookVerificationError(
        400,
        "invalid_paid_late_status",
        "Bad Request",
        "paid_late_at requires an expired, underpaid, or cancelled invoice status.",
      );
    } else if (eventType !== "invoice.paid_late" && previousInvoiceState) {
      // [L1] When `data.status` is omitted on a non-paid_late `invoice.<status>` webhook
      // AND `previousInvoiceState` is supplied, infer status from `event_type` and enforce
      // full lifecycle reconciliation (terminal immutability, cancel guard, stale occurred_at).
      const inferredStatus = eventType.slice("invoice.".length);
      try {
        const envelopeForState: PaymosWebhookEnvelope<Record<string, unknown>> = {
          event_id: eventId,
          event_type: eventType,
          version,
          occurred_at: occurredAt,
          ...(effectiveIsTest !== undefined ? { is_test: effectiveIsTest } : {}),
          data: { ...data, status: inferredStatus },
        };
        reconciledInvoice = reconcilePaymosInvoiceWebhook(previousInvoiceState, envelopeForState);
      } catch (stateErr) {
        const code = stateErr instanceof PaymosStateError ? stateErr.code : "invalid_invoice_state";
        throw new PaymosWebhookVerificationError(
          400,
          code,
          "Bad Request",
          "Invoice webhook failed lifecycle reconciliation against previous state.",
        );
      }
    }
  }

  const envelope: PaymosWebhookEnvelope<Record<string, unknown>> = Object.freeze({
    event_id: eventId,
    event_type: eventType,
    version,
    occurred_at: occurredAt,
    ...(effectiveIsTest !== undefined ? { is_test: effectiveIsTest } : {}),
    data,
  });

  return {
    envelope,
    ...(reconciledInvoice !== undefined ? { reconciledInvoice } : {}),
  };
}

/**
 * Verifies signature + strict RFC 8259 JSON + Paymos webhook domain invariants
 * (Hosted Checkout URL binding, non-invoice `payment_url` rejection, `is_test` isolation,
 * and `Invoice` reorg / `paid_late_at` checks).
 */
export function verifyPaymosWebhook(
  options: VerifyPaymosWebhookOptions,
): VerifiedPaymosWebhookResult {
  const rawBuf = toBodyBuffer(options.rawBody);
  if (rawBuf.byteLength > MAX_WEBHOOK_PAYLOAD_BYTES) {
    throw new PaymosWebhookVerificationError(
      413,
      "payload_too_large",
      "Payload Too Large",
      `Webhook payload exceeds maximum size of ${MAX_WEBHOOK_PAYLOAD_BYTES} bytes.`,
    );
  }

  const sig = verifyPaymosWebhookSignature({
    rawBody: rawBuf,
    signatureHeader: options.signatureHeader,
    secrets: options.secrets,
    toleranceSeconds: options.toleranceSeconds,
    nowSeconds: options.nowSeconds,
  });
  if (!sig.valid || sig.timestamp === undefined || sig.matchedSecretIndex === undefined) {
    throw new PaymosWebhookVerificationError(
      401,
      "invalid_signature",
      "Unauthorized",
      OPAQUE_AUTH_FAILURE_DETAIL,
    );
  }

  const { envelope, reconciledInvoice } = validateWebhookEnvelope(
    rawBuf,
    options.expectedEnvironment,
    options.previousInvoiceState,
  );

  return Object.freeze({
    envelope,
    timestamp: sig.timestamp,
    matchedSecretIndex: sig.matchedSecretIndex,
    ...(reconciledInvoice ? { reconciledInvoice } : {}),
  });
}

// ---------------------------------------------------------------------------
// Hardened HTTP Webhook Verification & Middleware Handler
// ---------------------------------------------------------------------------

export interface WebhookHttpRequestInput {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>> | IncomingHttpHeaders;
  readonly rawBody?: string | Uint8Array | Buffer | undefined;
  readonly readBody?: ((maxBytes: number) => Promise<Buffer>) | undefined;
}

export interface PaymosWebhookHandlerOptions {
  readonly secrets: string | readonly string[];
  readonly toleranceSeconds?: number;
  readonly expectedEnvironment?: PaymosKeyEnvironment;
  readonly replayStore?: PaymosWebhookReplayStore;
  readonly maxPayloadBytes?: number;
  /** Wall-clock timeout in ms for reading the webhook HTTP request body (default: 10,000ms -> 408). */
  readonly bodyTimeoutMs?: number;
  readonly rejectQueryParams?: boolean;
  readonly now?: () => number;
  readonly getInvoiceState?: (
    invoiceId: string,
  ) => Promise<PaymosInvoiceState | null | undefined> | PaymosInvoiceState | null | undefined;
  readonly onEvent?: (
    envelope: PaymosWebhookEnvelope<Record<string, unknown>>,
    context: {
      readonly rawBody: Buffer;
      readonly timestamp: number;
      readonly matchedSecretIndex: number;
      readonly reconciledInvoice?: PaymosInvoiceState;
    },
  ) => Promise<void> | void;
}

function getHeaderValues(
  headers: Readonly<Record<string, string | readonly string[] | undefined>> | IncomingHttpHeaders,
  lowerName: string,
): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lowerName) continue;
    if (typeof v === "string") {
      out.push(v);
    } else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === "string") out.push(item);
      }
    }
  }
  return out;
}

function parseQueryString(urlStr: string | undefined): {
  readonly hasQuery: boolean;
  readonly hasMethodOverrideParam: boolean;
  readonly invalidPercentEncoding: boolean;
} {
  if (typeof urlStr !== "string") {
    return { hasQuery: false, hasMethodOverrideParam: false, invalidPercentEncoding: false };
  }
  const qIdx = urlStr.indexOf("?");
  if (qIdx === -1) {
    return { hasQuery: false, hasMethodOverrideParam: false, invalidPercentEncoding: false };
  }
  const rawQuery = urlStr.slice(qIdx + 1);
  if (rawQuery.length === 0) {
    return { hasQuery: true, hasMethodOverrideParam: false, invalidPercentEncoding: false };
  }

  let hasMethodOverrideParam = false;
  let invalidPercentEncoding = false;

  for (const part of rawQuery.split("&")) {
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const rawVal = eq === -1 ? "" : part.slice(eq + 1);
    const rawKeyLower = rawKey.trim().toLowerCase();
    if (rawKeyLower === "_method" || rawKeyLower === "x-http-method-override") {
      hasMethodOverrideParam = true;
    }

    if (INVALID_PCT_ESCAPE_RE.test(rawKey) || INVALID_PCT_ESCAPE_RE.test(rawVal)) {
      invalidPercentEncoding = true;
      continue;
    }

    try {
      const decKey = decodeURIComponent(rawKey);
      const decVal = decodeURIComponent(rawVal);
      if (containsControlChar(decKey) || containsControlChar(decVal)) {
        invalidPercentEncoding = true;
      }
      const decKeyLower = decKey.trim().toLowerCase();
      if (decKeyLower === "_method" || decKeyLower === "x-http-method-override") {
        hasMethodOverrideParam = true;
      }
    } catch {
      invalidPercentEncoding = true;
    }
  }
  return { hasQuery: true, hasMethodOverrideParam, invalidPercentEncoding };
}

function isStrictUtf8JsonContentType(values: readonly string[]): boolean {
  if (values.length !== 1) return false;
  const raw = values[0]!;
  if (containsControlChar(raw)) return false;
  const parts = raw.split(";").map((p) => p.trim());
  const mediaType = (parts[0] ?? "").toLowerCase();
  if (mediaType !== "application/json") {
    return false;
  }
  let seenCharset = false;
  for (let i = 1; i < parts.length; i++) {
    const param = parts[i]!;
    if (param.length === 0) return false;
    const eq = param.indexOf("=");
    if (eq <= 0) return false;
    const key = param.slice(0, eq).trim().toLowerCase();
    let val = param.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    if (key !== "charset" || seenCharset) {
      return false;
    }
    seenCharset = true;
    if (val.toLowerCase() !== "utf-8") {
      return false;
    }
  }
  return true;
}

function isStrictIdentityContentEncoding(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const trimmed = values[0]!.trim().toLowerCase();
  return trimmed === "identity";
}

function readNodeStreamBounded(
  req: IncomingMessage,
  maxBytes: number,
  bodyTimeoutMs: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      if (typeof req.removeListener === "function") {
        req.removeListener("data", onData);
        req.removeListener("end", onEnd);
        req.removeListener("error", onError);
      }
    };

    const settleResolve = (buf: Buffer): void => {
      if (done) return;
      done = true;
      cleanup();
      resolve(buf);
    };

    const settleReject = (err: unknown): void => {
      if (done) return;
      done = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk: Buffer | string): void => {
      if (done) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        settleReject(
          new PaymosWebhookVerificationError(
            413,
            "payload_too_large",
            "Payload Too Large",
            `Webhook payload exceeds maximum size of ${maxBytes} bytes.`,
          ),
        );
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      settleResolve(Buffer.concat(chunks, total));
    };

    const onError = (): void => {
      settleReject(
        new PaymosWebhookVerificationError(
          400,
          "body_read_error",
          "Bad Request",
          "Unable to read webhook request body.",
        ),
      );
    };

    // On timeout, pause and detach listeners WITHOUT destroying the shared TCP socket so
    // `nodeListener` can flush HTTP 408 + RFC 9457 JSON cleanly before closing the connection.
    const timer = setTimeout(() => {
      if (done) return;
      req.pause();
      settleReject(
        new PaymosWebhookVerificationError(
          408,
          "request_timeout",
          "Request Timeout",
          "Webhook request body read timed out.",
        ),
      );
    }, bodyTimeoutMs);

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
}

/**
 * Evaluates a webhook HTTP request with strict status precedence:
 * `405` (with `Allow: POST`, before body read) -> `413` (before `415`) -> `415` -> `400` -> `401` -> `403` -> `409` -> `200`.
 */
export async function verifyWebhookHttpRequest(
  request: WebhookHttpRequestInput,
  options: PaymosWebhookHandlerOptions,
): Promise<PaymosHttpJsonResponse> {
  const maxPayloadBytes =
    typeof options.maxPayloadBytes === "number" &&
    options.maxPayloadBytes >= 1 &&
    options.maxPayloadBytes <= MAX_WEBHOOK_PAYLOAD_BYTES
      ? Math.trunc(options.maxPayloadBytes)
      : MAX_WEBHOOK_PAYLOAD_BYTES;
  const rejectQueryParams = options.rejectQueryParams ?? true;
  const nowSeconds = options.now ? options.now() : Math.floor(Date.now() / 1000);

  // 1. 405 Method Not Allowed BEFORE reading body (method !== POST, X-HTTP-Method*, or _method query)
  const method = (request.method ?? "").toUpperCase();
  const queryInfo = parseQueryString(request.url);
  let hasMethodOverrideHeader = false;
  for (const hName of METHOD_OVERRIDE_HEADERS) {
    if (getHeaderValues(request.headers, hName).length > 0) {
      hasMethodOverrideHeader = true;
      break;
    }
  }
  if (method !== "POST" || hasMethodOverrideHeader || queryInfo.hasMethodOverrideParam) {
    return buildProblemDetailsHttpResponse({
      status: 405,
      code: "method_not_allowed",
      title: "Method Not Allowed",
      detail: "Paymos webhooks only accept direct HTTP POST requests without method overrides.",
    });
  }

  // 2. 413 Payload Too Large BEFORE 415 (Content-Length check + streaming byte cap)
  const contentLengths = getHeaderValues(request.headers, "content-length");
  if (contentLengths.length > 1) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "duplicate_content_length",
      title: "Bad Request",
      detail: "Duplicate Content-Length headers are not permitted.",
    });
  }
  if (contentLengths.length === 1) {
    const rawLen = contentLengths[0]!.trim();
    if (!/^[0-9]{1,12}$/.test(rawLen)) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_content_length",
        title: "Bad Request",
        detail: "Invalid Content-Length header.",
      });
    }
    if (Number(rawLen) > maxPayloadBytes) {
      return buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: `Webhook payload exceeds maximum size of ${maxPayloadBytes} bytes.`,
      });
    }
  }

  let rawBuf: Buffer;
  try {
    if (request.rawBody !== undefined) {
      rawBuf = toBodyBuffer(request.rawBody);
      if (rawBuf.byteLength > maxPayloadBytes) {
        return buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: `Webhook payload exceeds maximum size of ${maxPayloadBytes} bytes.`,
        });
      }
    } else if (request.readBody) {
      rawBuf = await request.readBody(maxPayloadBytes);
      if (rawBuf.byteLength > maxPayloadBytes) {
        return buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: `Webhook payload exceeds maximum size of ${maxPayloadBytes} bytes.`,
        });
      }
    } else {
      rawBuf = Buffer.alloc(0);
    }
  } catch (readErr) {
    if (readErr instanceof PaymosWebhookVerificationError) {
      return buildProblemDetailsHttpResponse({
        status: readErr.status,
        code: readErr.code,
        title: readErr.title,
        detail:
          readErr.status === 413
            ? `Webhook payload exceeds maximum size of ${maxPayloadBytes} bytes.`
            : readErr.status === 408
              ? "Webhook request body read timed out."
              : "Unable to read webhook request body.",
      });
    }
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "body_read_error",
      title: "Bad Request",
      detail: "Unable to read webhook request body.",
    });
  }

  // 3. 415 Unsupported Media Type (strict identity Content-Encoding + strict UTF-8 application/json)
  const contentEncodings = getHeaderValues(request.headers, "content-encoding");
  if (!isStrictIdentityContentEncoding(contentEncodings)) {
    return buildProblemDetailsHttpResponse({
      status: 415,
      code: "unsupported_content_encoding",
      title: "Unsupported Media Type",
      detail: "Webhook requests must use identity (uncompressed) Content-Encoding.",
    });
  }
  const contentTypes = getHeaderValues(request.headers, "content-type");
  if (!isStrictUtf8JsonContentType(contentTypes)) {
    return buildProblemDetailsHttpResponse({
      status: 415,
      code: "unsupported_media_type",
      title: "Unsupported Media Type",
      detail: "Webhook requests must use Content-Type: application/json (optional charset=utf-8).",
    });
  }

  // 4. 400 Bad Request: malformed/unexpected query string or duplicate X-Webhook-Signature headers
  if (queryInfo.invalidPercentEncoding) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "invalid_query_string",
      title: "Bad Request",
      detail: "Webhook request URL contains malformed percent-encoding or control characters.",
    });
  }
  if (rejectQueryParams && queryInfo.hasQuery) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "unexpected_query_string",
      title: "Bad Request",
      detail: "Webhook endpoints do not accept query string parameters.",
    });
  }

  const sigHeaders = getHeaderValues(
    request.headers,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER.toLowerCase(),
  );
  if (sigHeaders.length > 1) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "duplicate_signature_header",
      title: "Bad Request",
      detail: "Duplicate X-Webhook-Signature headers are not permitted.",
    });
  }
  const signatureHeader = sigHeaders.length === 1 ? sigHeaders[0] : undefined;

  // 5. 401 Signature verification + 403 is_test isolation BEFORE getInvoiceState + 400 strict JSON/domain checks
  let verified: VerifiedPaymosWebhookResult;
  try {
    const sigCheck = verifyPaymosWebhookSignature({
      rawBody: rawBuf,
      signatureHeader,
      secrets: options.secrets,
      toleranceSeconds: options.toleranceSeconds,
      nowSeconds,
    });
    if (!sigCheck.valid || sigCheck.timestamp === undefined || sigCheck.matchedSecretIndex === undefined) {
      return buildProblemDetailsHttpResponse({
        status: 401,
        code: "invalid_signature",
        title: "Unauthorized",
        detail: OPAQUE_AUTH_FAILURE_DETAIL,
      });
    }

    // Parse strict JSON & enforce `is_test` isolation (`403`) BEFORE invoking external `getInvoiceState`
    let previousState: PaymosInvoiceState | null | undefined;
    if (options.getInvoiceState) {
      let peekObj: Record<string, unknown>;
      try {
        peekObj = parseStrictJsonObject(rawBuf, { maxBytes: maxPayloadBytes });
      } catch {
        throw new PaymosWebhookVerificationError(
          400,
          "invalid_json",
          "Bad Request",
          "Webhook body must be a valid strict RFC 8259 UTF-8 JSON object.",
        );
      }

      if (options.expectedEnvironment !== undefined) {
        const peekData =
          peekObj.data !== null && typeof peekObj.data === "object" && !Array.isArray(peekObj.data)
            ? (peekObj.data as Record<string, unknown>)
            : undefined;
        const topIsTest = peekObj.is_test;
        const dataIsTest = peekData?.is_test;
        if (topIsTest !== undefined && typeof topIsTest !== "boolean") {
          throw new PaymosWebhookVerificationError(400, "invalid_is_test", "Bad Request", "Invalid is_test.");
        }
        if (dataIsTest !== undefined && typeof dataIsTest !== "boolean") {
          throw new PaymosWebhookVerificationError(400, "invalid_is_test", "Bad Request", "Invalid is_test.");
        }
        if (topIsTest !== undefined && dataIsTest !== undefined && topIsTest !== dataIsTest) {
          throw new PaymosWebhookVerificationError(400, "conflicting_is_test", "Bad Request", "Conflicting is_test.");
        }
        const effectiveIsTest = dataIsTest !== undefined ? dataIsTest : topIsTest;
        const wantTest = options.expectedEnvironment === "test";
        if (effectiveIsTest !== wantTest) {
          throw new PaymosWebhookVerificationError(
            403,
            "environment_mismatch",
            "Forbidden",
            "Webhook environment does not match endpoint configuration.",
          );
        }
      }

      if (
        typeof peekObj.event_type === "string" &&
        isPaymosInvoiceWebhookEvent(peekObj.event_type) &&
        peekObj.data &&
        typeof peekObj.data === "object" &&
        !Array.isArray(peekObj.data) &&
        typeof (peekObj.data as Record<string, unknown>).invoice_id === "string"
      ) {
        try {
          previousState = await options.getInvoiceState(
            (peekObj.data as Record<string, unknown>).invoice_id as string,
          );
        } catch {
          return buildProblemDetailsHttpResponse({
            status: 503,
            code: "state_store_unavailable",
            title: "Service Unavailable",
            detail: "Invoice state store is temporarily unavailable; delivery may be retried.",
          });
        }
      }
    }

    const { envelope, reconciledInvoice } = validateWebhookEnvelope(
      rawBuf,
      options.expectedEnvironment,
      previousState,
    );

    verified = Object.freeze({
      envelope,
      timestamp: sigCheck.timestamp,
      matchedSecretIndex: sigCheck.matchedSecretIndex,
      ...(reconciledInvoice ? { reconciledInvoice } : {}),
    });
  } catch (caught) {
    if (caught instanceof PaymosWebhookVerificationError) {
      return buildProblemDetailsHttpResponse({
        status: caught.status,
        code: caught.code,
        title: caught.title,
        detail:
          caught.status === 403
            ? "Webhook environment does not match endpoint configuration."
            : caught.status === 401
              ? OPAQUE_AUTH_FAILURE_DETAIL
              : "Webhook payload failed Paymos validation.",
      });
    }
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "invalid_webhook",
      title: "Bad Request",
      detail: "Webhook payload failed Paymos validation.",
    });
  }

  // 6. 409 Conflict / 503 Replay Store Fault: replay protection with 128-bit lease ownership token
  const replayStore = options.replayStore;
  let leaseToken: Buffer | undefined;
  if (replayStore) {
    let lease: WebhookReplayBeginResult;
    try {
      lease = await replayStore.begin(verified.envelope.event_id, nowSeconds);
    } catch {
      return buildProblemDetailsHttpResponse({
        status: 503,
        code: "replay_store_unavailable",
        title: "Service Unavailable",
        detail: "Webhook replay store is temporarily unavailable; delivery may be retried.",
      });
    }
    if (!lease.accepted || !lease.leaseToken) {
      if (lease.status === "saturated") {
        return buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_saturated",
          title: "Service Unavailable",
          detail: "Webhook replay store is temporarily saturated with in-flight deliveries.",
        });
      }
      return buildProblemDetailsHttpResponse({
        status: 409,
        code: "webhook_replay",
        title: "Conflict",
        detail:
          lease.status === "in_flight"
            ? "Webhook event is currently being processed."
            : "Webhook event has already been processed.",
      });
    }
    leaseToken = lease.leaseToken;
  }

  // 7. Invoke user callback; release lease on failure, complete lease on success
  try {
    if (options.onEvent) {
      await options.onEvent(verified.envelope, {
        rawBody: rawBuf,
        timestamp: verified.timestamp,
        matchedSecretIndex: verified.matchedSecretIndex,
        ...(verified.reconciledInvoice ? { reconciledInvoice: verified.reconciledInvoice } : {}),
      });
    }
  } catch {
    if (replayStore && leaseToken) {
      try {
        await replayStore.release(verified.envelope.event_id, leaseToken);
      } catch {
        return buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook replay store is temporarily unavailable; delivery may be retried.",
        });
      }
    }
    return buildProblemDetailsHttpResponse({
      status: 500,
      code: "webhook_handler_failed",
      title: "Internal Server Error",
      detail: "Webhook processing failed; delivery may be retried.",
    });
  }

  if (replayStore && leaseToken) {
    let completed = false;
    try {
      completed = await replayStore.complete(verified.envelope.event_id, leaseToken, nowSeconds);
    } catch {
      return buildProblemDetailsHttpResponse({
        status: 503,
        code: "replay_store_unavailable",
        title: "Service Unavailable",
        detail: "Webhook replay store is temporarily unavailable; delivery may be retried.",
      });
    }
    if (completed !== true) {
      return buildProblemDetailsHttpResponse({
        status: 503,
        code: "replay_store_unavailable",
        title: "Service Unavailable",
        detail: "Webhook replay lease could not be finalized; delivery may be retried.",
      });
    }
  }

  const okBody = JSON.stringify({
    received: true,
    event_id: verified.envelope.event_id,
    event_type: verified.envelope.event_type,
  });

  return Object.freeze({
    status: 200,
    headers: HARDENED_JSON_HEADERS,
    body: okBody,
  });
}

/**
 * Creates a reusable Node.js HTTP / Fetch / BFF webhook handler enforcing all Paymos
 * webhook security invariants and returning RFC 9457 Problem Details on errors.
 */
export function createPaymosWebhookHandler(options: PaymosWebhookHandlerOptions): {
  readonly handleHttpRequest: (req: WebhookHttpRequestInput) => Promise<PaymosHttpJsonResponse>;
  readonly nodeListener: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  readonly replayStore: PaymosWebhookReplayStore;
} {
  const replayStore = options.replayStore ?? new InMemoryWebhookReplayStore();
  const bodyTimeoutMs =
    typeof options.bodyTimeoutMs === "number" &&
    Number.isFinite(options.bodyTimeoutMs) &&
    options.bodyTimeoutMs >= 50 &&
    options.bodyTimeoutMs <= 60_000
      ? Math.trunc(options.bodyTimeoutMs)
      : DEFAULT_BODY_TIMEOUT_MS;
  const effectiveOptions: PaymosWebhookHandlerOptions = {
    ...options,
    replayStore,
    bodyTimeoutMs,
  };

  const handleHttpRequest = (req: WebhookHttpRequestInput): Promise<PaymosHttpJsonResponse> =>
    verifyWebhookHttpRequest(req, effectiveOptions);

  const nodeListener = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      const result = await verifyWebhookHttpRequest(
        {
          method: req.method,
          url: req.url,
          headers: req.headers,
          readBody: (maxBytes) => readNodeStreamBounded(req, maxBytes, bodyTimeoutMs),
        },
        effectiveOptions,
      );
      if (!res.headersSent) {
        const shouldClose = result.status === 408 || result.status === 413;
        const contentLength = String(Buffer.byteLength(result.body, "utf8"));
        const outHeaders = shouldClose
          ? { ...result.headers, "content-length": contentLength, connection: "close" }
          : { ...result.headers, "content-length": contentLength };
        res.writeHead(result.status, outHeaders);
        if (shouldClose) {
          const fallbackClose = setTimeout(() => {
            if (typeof req.destroy === "function") req.destroy();
            if (typeof res.destroy === "function") res.destroy();
          }, 1_000);
          if (typeof fallbackClose.unref === "function") {
            fallbackClose.unref();
          }
          res.end(result.body, () => {
            clearTimeout(fallbackClose);
            if (typeof req.destroy === "function") req.destroy();
          });
        } else {
          res.end(result.body);
        }
      }
    } catch {
      if (!res.headersSent) {
        const fallback = buildProblemDetailsHttpResponse({
          status: 500,
          code: "internal_error",
          title: "Internal Server Error",
          detail: "Unexpected error processing webhook request.",
        });
        const fallbackLength = String(Buffer.byteLength(fallback.body, "utf8"));
        res.writeHead(fallback.status, { ...fallback.headers, "content-length": fallbackLength });
        res.end(fallback.body);
      }
    }
  };

  return Object.freeze({
    handleHttpRequest,
    nodeListener,
    replayStore,
  });
}

/**
 * Helper for creating canonically signed Paymos webhook test payloads.
 */
export function createSignedTestWebhook(params: {
  readonly secret: string;
  readonly payload: Record<string, unknown> | string;
  readonly timestamp?: number;
}): {
  readonly rawBody: string;
  readonly signature: string;
  readonly header: string;
  readonly timestamp: number;
} {
  const rawBody = typeof params.payload === "string" ? params.payload : JSON.stringify(params.payload);
  const timestamp = params.timestamp ?? Math.floor(Date.now() / 1000);
  const signature = createHmac("sha256", params.secret)
    .update(`${timestamp}.${rawBody}`, "utf8")
    .digest("hex");
  return Object.freeze({
    rawBody,
    signature,
    header: `t=${timestamp},v1=${signature}`,
    timestamp,
  });
}
