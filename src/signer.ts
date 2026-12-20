/**
 * Server-only Paymos Merchant API v1 HMAC-SHA256 request signer (`PaymosMerchantSigner`).
 *
 * Implements the exact Paymos `contract.json` signing specification:
 * - Canonical string: `{timestamp}\n{UPPER_METHOD}\n{path}\n{canonical_query_with_leading_?}\n{body_sha256_or_empty}`
 * - Empty body hash is `""` (never `sha256("") = e3b0c442...`)
 * - RFC 3986 percent-encoding before lexicographical sorting of query keys and repeated values
 * - Base64 HMAC-SHA256 signature in `Authorization: HMAC-SHA256 {api_key}:{signature}`
 * - Strict path validation rejecting matrix parameters (`;` / `%3B`), path traversal,
 *   unsigned `/v1/time`, scope mismatches (`pk_*` vs `rk_*`), and live/test mismatches.
 *
 * SERVER-ONLY: uses `node:crypto`. Never import in browser bundles.
 */

import { createHash, createHmac } from "node:crypto";
import {
  MAX_UNIX_TIMESTAMP_SECONDS,
  MIN_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_AUTH_SCHEME,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
} from "./catalog.js";
import { containsControlChar, isWellFormedUtf8String } from "./redactor.js";

export type PaymosKeyEnvironment = "live" | "test";
export type PaymosKeyScope = "payment" | "payout";

export interface PaymosValidatedCredentials {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly environment: PaymosKeyEnvironment;
  readonly scope: PaymosKeyScope;
}

export interface ValidatedApiPath {
  readonly pathname: string;
  readonly rawQuery: string;
  readonly canonicalQuery: string;
  readonly pathWithQuery: string;
}

export type PaymosQueryInput =
  | string
  | URLSearchParams
  | readonly (readonly [string, string | number | boolean])[]
  | Readonly<Record<string, string | number | boolean | readonly (string | number | boolean)[] | null | undefined>>;

export interface SignPaymosRequestInput {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly method: string;
  readonly path: string;
  readonly query?: PaymosQueryInput | undefined;
  readonly body?: string | Uint8Array | Buffer | null | undefined;
  readonly timestamp?: number | string | undefined;
  readonly userAgent?: string | undefined;
}

export interface SignedPaymosRequest {
  readonly timestamp: string;
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly pathWithQuery: string;
  readonly bodyHash: string;
  readonly canonical: string;
  readonly signature: string;
  readonly authorization: string;
  readonly headers: Readonly<Record<string, string>>;
}

const ALLOWED_HTTP_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
]);

const PAYMENT_ONLY_PREFIXES = [
  "/v1/invoices",
  "/v1/refunds",
  "/v1/payment-channels",
  "/v1/payment-channel-deposits",
  "/v1/sandbox/invoices",
  "/v1/sandbox/refunds",
  "/v1/sandbox/payment-channels",
] as const;

const PAYOUT_ONLY_PREFIXES = [
  "/v1/withdrawals",
  "/v1/sandbox/withdrawals",
  "/v1/balances",
] as const;

const INVALID_PCT_ESCAPE_RE = /%(?![0-9A-Fa-f]{2})/;
const ENCODED_TRAVERSAL_OR_MATRIX_RE = /%(?:0[0-9a-f]|1[0-9a-f]|2e|2f|3b|5c|7f)/i;
const WHITESPACE_RE = /\s/;
const TIMESTAMP_RE = /^[1-9][0-9]{0,11}$/;

/**
 * Validates and classifies a Paymos API key / secret pair (`pk_live_`/`sk_live_`,
 * `pk_test_`/`sk_test_`, `rk_live_`/`rs_live_`, `rk_test_`/`rs_test_`).
 */
export function validatePaymosCredentials(
  apiKey: unknown,
  apiSecret: unknown,
): PaymosValidatedCredentials {
  if (typeof apiKey !== "string" || typeof apiSecret !== "string") {
    throw new TypeError("Paymos apiKey and apiSecret must be non-empty strings.");
  }
  if (
    apiKey.length === 0 ||
    apiSecret.length === 0 ||
    WHITESPACE_RE.test(apiKey) ||
    WHITESPACE_RE.test(apiSecret) ||
    containsControlChar(apiKey) ||
    containsControlChar(apiSecret) ||
    !isWellFormedUtf8String(apiKey) ||
    !isWellFormedUtf8String(apiSecret)
  ) {
    throw new RangeError("Paymos credentials must not contain whitespace or control characters.");
  }

  let keyScope: PaymosKeyScope;
  let keyEnv: PaymosKeyEnvironment;
  let keySuffix: string;
  if (apiKey.startsWith("pk_live_")) {
    keyScope = "payment";
    keyEnv = "live";
    keySuffix = apiKey.slice("pk_live_".length);
  } else if (apiKey.startsWith("pk_test_")) {
    keyScope = "payment";
    keyEnv = "test";
    keySuffix = apiKey.slice("pk_test_".length);
  } else if (apiKey.startsWith("rk_live_")) {
    keyScope = "payout";
    keyEnv = "live";
    keySuffix = apiKey.slice("rk_live_".length);
  } else if (apiKey.startsWith("rk_test_")) {
    keyScope = "payout";
    keyEnv = "test";
    keySuffix = apiKey.slice("rk_test_".length);
  } else {
    throw new RangeError(
      'Paymos apiKey must start with "pk_live_", "pk_test_", "rk_live_", or "rk_test_".',
    );
  }

  let secretScope: PaymosKeyScope;
  let secretEnv: PaymosKeyEnvironment;
  let secretSuffix: string;
  if (apiSecret.startsWith("sk_live_")) {
    secretScope = "payment";
    secretEnv = "live";
    secretSuffix = apiSecret.slice("sk_live_".length);
  } else if (apiSecret.startsWith("sk_test_")) {
    secretScope = "payment";
    secretEnv = "test";
    secretSuffix = apiSecret.slice("sk_test_".length);
  } else if (apiSecret.startsWith("rs_live_")) {
    secretScope = "payout";
    secretEnv = "live";
    secretSuffix = apiSecret.slice("rs_live_".length);
  } else if (apiSecret.startsWith("rs_test_")) {
    secretScope = "payout";
    secretEnv = "test";
    secretSuffix = apiSecret.slice("rs_test_".length);
  } else {
    throw new RangeError(
      'Paymos apiSecret must start with "sk_live_", "sk_test_", "rs_live_", or "rs_test_".',
    );
  }

  if (keySuffix.length === 0 || secretSuffix.length === 0) {
    throw new RangeError("Paymos apiKey and apiSecret must have non-empty key bodies.");
  }
  if (keyScope !== secretScope) {
    throw new RangeError(
      `Paymos credential scope mismatch: ${keyScope} apiKey paired with ${secretScope} apiSecret.`,
    );
  }
  if (keyEnv !== secretEnv) {
    throw new RangeError(
      `Paymos credential environment mismatch: ${keyEnv} apiKey paired with ${secretEnv} apiSecret.`,
    );
  }

  return Object.freeze({
    apiKey,
    apiSecret,
    environment: keyEnv,
    scope: keyScope,
  });
}

/**
 * RFC 3986 percent-encoding (uppercase hex; additionally encodes `!`, `'`, `(`, `)`, `*`).
 */
export function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (ch) =>
    `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`,
  );
}

function decodeStrictPercent(raw: string): string {
  if (INVALID_PCT_ESCAPE_RE.test(raw)) {
    throw new RangeError("Query parameter contains an invalid percent-encoding sequence.");
  }
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new RangeError("Query parameter contains invalid UTF-8 percent-encoding.");
  }
}

/**
 * Canonicalizes query parameters per Paymos `contract.json`:
 * RFC 3986 encode-before-sort on keys and repeated values, with leading `?` when non-empty.
 */
export function canonicalizeQuery(query?: PaymosQueryInput): string {
  if (query === undefined || query === null || query === "") {
    return "";
  }
  const pairs: Array<[string, string]> = [];

  if (typeof query === "string") {
    const trimmed = query.startsWith("?") ? query.slice(1) : query;
    if (trimmed.length === 0) {
      return "";
    }
    if (containsControlChar(trimmed) || !isWellFormedUtf8String(trimmed)) {
      throw new RangeError("Query string must not contain control characters.");
    }
    for (const part of trimmed.split("&")) {
      if (part.length === 0) continue;
      const eq = part.indexOf("=");
      const rawKey = eq === -1 ? part : part.slice(0, eq);
      const rawVal = eq === -1 ? "" : part.slice(eq + 1);
      const decKey = decodeStrictPercent(rawKey);
      const decVal = decodeStrictPercent(rawVal);
      pairs.push([encodeRfc3986(decKey), encodeRfc3986(decVal)]);
    }
  } else if (query instanceof URLSearchParams) {
    for (const [k, v] of query.entries()) {
      if (containsControlChar(k) || containsControlChar(v)) {
        throw new RangeError("Query parameters must not contain control characters.");
      }
      pairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
    }
  } else if (Array.isArray(query)) {
    for (const entry of query) {
      const [k, v] = entry;
      const vs = String(v);
      if (containsControlChar(k) || containsControlChar(vs)) {
        throw new RangeError("Query parameters must not contain control characters.");
      }
      pairs.push([encodeRfc3986(k), encodeRfc3986(vs)]);
    }
  } else if (typeof query === "object") {
    for (const [k, rawVal] of Object.entries(query)) {
      if (rawVal === undefined || rawVal === null) continue;
      if (containsControlChar(k)) {
        throw new RangeError("Query parameter key must not contain control characters.");
      }
      if (Array.isArray(rawVal)) {
        for (const item of rawVal) {
          if (item === undefined || item === null) continue;
          const vs = String(item);
          if (containsControlChar(vs)) {
            throw new RangeError("Query parameter value must not contain control characters.");
          }
          pairs.push([encodeRfc3986(k), encodeRfc3986(vs)]);
        }
      } else {
        const vs = String(rawVal);
        if (containsControlChar(vs)) {
          throw new RangeError("Query parameter value must not contain control characters.");
        }
        pairs.push([encodeRfc3986(k), encodeRfc3986(vs)]);
      }
    }
  } else {
    throw new TypeError("Unsupported query parameter container.");
  }

  if (pairs.length === 0) {
    return "";
  }

  pairs.sort((a, b) => {
    if (a[0] < b[0]) return -1;
    if (a[0] > b[0]) return 1;
    if (a[1] < b[1]) return -1;
    if (a[1] > b[1]) return 1;
    return 0;
  });

  return `?${pairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

export interface ValidateApiPathOptions {
  readonly scope?: PaymosKeyScope | undefined;
  readonly environment?: PaymosKeyEnvironment | undefined;
  readonly allowUnsignedTimePath?: boolean | undefined;
  readonly query?: PaymosQueryInput | undefined;
}

function matchesPrefixPath(pathname: string, prefix: string): boolean {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

/**
 * Strictly validates a Paymos Merchant API v1 path (and optional inline/separate query):
 * - Must begin with `/v1/`
 * - Rejects whitespace, control chars, fragments `#`, backslashes `\`, `//`, `.` / `..` traversal
 *   (raw or percent-encoded), and **matrix parameters `;` / `%3B` / `%3b`**
 * - Rejects `/v1/time` when signing (public unsigned endpoint)
 * - Enforces key scope (`payment` vs `payout`) and sandbox (`test` only) boundaries when supplied
 */
export function validateApiPath(
  rawPath: unknown,
  options: ValidateApiPathOptions = {},
): ValidatedApiPath {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    throw new RangeError("API path must be a non-empty string starting with /v1/.");
  }
  if (
    WHITESPACE_RE.test(rawPath) ||
    containsControlChar(rawPath) ||
    !isWellFormedUtf8String(rawPath)
  ) {
    throw new RangeError("API path must not contain whitespace or control characters.");
  }
  if (rawPath.includes("#") || rawPath.includes("\\")) {
    throw new RangeError("API path must not contain fragments (#) or backslashes (\\).");
  }

  const qIdx = rawPath.indexOf("?");
  const pathname = qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);
  const inlineQuery = qIdx === -1 ? "" : rawPath.slice(qIdx + 1);

  if (!pathname.startsWith("/v1/")) {
    throw new RangeError(`API path "${pathname}" must start with "/v1/".`);
  }
  if (pathname.includes("//")) {
    throw new RangeError("API path must not contain empty path segments (//).");
  }
  // Reject matrix parameters (`;` or `%3B`) and encoded traversal/null bytes in path segment
  if (pathname.includes(";") || ENCODED_TRAVERSAL_OR_MATRIX_RE.test(pathname)) {
    throw new RangeError(
      "API path must not contain matrix parameters (; / %3B) or encoded path traversal sequences.",
    );
  }
  if (INVALID_PCT_ESCAPE_RE.test(pathname)) {
    throw new RangeError("API path contains malformed percent-encoding.");
  }
  const segments = pathname.split("/");
  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i]!;
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new RangeError("API path must not contain empty or dot traversal segments.");
    }
  }

  const isTimePath = matchesPrefixPath(pathname, PAYMOS_TIME_PATH);
  if (isTimePath && !options.allowUnsignedTimePath) {
    throw new RangeError(
      "GET /v1/time is an unsigned public endpoint and must not be signed with HMAC credentials.",
    );
  }

  if (options.environment === "live" && matchesPrefixPath(pathname, "/v1/sandbox")) {
    throw new RangeError(
      "Sandbox simulation endpoints (/v1/sandbox/*) require test credentials (pk_test_ / rk_test_).",
    );
  }

  if (options.scope) {
    const isPaymentOnly = PAYMENT_ONLY_PREFIXES.some((p) => matchesPrefixPath(pathname, p));
    const isPayoutOnly = PAYOUT_ONLY_PREFIXES.some((p) => matchesPrefixPath(pathname, p));
    if (isPaymentOnly && options.scope !== "payment") {
      throw new RangeError(
        `Endpoint "${pathname}" requires a Payment key (pk_*), not a Payout key (rk_*).`,
      );
    }
    if (isPayoutOnly && options.scope !== "payout") {
      throw new RangeError(
        `Endpoint "${pathname}" requires a Payout key (rk_*), not a Payment key (pk_*).`,
      );
    }
  }

  // Combine inline query and explicit query input if both are supplied
  let mergedQueryInput: PaymosQueryInput | undefined;
  if (inlineQuery.length > 0 && options.query !== undefined) {
    const extraCanonical = canonicalizeQuery(options.query);
    const extraRaw = extraCanonical.startsWith("?") ? extraCanonical.slice(1) : extraCanonical;
    mergedQueryInput = extraRaw.length > 0 ? `${inlineQuery}&${extraRaw}` : inlineQuery;
  } else if (inlineQuery.length > 0) {
    mergedQueryInput = inlineQuery;
  } else {
    mergedQueryInput = options.query;
  }

  const canonicalQuery = canonicalizeQuery(mergedQueryInput);
  return Object.freeze({
    pathname,
    rawQuery: inlineQuery,
    canonicalQuery,
    pathWithQuery: `${pathname}${canonicalQuery}`,
  });
}

export function assertSafeApiPath(
  rawPath: unknown,
  options: ValidateApiPathOptions = {},
): ValidatedApiPath {
  return validateApiPath(rawPath, options);
}

function normalizeUnixTimestamp(ts?: number | string): string {
  if (ts === undefined) {
    return String(Math.floor(Date.now() / 1000));
  }
  const str = typeof ts === "number" ? (Number.isSafeInteger(ts) ? String(ts) : "") : ts.trim();
  if (!TIMESTAMP_RE.test(str)) {
    throw new RangeError("Request timestamp must be a positive Unix seconds integer.");
  }
  const num = Number(str);
  if (num < MIN_UNIX_TIMESTAMP_SECONDS || num > MAX_UNIX_TIMESTAMP_SECONDS) {
    throw new RangeError("Request timestamp is outside the valid Unix seconds range.");
  }
  return str;
}

function normalizeUserAgent(ua?: string): string {
  const value = ua ?? PAYMOS_USER_AGENT;
  if (
    typeof value !== "string" ||
    !value.startsWith("paymos-") ||
    value.length > 128 ||
    containsControlChar(value)
  ) {
    throw new RangeError('User-Agent must start with "paymos-" and contain no control characters.');
  }
  return value;
}

/**
 * Computes canonical Paymos Merchant API v1 HMAC-SHA256 request signature headers.
 */
export function signPaymosRequest(input: SignPaymosRequestInput): SignedPaymosRequest {
  const creds = validatePaymosCredentials(input.apiKey, input.apiSecret);
  const method = typeof input.method === "string" ? input.method.trim().toUpperCase() : "";
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new RangeError(`Unsupported HTTP method "${String(input.method)}".`);
  }

  const validatedPath = validateApiPath(input.path, {
    scope: creds.scope,
    environment: creds.environment,
    query: input.query,
  });

  const timestamp = normalizeUnixTimestamp(input.timestamp);
  const userAgent = normalizeUserAgent(input.userAgent);

  let bodyBytes: Buffer;
  if (input.body === undefined || input.body === null || input.body === "") {
    bodyBytes = Buffer.alloc(0);
  } else if (typeof input.body === "string") {
    bodyBytes = Buffer.from(input.body, "utf8");
  } else if (Buffer.isBuffer(input.body)) {
    bodyBytes = input.body;
  } else if (input.body instanceof Uint8Array) {
    bodyBytes = Buffer.from(input.body.buffer, input.body.byteOffset, input.body.byteLength);
  } else {
    throw new TypeError("Request body must be a string, Buffer, Uint8Array, or undefined.");
  }

  // Exact contract rule: empty body hash is "" (NEVER sha256("") = e3b0c442...)
  const bodyHash =
    bodyBytes.byteLength === 0
      ? ""
      : createHash("sha256").update(bodyBytes).digest("hex");

  const canonical = `${timestamp}\n${method}\n${validatedPath.pathname}\n${validatedPath.canonicalQuery}\n${bodyHash}`;
  const signature = createHmac("sha256", creds.apiSecret).update(canonical, "utf8").digest("base64");
  const authorization = `${PAYMOS_AUTH_SCHEME} ${creds.apiKey}:${signature}`;

  const headers: Record<string, string> = {
    Authorization: authorization,
    [PAYMOS_REQUEST_TIMESTAMP_HEADER]: timestamp,
    "User-Agent": userAgent,
    Accept: "application/json",
  };
  if (bodyBytes.byteLength > 0) {
    headers["Content-Type"] = "application/json; charset=utf-8";
  }

  return Object.freeze({
    timestamp,
    method,
    path: validatedPath.pathname,
    query: validatedPath.canonicalQuery,
    pathWithQuery: validatedPath.pathWithQuery,
    bodyHash,
    canonical,
    signature,
    authorization,
    headers: Object.freeze(headers),
  });
}

export interface PaymosMerchantSignerOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly userAgent?: string | undefined;
  readonly now?: (() => number) | undefined;
}

/**
 * Server-side Paymos Merchant API HMAC-SHA256 signer with encapsulated secret storage
 * and secret-free string/JSON serialization.
 */
export class PaymosMerchantSigner {
  readonly #apiKey: string;
  readonly #apiSecret: string;
  readonly #environment: PaymosKeyEnvironment;
  readonly #scope: PaymosKeyScope;
  readonly #userAgent: string;
  readonly #now: () => number;

  constructor(options: PaymosMerchantSignerOptions) {
    const creds = validatePaymosCredentials(options.apiKey, options.apiSecret);
    this.#apiKey = creds.apiKey;
    this.#apiSecret = creds.apiSecret;
    this.#environment = creds.environment;
    this.#scope = creds.scope;
    this.#userAgent = normalizeUserAgent(options.userAgent);
    this.#now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  get environment(): PaymosKeyEnvironment {
    return this.#environment;
  }

  get scope(): PaymosKeyScope {
    return this.#scope;
  }

  get isTest(): boolean {
    return this.#environment === "test";
  }

  get keyPrefix(): string {
    return this.#apiKey.slice(0, 8);
  }

  validatePath(path: string, query?: PaymosQueryInput): ValidatedApiPath {
    return validateApiPath(path, {
      scope: this.#scope,
      environment: this.#environment,
      query,
    });
  }

  sign(request: {
    readonly method: string;
    readonly path: string;
    readonly query?: PaymosQueryInput | undefined;
    readonly body?: string | Uint8Array | Buffer | null | undefined;
    readonly timestamp?: number | string | undefined;
  }): SignedPaymosRequest {
    return signPaymosRequest({
      apiKey: this.#apiKey,
      apiSecret: this.#apiSecret,
      method: request.method,
      path: request.path,
      query: request.query,
      body: request.body,
      timestamp: request.timestamp ?? this.#now(),
      userAgent: this.#userAgent,
    });
  }

  toString(): string {
    return `PaymosMerchantSigner(${this.#scope}/${this.#environment}, key=${this.keyPrefix}***)`;
  }

  toJSON(): Record<string, string> {
    return {
      type: "PaymosMerchantSigner",
      scope: this.#scope,
      environment: this.#environment,
      keyPrefix: `${this.keyPrefix}***`,
    };
  }
}
