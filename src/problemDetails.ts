/**
 * Strict RFC 8259 JSON parser, RFC 9457 `application/problem+json` helpers,
 * Paymos domain error classes, and React Hook Form v7 `setError` mapper
 * (`applyPaymosProblemToForm`).
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero Buffer/process).
 */

import {
  getHttpErrorCategory,
  MAX_PAYLOAD_BYTES,
  PAYMOS_PROBLEM_TYPE_BASE,
  type PaymosHttpErrorCategory,
} from "./catalog.js";
import {
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  PaymosRedactor,
} from "./redactor.js";
import type { RhfSetError } from "./types.js";

// ---------------------------------------------------------------------------
// Hardened HTTP JSON / Problem Details headers
// ---------------------------------------------------------------------------

export const PROBLEM_JSON_CONTENT_TYPE = "application/problem+json; charset=utf-8" as const;
export const HARDENED_JSON_CONTENT_TYPE = "application/json; charset=utf-8" as const;

export const PROBLEM_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "content-type": PROBLEM_JSON_CONTENT_TYPE,
  "cache-control": "no-store",
  pragma: "no-cache",
  "x-content-type-options": "nosniff",
  vary: "Accept, Authorization, X-Webhook-Signature",
});

export const HARDENED_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "content-type": HARDENED_JSON_CONTENT_TYPE,
  "cache-control": "no-store",
  pragma: "no-cache",
  "x-content-type-options": "nosniff",
});

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const PROTECTED_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  "content-type",
  "cache-control",
  "pragma",
  "x-content-type-options",
  "vary",
  "allow",
  "content-length",
  "transfer-encoding",
]);

const SAFE_PROBLEM_CODE_RE = /^[a-z][a-z0-9_.-]{0,63}$/;
const SAFE_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/;
const SAFE_FIELD_SEGMENT_RE = /^[A-Za-z0-9_-]{1,64}$/;

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON parser (no duplicate keys, no proto pollution, bounded depth)
// ---------------------------------------------------------------------------

export interface StrictJsonParseOptions {
  readonly maxDepth?: number;
  readonly maxBytes?: number;
  readonly maxKeysPerObject?: number;
}

const DEFAULT_MAX_JSON_DEPTH = 32;
const DEFAULT_MAX_KEYS_PER_OBJECT = 512;

export function parseStrictJsonValue(
  input: string | Uint8Array,
  options: StrictJsonParseOptions = {},
): unknown {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_JSON_DEPTH;
  const maxBytes = options.maxBytes ?? MAX_PAYLOAD_BYTES;
  const maxKeysPerObject = options.maxKeysPerObject ?? DEFAULT_MAX_KEYS_PER_OBJECT;

  let text: string;
  if (typeof input === "string") {
    if (input.length * 3 > maxBytes && new TextEncoder().encode(input).byteLength > maxBytes) {
      throw new RangeError(`JSON payload exceeds maximum size of ${maxBytes} bytes.`);
    }
    text = input;
  } else if (input instanceof Uint8Array) {
    if (input.byteLength > maxBytes) {
      throw new RangeError(`JSON payload exceeds maximum size of ${maxBytes} bytes.`);
    }
    if (input.byteLength >= 3 && input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf) {
      throw new SyntaxError("JSON payload must not start with a UTF-8 BOM.");
    }
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(input);
    } catch {
      throw new SyntaxError("JSON payload is not valid UTF-8.");
    }
  } else {
    throw new TypeError("JSON payload must be a string or Uint8Array.");
  }

  if (text.length === 0) {
    throw new SyntaxError("JSON payload must not be empty.");
  }
  if (text.charCodeAt(0) === 0xfeff) {
    throw new SyntaxError("JSON payload must not start with a UTF-8 BOM.");
  }
  if (!isWellFormedUtf8String(text)) {
    throw new SyntaxError("JSON payload contains invalid UTF-16 surrogates.");
  }

  let pos = 0;
  const len = text.length;

  function skipWhitespace(): void {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseHex4(): number {
    if (pos + 4 > len) {
      throw new SyntaxError("Incomplete Unicode escape in JSON string.");
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const c = text.charCodeAt(pos + i);
      val <<= 4;
      if (c >= 0x30 && c <= 0x39) val |= c - 0x30;
      else if (c >= 0x41 && c <= 0x46) val |= c - 0x41 + 10;
      else if (c >= 0x61 && c <= 0x66) val |= c - 0x61 + 10;
      else throw new SyntaxError("Invalid hex digit in JSON Unicode escape.");
    }
    pos += 4;
    return val;
  }

  function parseString(): string {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new SyntaxError("Expected opening quote for JSON string.");
    }
    pos++;
    let out = "";
    let chunkStart = pos;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        out += text.slice(chunkStart, pos);
        pos++;
        return out;
      }
      if (c < 0x20) {
        throw new SyntaxError("Unescaped control character in JSON string.");
      }
      if (c === 0x5c) {
        out += text.slice(chunkStart, pos);
        pos++;
        if (pos >= len) {
          throw new SyntaxError("Unterminated escape sequence in JSON string.");
        }
        const esc = text.charCodeAt(pos++);
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const hi = parseHex4();
            if (hi >= 0xd800 && hi <= 0xdbff) {
              if (
                pos + 2 > len ||
                text.charCodeAt(pos) !== 0x5c ||
                text.charCodeAt(pos + 1) !== 0x75
              ) {
                throw new SyntaxError("Unpaired high surrogate escape in JSON string.");
              }
              pos += 2;
              const lo = parseHex4();
              if (lo < 0xdc00 || lo > 0xdfff) {
                throw new SyntaxError("Invalid low surrogate escape in JSON string.");
              }
              out += String.fromCharCode(hi, lo);
            } else if (hi >= 0xdc00 && hi <= 0xdfff) {
              throw new SyntaxError("Unpaired low surrogate escape in JSON string.");
            } else {
              out += String.fromCharCode(hi);
            }
            break;
          }
          default:
            throw new SyntaxError("Invalid escape sequence in JSON string.");
        }
        chunkStart = pos;
      } else {
        pos++;
      }
    }
    throw new SyntaxError("Unterminated JSON string.");
  }

  function parseNumber(): number {
    const start = pos;
    if (text.charCodeAt(pos) === 0x2d) pos++;
    if (pos >= len) throw new SyntaxError("Invalid JSON number.");
    if (text.charCodeAt(pos) === 0x30) {
      pos++;
      if (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        throw new SyntaxError("Leading zero not permitted in JSON number.");
      }
    } else if (text.charCodeAt(pos) >= 0x31 && text.charCodeAt(pos) <= 0x39) {
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) pos++;
    } else {
      throw new SyntaxError("Invalid JSON number.");
    }
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      pos++;
      const fracStart = pos;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) pos++;
      if (pos === fracStart) throw new SyntaxError("Invalid fractional JSON number.");
    }
    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      pos++;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) pos++;
      const expStart = pos;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) pos++;
      if (pos === expStart) throw new SyntaxError("Invalid exponent in JSON number.");
    }
    const raw = text.slice(start, pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new SyntaxError("JSON number is out of finite IEEE-754 range.");
    }
    return num;
  }

  function parseValue(depth: number): unknown {
    if (depth > maxDepth) {
      throw new RangeError(`JSON nesting depth exceeds maximum of ${maxDepth}.`);
    }
    skipWhitespace();
    if (pos >= len) {
      throw new SyntaxError("Unexpected end of JSON input.");
    }
    const ch = text.charCodeAt(pos);
    if (ch === 0x7b) return parseObject(depth + 1);
    if (ch === 0x5b) return parseArray(depth + 1);
    if (ch === 0x22) return parseString();
    if (ch === 0x74 && text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (ch === 0x66 && text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (ch === 0x6e && text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    throw new SyntaxError(`Unexpected token in JSON at offset ${pos}.`);
  }

  function parseArray(depth: number): unknown[] {
    pos++; // skip '['
    const arr: unknown[] = [];
    skipWhitespace();
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue(depth));
      skipWhitespace();
      if (pos >= len) throw new SyntaxError("Unterminated JSON array.");
      const c = text.charCodeAt(pos);
      if (c === 0x5d) {
        pos++;
        return arr;
      }
      if (c !== 0x2c) throw new SyntaxError("Expected ',' or ']' in JSON array.");
      pos++;
    }
  }

  function parseObject(depth: number): Record<string, unknown> {
    pos++; // skip '{'
    const obj: Record<string, unknown> = {};
    const seen = new Set<string>();
    skipWhitespace();
    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos++;
      return obj;
    }
    while (true) {
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new SyntaxError("Expected string key in JSON object.");
      }
      const key = parseString();
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new SyntaxError(`Forbidden prototype-polluting JSON key "${key}".`);
      }
      if (seen.has(key)) {
        throw new SyntaxError(`Duplicate JSON object key "${key}".`);
      }
      seen.add(key);
      if (seen.size > maxKeysPerObject) {
        throw new RangeError(`JSON object exceeds maximum key count of ${maxKeysPerObject}.`);
      }
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new SyntaxError("Expected ':' after JSON object key.");
      }
      pos++;
      const value = parseValue(depth);
      Object.defineProperty(obj, key, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      skipWhitespace();
      if (pos >= len) throw new SyntaxError("Unterminated JSON object.");
      const c = text.charCodeAt(pos);
      if (c === 0x7d) {
        pos++;
        return obj;
      }
      if (c !== 0x2c) throw new SyntaxError("Expected ',' or '}' in JSON object.");
      pos++;
    }
  }

  const parsed = parseValue(0);
  skipWhitespace();
  if (pos !== len) {
    throw new SyntaxError("Unexpected trailing tokens after JSON value.");
  }
  return parsed;
}

export function parseStrictJsonObject(
  input: string | Uint8Array,
  options: StrictJsonParseOptions = {},
): Record<string, unknown> {
  const value = parseStrictJsonValue(input, options);
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new SyntaxError("Expected a top-level JSON object.");
  }
  return value as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// RFC 9457 Problem Details models & utilities
// ---------------------------------------------------------------------------

export interface PaymosProblemFieldError {
  readonly field: string;
  readonly message: string;
  readonly code?: string;
}

export interface PaymosProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail?: string;
  readonly instance?: string;
  readonly code?: string;
  readonly field?: string;
  readonly errors?: readonly PaymosProblemFieldError[];
  readonly retry_after?: number;
}

export interface PaymosHttpJsonResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly problem?: PaymosProblemDetails;
}

export function isSafeProblemCode(code: unknown): code is string {
  return typeof code === "string" && SAFE_PROBLEM_CODE_RE.test(code);
}

export function validateProblemTypeUri(typeUri: unknown): string {
  if (typeof typeUri !== "string" || typeUri.length === 0) {
    return `${PAYMOS_PROBLEM_TYPE_BASE}internal_error`;
  }
  if (containsControlChar(typeUri) || containsLoneSurrogate(typeUri)) {
    return `${PAYMOS_PROBLEM_TYPE_BASE}internal_error`;
  }
  if (typeUri === "about:blank") {
    return typeUri;
  }
  if (typeUri.startsWith(PAYMOS_PROBLEM_TYPE_BASE)) {
    const fragment = typeUri.slice(PAYMOS_PROBLEM_TYPE_BASE.length);
    if (SAFE_PROBLEM_CODE_RE.test(fragment)) {
      return typeUri;
    }
  }
  try {
    const parsed = new URL(typeUri);
    if (
      parsed.protocol === "https:" &&
      parsed.hostname === "paymos.io" &&
      parsed.port === "" &&
      parsed.username === "" &&
      parsed.password === "" &&
      parsed.search === "" &&
      !typeUri.includes("?")
    ) {
      if (parsed.hash === "") {
        return typeUri;
      }
      const frag = parsed.hash.slice(1);
      if (SAFE_PROBLEM_CODE_RE.test(frag)) {
        return typeUri;
      }
    }
  } catch {
    // fall through
  }
  return `${PAYMOS_PROBLEM_TYPE_BASE}internal_error`;
}

export function mergeProtectedHttpHeaders(
  baseHeaders: Readonly<Record<string, string>>,
  extraHeaders?: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  const merged: Record<string, string> = {};
  for (const [key, value] of Object.entries(baseHeaders)) {
    merged[key.toLowerCase()] = value;
  }
  if (extraHeaders) {
    for (const [rawKey, rawValue] of Object.entries(extraHeaders)) {
      const lower = rawKey.toLowerCase();
      if (
        !SAFE_HEADER_NAME_RE.test(rawKey) ||
        PROTECTED_RESPONSE_HEADERS.has(lower) ||
        typeof rawValue !== "string" ||
        containsControlChar(rawValue)
      ) {
        continue;
      }
      merged[lower] = rawValue;
    }
  }
  return Object.freeze(merged);
}

export function parseRetryAfterSeconds(headerValue: string | null | undefined): number | undefined {
  if (typeof headerValue !== "string") {
    return undefined;
  }
  const trimmed = headerValue.trim();
  if (/^[0-9]{1,6}$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) ? seconds : undefined;
  }
  const parsedMs = Date.parse(trimmed);
  if (Number.isFinite(parsedMs)) {
    const delta = Math.ceil((parsedMs - Date.now()) / 1000);
    return delta > 0 ? delta : 0;
  }
  return undefined;
}

export interface CreateProblemDetailsInput {
  readonly status: number;
  readonly title: string;
  readonly code?: string;
  readonly type?: string;
  readonly detail?: string;
  readonly instance?: string;
  readonly field?: string;
  readonly errors?: readonly PaymosProblemFieldError[];
  readonly retryAfterSeconds?: number;
}

export function createProblemDetails(input: CreateProblemDetailsInput): PaymosProblemDetails {
  const status =
    Number.isInteger(input.status) && input.status >= 400 && input.status <= 599
      ? input.status
      : 500;
  const safeCode = isSafeProblemCode(input.code) ? input.code : undefined;
  const type = input.type
    ? validateProblemTypeUri(input.type)
    : safeCode
      ? `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`
      : `${PAYMOS_PROBLEM_TYPE_BASE}internal_error`;
  const title = PaymosRedactor.redactText(input.title || "Request failed");
  const detail =
    typeof input.detail === "string" && input.detail.length > 0
      ? PaymosRedactor.redactText(input.detail)
      : undefined;
  const instance =
    typeof input.instance === "string" &&
    input.instance.length > 0 &&
    !containsControlChar(input.instance)
      ? PaymosRedactor.redactText(input.instance)
      : undefined;
  const field =
    typeof input.field === "string" &&
    input.field.length > 0 &&
    !containsControlChar(input.field)
      ? PaymosRedactor.redactText(input.field)
      : undefined;

  let sanitizedItems: PaymosProblemFieldError[] | undefined;
  if (Array.isArray(input.errors) && input.errors.length > 0) {
    sanitizedItems = [];
    for (const entry of input.errors) {
      if (
        entry &&
        typeof entry.field === "string" &&
        entry.field.length > 0 &&
        typeof entry.message === "string" &&
        entry.message.length > 0
      ) {
        const cleanItem: PaymosProblemFieldError = {
          field: PaymosRedactor.redactText(entry.field),
          message: PaymosRedactor.redactText(entry.message),
          ...(isSafeProblemCode(entry.code) ? { code: entry.code } : {}),
        };
        sanitizedItems.push(Object.freeze(cleanItem));
      }
    }
    if (sanitizedItems.length === 0) {
      sanitizedItems = undefined;
    }
  }

  const problem: PaymosProblemDetails = {
    type,
    title,
    status,
    ...(detail !== undefined ? { detail } : {}),
    ...(instance !== undefined ? { instance } : {}),
    ...(safeCode !== undefined ? { code: safeCode } : {}),
    ...(field !== undefined ? { field } : {}),
    ...(sanitizedItems !== undefined ? { errors: Object.freeze(sanitizedItems) } : {}),
    ...(typeof input.retryAfterSeconds === "number" &&
    Number.isFinite(input.retryAfterSeconds) &&
    input.retryAfterSeconds >= 0
      ? { retry_after: Math.trunc(input.retryAfterSeconds) }
      : {}),
  };
  return Object.freeze(problem);
}

export function buildProblemDetailsHttpResponse(
  input: CreateProblemDetailsInput,
  extraHeaders?: Readonly<Record<string, string>>,
): PaymosHttpJsonResponse {
  const problem = createProblemDetails(input);
  const base: Record<string, string> = { ...PROBLEM_JSON_HEADERS };
  if (problem.status === 405) {
    base["allow"] = "POST";
  }
  if (typeof problem.retry_after === "number") {
    base["retry-after"] = String(problem.retry_after);
  }
  const headers = mergeProtectedHttpHeaders(base, extraHeaders);
  return Object.freeze({
    status: problem.status,
    headers,
    body: JSON.stringify(problem),
    problem,
  });
}

/**
 * Parses an RFC 9457 `application/problem+json` response body (string, Uint8Array, or object)
 * into a scrubbed {@link PaymosProblemDetails} structure, supporting both flat (`field` + `detail`)
 * and multi-field (`errors: [{ field, message }]`) Paymos Problem Details payloads.
 */
export function parseProblemDetails(
  input: unknown,
  fallbackStatus = 400,
): PaymosProblemDetails | null {
  let raw: Record<string, unknown>;
  if (typeof input === "string" || input instanceof Uint8Array) {
    try {
      raw = parseStrictJsonObject(input);
    } catch {
      return null;
    }
  } else if (input !== null && typeof input === "object" && !Array.isArray(input)) {
    raw = input as Record<string, unknown>;
  } else {
    return null;
  }

  const rawStatus = typeof raw.status === "number" && Number.isInteger(raw.status)
    ? raw.status
    : fallbackStatus;
  const status = rawStatus >= 400 && rawStatus <= 599 ? rawStatus : 400;

  const rawType = typeof raw.type === "string" ? raw.type : undefined;
  const rawTitle = typeof raw.title === "string" && raw.title.trim().length > 0
    ? raw.title.trim()
    : undefined;
  const rawDetail = typeof raw.detail === "string" && raw.detail.trim().length > 0
    ? raw.detail.trim()
    : undefined;
  const rawCode = isSafeProblemCode(raw.code)
    ? raw.code
    : rawType && rawType.startsWith(PAYMOS_PROBLEM_TYPE_BASE)
      ? rawType.slice(PAYMOS_PROBLEM_TYPE_BASE.length)
      : undefined;
  const rawField = typeof raw.field === "string" && raw.field.trim().length > 0
    ? raw.field.trim()
    : undefined;
  const rawInstance = typeof raw.instance === "string" && raw.instance.trim().length > 0
    ? raw.instance.trim()
    : undefined;

  const parsedFieldItems: PaymosProblemFieldError[] = [];
  const rawFieldList = raw.errors;
  if (Array.isArray(rawFieldList)) {
    for (const item of rawFieldList) {
      if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      const fName = typeof rec.field === "string" ? rec.field.trim() : "";
      const fMsg = typeof rec.message === "string" ? rec.message.trim() : "";
      const fCode = isSafeProblemCode(rec.code) ? rec.code : undefined;
      if (fName.length > 0 && fMsg.length > 0) {
        parsedFieldItems.push(
          Object.freeze({
            field: fName,
            message: PaymosRedactor.redactText(fMsg),
            ...(fCode ? { code: fCode } : {}),
          }),
        );
      }
    }
  } else if (
    rawFieldList !== null &&
    typeof rawFieldList === "object" &&
    !Array.isArray(rawFieldList)
  ) {
    // Also gracefully normalize ASP.NET ValidationProblemDetails map (`{ field: [msg, ...] }`)
    for (const [key, val] of Object.entries(rawFieldList as Record<string, unknown>)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      if (typeof val === "string" && val.trim().length > 0) {
        parsedFieldItems.push(
          Object.freeze({ field: key, message: PaymosRedactor.redactText(val.trim()) }),
        );
      } else if (Array.isArray(val)) {
        for (const msg of val) {
          if (typeof msg === "string" && msg.trim().length > 0) {
            parsedFieldItems.push(
              Object.freeze({ field: key, message: PaymosRedactor.redactText(msg.trim()) }),
            );
            break;
          }
        }
      }
    }
  }

  if (
    !rawType &&
    !rawTitle &&
    !rawDetail &&
    !rawCode &&
    !rawField &&
    parsedFieldItems.length === 0
  ) {
    return null;
  }

  const retryAfter =
    typeof raw.retry_after === "number" && Number.isFinite(raw.retry_after) && raw.retry_after >= 0
      ? Math.trunc(raw.retry_after)
      : undefined;

  return createProblemDetails({
    status,
    title: rawTitle ?? "Paymos request failed",
    ...(isSafeProblemCode(rawCode) ? { code: rawCode } : {}),
    ...(rawType !== undefined ? { type: rawType } : {}),
    ...(rawDetail !== undefined ? { detail: rawDetail } : {}),
    ...(rawInstance !== undefined ? { instance: rawInstance } : {}),
    ...(rawField !== undefined ? { field: rawField } : {}),
    ...(parsedFieldItems.length > 0 ? { errors: parsedFieldItems } : {}),
    ...(retryAfter !== undefined ? { retryAfterSeconds: retryAfter } : {}),
  });
}

// ---------------------------------------------------------------------------
// Paymos Domain Error Classes
// ---------------------------------------------------------------------------

export class PaymosHttpError extends Error {
  readonly status: number;
  readonly problem: PaymosProblemDetails;
  readonly code: string | undefined;
  readonly category: PaymosHttpErrorCategory | undefined;
  readonly retryAfterSeconds: number | undefined;
  readonly requestId: string | undefined;

  constructor(
    status: number,
    problem: PaymosProblemDetails,
    options: { readonly retryAfterSeconds?: number | undefined; readonly requestId?: string | undefined } = {},
  ) {
    const summary = PaymosRedactor.redactText(
      problem.detail ?? problem.title ?? `Paymos HTTP ${status}`,
    );
    super(summary);
    this.name = "PaymosHttpError";
    this.status = status;
    this.problem = problem;
    this.code = problem.code;
    this.category = getHttpErrorCategory(status);
    this.retryAfterSeconds = options.retryAfterSeconds ?? problem.retry_after;
    this.requestId = options.requestId;
  }
}

export class PaymosBrowserCredentialError extends Error {
  readonly code = "browser_credential_forbidden" as const;

  constructor(message: string) {
    super(PaymosRedactor.redactText(message));
    this.name = "PaymosBrowserCredentialError";
  }
}

export class PaymosPartitionConflictError extends Error {
  readonly code = "environment_partition_conflict" as const;

  constructor(message: string) {
    super(PaymosRedactor.redactText(message));
    this.name = "PaymosPartitionConflictError";
  }
}

export class PaymosStateError extends Error {
  readonly code: string;

  constructor(message: string, code = "invalid_state_transition") {
    super(PaymosRedactor.redactText(message));
    this.name = "PaymosStateError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// React Hook Form v7 RFC 9457 Problem Details -> setError() Mapper
// ---------------------------------------------------------------------------

export interface ApplyPaymosProblemOptions {
  /**
   * Optional remapping from Paymos API field paths (e.g. `"destination_address"`)
   * to custom React Hook Form field names (e.g. `"walletAddress"`).
   */
  readonly fieldMap?: Readonly<Record<string, string>>;
  /**
   * Optional allowlist of accepted top-level or dot-path RHF field names.
   * When provided, field paths outside this allowlist are not passed to `setError`.
   */
  readonly allowedFields?: readonly string[];
  /**
   * Root error path passed to `setError` for form-level server messages.
   * Defaults to `"root.paymos"`.
   */
  readonly rootErrorKey?: string;
  /**
   * Controls when the root error (`root.paymos`) is set:
   * - `"always"` (default): always sets root server error when detail/title is present
   * - `"when-no-field-errors"`: only sets root error if no field errors were mapped
   * - `"never"`: only maps field errors
   */
  readonly rootErrorMode?: "always" | "when-no-field-errors" | "never";
  /**
   * Focus the first mapped field error via RHF `{ shouldFocus: true }`. Defaults to `true`.
   */
  readonly shouldFocusFirstField?: boolean;
  /**
   * Optional fallback message when the problem carries neither `detail` nor `title`.
   */
  readonly fallbackMessage?: string;
}

export interface ApplyPaymosProblemResult {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly mappedFields: readonly string[];
  readonly droppedFields: readonly string[];
  readonly rootErrorSet: boolean;
  readonly rootErrorKey: string;
}

/**
 * Normalizes a Paymos field path (such as `products[0].title` or `amount`) into a safe
 * React Hook Form v7 dot-path (`products.0.title`, `amount`), strictly rejecting any
 * prototype-polluting segment (`__proto__`, `constructor`, `prototype`), control chars,
 * or malformed syntax.
 */
export function normalizeSafeRhfFieldPath(rawPath: unknown): string | null {
  if (typeof rawPath !== "string") {
    return null;
  }
  const trimmed = rawPath.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 128 ||
    containsControlChar(trimmed) ||
    containsLoneSurrogate(trimmed)
  ) {
    return null;
  }
  // Convert bracket array indices `products[0].title` -> `products.0.title`
  const bracketNormalized = trimmed.replace(/\[([0-9]{1,4})\]/g, ".$1");
  if (bracketNormalized.includes("[") || bracketNormalized.includes("]")) {
    return null;
  }
  const segments = bracketNormalized.split(".");
  if (segments.length === 0 || segments.length > 8) {
    return null;
  }
  for (const segment of segments) {
    if (
      segment.length === 0 ||
      FORBIDDEN_OBJECT_KEYS.has(segment) ||
      !SAFE_FIELD_SEGMENT_RE.test(segment)
    ) {
      return null;
    }
  }
  return segments.join(".");
}

function isAllowedByList(normalizedPath: string, allowlist: readonly string[]): boolean {
  for (const allowed of allowlist) {
    if (normalizedPath === allowed) {
      return true;
    }
    // Allow array child paths when parent array name is allowlisted (e.g. "products" -> "products.0.title")
    if (normalizedPath.startsWith(`${allowed}.`)) {
      return true;
    }
  }
  return false;
}

/**
 * Maps a Paymos RFC 9457 Problem Details payload (from `PaymosHttpError`, parsed JSON object,
 * or raw JSON string) directly onto React Hook Form v7 via `setError(...)`:
 * - Maps BOTH flat (`field` + `detail`) and multi-field (`errors: [...]`) Paymos vectors
 * - Normalizes `products[0].title` -> `products.0.title` for `useFieldArray`
 * - Scrubs all error strings through `PaymosRedactor` so secrets never leak to UI
 * - Guards against prototype pollution (`__proto__`, `constructor`, `prototype`)
 * - Sets form-level server error on `root.paymos` (configurable via `rootErrorKey` / `rootErrorMode`)
 */
export function applyPaymosProblemToForm(
  problemInput: PaymosProblemDetails | PaymosHttpError | Record<string, unknown> | string | unknown,
  setError: RhfSetError<any>,
  options: ApplyPaymosProblemOptions = {},
): ApplyPaymosProblemResult {
  if (typeof setError !== "function") {
    throw new TypeError("applyPaymosProblemToForm requires a React Hook Form setError function.");
  }

  const rootErrorKey = normalizeSafeRhfFieldPath(options.rootErrorKey ?? "root.paymos") ?? "root.paymos";
  const rootErrorMode = options.rootErrorMode ?? "always";
  const shouldFocusFirstField = options.shouldFocusFirstField ?? true;
  const fallbackMessage = PaymosRedactor.redactText(
    options.fallbackMessage ?? "Payment request could not be processed. Please review the form.",
  );

  let problem: PaymosProblemDetails | null = null;
  if (problemInput instanceof PaymosHttpError) {
    problem = problemInput.problem;
  } else {
    problem = parseProblemDetails(problemInput);
  }

  if (!problem) {
    const genericMsg =
      problemInput instanceof Error && problemInput.message.trim().length > 0
        ? PaymosRedactor.redactText(problemInput.message.trim())
        : fallbackMessage;
    let rootSet = false;
    if (rootErrorMode !== "never") {
      setError(rootErrorKey, { type: "server", message: genericMsg });
      rootSet = true;
    }
    return Object.freeze({
      status: 500,
      code: "server_error",
      title: "Request failed",
      detail: genericMsg,
      mappedFields: Object.freeze([]),
      droppedFields: Object.freeze([]),
      rootErrorSet: rootSet,
      rootErrorKey,
    });
  }

  const code = problem.code ?? `http_${problem.status}`;
  const safeTitle = PaymosRedactor.redactText(problem.title);
  const safeDetail = PaymosRedactor.redactText(problem.detail ?? problem.title ?? fallbackMessage);

  // Collect candidate field errors from both multi-field (`errors`) and flat (`field`) forms
  const candidates: Array<{ rawField: string; message: string; type: string }> = [];
  if (Array.isArray(problem.errors) && problem.errors.length > 0) {
    for (const item of problem.errors) {
      candidates.push({
        rawField: item.field,
        message: PaymosRedactor.redactText(item.message),
        type: item.code ?? code,
      });
    }
  }
  if (typeof problem.field === "string" && problem.field.length > 0) {
    const alreadyCovered = candidates.some((c) => c.rawField === problem.field);
    if (!alreadyCovered) {
      candidates.push({
        rawField: problem.field,
        message: safeDetail,
        type: code,
      });
    }
  }

  const mappedFields: string[] = [];
  const droppedFields: string[] = [];
  const appliedSet = new Set<string>();

  for (const candidate of candidates) {
    const remapped =
      options.fieldMap &&
      Object.prototype.hasOwnProperty.call(options.fieldMap, candidate.rawField)
        ? options.fieldMap[candidate.rawField]
        : candidate.rawField;
    const safePath = normalizeSafeRhfFieldPath(remapped);
    if (!safePath) {
      droppedFields.push(PaymosRedactor.redactText(candidate.rawField));
      continue;
    }
    if (options.allowedFields && !isAllowedByList(safePath, options.allowedFields)) {
      droppedFields.push(safePath);
      continue;
    }
    if (appliedSet.has(safePath)) {
      continue;
    }
    appliedSet.add(safePath);
    const shouldFocus = shouldFocusFirstField && mappedFields.length === 0;
    if (shouldFocus) {
      setError(safePath, { type: candidate.type, message: candidate.message }, { shouldFocus: true });
    } else {
      setError(safePath, { type: candidate.type, message: candidate.message });
    }
    mappedFields.push(safePath);
  }

  let rootErrorSet = false;
  if (
    rootErrorMode === "always" ||
    (rootErrorMode === "when-no-field-errors" && mappedFields.length === 0)
  ) {
    setError(rootErrorKey, { type: code, message: safeDetail });
    rootErrorSet = true;
  }

  return Object.freeze({
    status: problem.status,
    code,
    title: safeTitle,
    detail: safeDetail,
    mappedFields: Object.freeze(mappedFields),
    droppedFields: Object.freeze(droppedFields),
    rootErrorSet,
    rootErrorKey,
  });
}
