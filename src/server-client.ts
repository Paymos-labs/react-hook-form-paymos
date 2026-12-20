/**
 * Server-only Paymos Merchant API v1 BFF client (`PaymosServerBffClient`).
 *
 * Designed to sit behind your server route handler (Next.js App Router, Express,
 * Fastify, Remix, Hono, Node `http`) receiving validated React Hook Form payloads
 * from the browser and forwarding HMAC-SHA256 signed requests to `https://api.paymos.io`.
 *
 * Security invariants:
 * - Zero API keys in browser bundles (server-only entrypoint `react-hook-form-paymos/server`)
 * - Strict host lock to `https://api.paymos.io` with DNS IP SSRF protection
 * - Direct `node:http`/`node:https` socket transport (`agent: false`) bypassing `HTTP_PROXY`/`HTTPS_PROXY`
 * - Rejects all 3xx redirects (`Authorization` never leaks to redirect targets)
 * - Streaming `<= 1 MiB` response byte cap and strict RFC 8259 JSON parsing
 * - Retries per `contract.json` (`GET/HEAD/OPTIONS` on transport/5xx/429; `POST` on 429 only)
 * - RFC 9457 `application/problem+json` response helper for BFF error forwarding
 *
 * SERVER-ONLY: uses `node:http`, `node:https`, `node:dns`, `node:net`.
 */

import { lookup as dnsLookup } from "node:dns";
import { request as httpRequest, type IncomingHttpHeaders, type RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import {
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelStatus,
  isPaymosWithdrawalStatus,
  MAX_PAYLOAD_BYTES,
  PAYMOS_API_BASE_URL,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
  validateCheckoutUrl,
  type PaymosCryptoAsset,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
  type PaymosPaymentChannelStatus,
  type PaymosWithdrawalStatus,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  createProblemDetails,
  parseProblemDetails,
  parseRetryAfterSeconds,
  parseStrictJsonObject,
  parseStrictJsonValue,
  PaymosHttpError,
  PaymosPartitionConflictError,
  type PaymosHttpJsonResponse,
} from "./problemDetails.js";
import { containsControlChar, PaymosRedactor } from "./redactor.js";
import {
  assertValidCancelReason,
  assertValidExternalId,
  assertValidExternalOrderId,
  assertValidInvoiceId,
  assertValidProjectId,
  paymosInvoiceResolver,
  paymosPaymentChannelResolver,
  paymosRefundResolver,
  paymosWithdrawalResolver,
} from "./resolver.js";
import {
  PaymosMerchantSigner,
  validateApiPath,
  type PaymosKeyEnvironment,
  type PaymosQueryInput,
} from "./signer.js";
import type {
  PaymosAssetBalance,
  PaymosCreateInvoiceFormValues,
  PaymosCreatePaymentChannelFormValues,
  PaymosCreateRefundFormValues,
  PaymosCreateWithdrawalFormValues,
  PaymosPaymentChannelDepositRecord,
  PaymosSystemTimeResult,
} from "./types.js";

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_BASE_DELAY_MS = 150;
const DEFAULT_MAX_PAGES = 100;
const MAX_UNIX_SECONDS_9999 = 253_402_300_799; // 9999-12-31T23:59:59Z
const SAFE_RESOURCE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$/;
const RFC3339_TZ_RE =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})$/;

export interface PaymosKeyPairConfig {
  readonly apiKey: string;
  readonly apiSecret: string;
}

export interface PaymosServerBffClientOptions {
  /** Single key pair (auto-routed as Payment `pk_*` or Payout `rk_*`). */
  readonly apiKey?: string;
  readonly apiSecret?: string;
  /** Explicit Payment key pair (`pk_*` / `sk_*`) for invoices, refunds, and payment channels. */
  readonly payment?: PaymosKeyPairConfig;
  /** Explicit Payout key pair (`rk_*` / `rs_*`) for withdrawals and balances. */
  readonly payout?: PaymosKeyPairConfig;
  /** Pre-constructed Payment signer. */
  readonly paymentSigner?: PaymosMerchantSigner;
  /** Pre-constructed Payout signer. */
  readonly payoutSigner?: PaymosMerchantSigner;
  /** Base URL (locked to `https://api.paymos.io` unless `allowLoopbackHttpForTesting` is true). */
  readonly baseUrl?: string;
  /** Strictly for local automated tests against loopback HTTP servers (`127.0.0.1` / `::1`). */
  readonly allowLoopbackHttpForTesting?: boolean;
  readonly userAgent?: string;
  readonly timeoutMs?: number;
  readonly maxRetries?: number;
  readonly baseDelayMs?: number;
  readonly now?: () => number;
}

export interface PaymosDepositBlockedInfo {
  readonly deposit_id: string;
  readonly reason: string;
}

export interface PaymosPaginatedListResult<TItem = Record<string, unknown>> {
  readonly items: readonly TItem[];
  readonly next_cursor: string;
  readonly blocked?: PaymosDepositBlockedInfo;
  readonly raw: Record<string, unknown>;
}

export interface ListInvoicesQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly project_id?: string | undefined;
}

export interface ListWithdrawalsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
}

export interface ListRefundsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly invoice_id?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly created_from?: string | undefined;
  readonly created_to?: string | undefined;
}

export interface ListPaymentChannelsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[] | undefined;
  readonly external_id?: string | undefined;
  readonly project_id?: string | undefined;
}

export interface ListPaymentChannelDepositsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_id?: string | undefined;
  readonly confirmed_from?: number | undefined;
}

export interface ConfirmInvoicePaymentSelection {
  readonly currency: PaymosCryptoAsset | (string & {});
  readonly network: PaymosDepositNetwork | (string & {});
}

// ---------------------------------------------------------------------------
// SSRF IP & Host Validation
// ---------------------------------------------------------------------------

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isPrivateOrDisallowedIpv4(ip: string): boolean {
  const octets = parseIpv4Octets(ip);
  if (!octets) return true;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) return true; // 0.0.0.0/8, 10/8, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata 169.254/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 168) return true; // 192.168/16
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF protocol / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast 192.88.99.0/24
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function parseIpv6Hextets(ip: string): number[] | null {
  let work = ip.toLowerCase();
  // Expand embedded IPv4 tail (e.g. ::ffff:127.0.0.1, 0:0:0:0:0:ffff:127.0.0.1, 64:ff9b::10.0.0.1)
  if (work.includes(".")) {
    const lastColon = work.lastIndexOf(":");
    if (lastColon === -1) return null;
    const v4Part = work.slice(lastColon + 1);
    const octets = parseIpv4Octets(v4Part);
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblIdx = work.indexOf("::");
  let left: string[];
  let right: string[];
  if (dblIdx !== -1) {
    if (work.indexOf("::", dblIdx + 2) !== -1) return null;
    const leftRaw = work.slice(0, dblIdx);
    const rightRaw = work.slice(dblIdx + 2);
    left = leftRaw === "" ? [] : leftRaw.split(":");
    right = rightRaw === "" ? [] : rightRaw.split(":");
    if (left.length + right.length > 7) return null;
  } else {
    left = work.split(":");
    right = [];
    if (left.length !== 8) return null;
  }

  const missing = 8 - (left.length + right.length);
  const groups = [...left, ...new Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;

  const hextets: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    hextets.push(parseInt(g, 16));
  }
  return hextets;
}

function ipv6ToBigInt(hextets: readonly number[]): bigint {
  let val = 0n;
  for (let i = 0; i < 8; i++) {
    val = (val << 16n) | BigInt(hextets[i]!);
  }
  return val;
}

function matchesIpv6Cidr(addr: bigint, prefix: bigint, prefixLen: number): boolean {
  const shift = BigInt(128 - prefixLen);
  return (addr >> shift) === (prefix >> shift);
}

const IPV6_BLOCKED_CIDRS: readonly (readonly [bigint, number])[] = [
  [0x0000_0000_0000_0000_0000_0000_0000_0000n, 96], // ::/96 (unspecified ::, loopback ::1, IPv4-compatible)
  [0x0000_0000_0000_0000_0000_ffff_0000_0000n, 96], // ::ffff:0:0/96 (IPv4-mapped)
  [0x0000_0000_0000_0000_ffff_0000_0000_0000n, 96], // ::ffff:0:0:0/96 (IPv4-translated RFC 2765)
  [0x0064_ff9b_0000_0000_0000_0000_0000_0000n, 96], // 64:ff9b::/96 (NAT64 well-known prefix)
  [0x0064_ff9b_0001_0000_0000_0000_0000_0000n, 48], // 64:ff9b:1::/48 (NAT64 local-use)
  [0x0100_0000_0000_0000_0000_0000_0000_0000n, 64], // 100::/64 (Discard-only)
  [0x2001_0000_0000_0000_0000_0000_0000_0000n, 32], // 2001::/32 (Teredo)
  [0x2001_0db8_0000_0000_0000_0000_0000_0000n, 32], // 2001:db8::/32 (Documentation)
  [0x2002_0000_0000_0000_0000_0000_0000_0000n, 16], // 2002::/16 (6to4)
  [0xfc00_0000_0000_0000_0000_0000_0000_0000n, 7], // fc00::/7 (ULA)
  [0xfe80_0000_0000_0000_0000_0000_0000_0000n, 10], // fe80::/10 (Link-local)
  [0xfec0_0000_0000_0000_0000_0000_0000_0000n, 10], // fec0::/10 (Deprecated site-local)
  [0xff00_0000_0000_0000_0000_0000_0000_0000n, 8], // ff00::/8 (Multicast)
];

/**
 * Checks whether an IPv4 or IPv6 literal falls into any private, loopback, link-local,
 * metadata, NAT64, 6to4, Teredo, IPv4-mapped/compatible/translated, ULA, or reserved CIDR.
 */
export function isPrivateOrDisallowedIp(address: string): boolean {
  const lowered = address.toLowerCase().replace(/^\[|\]$/g, "");
  const zoneIdx = lowered.indexOf("%");
  const clean = zoneIdx === -1 ? lowered : lowered.slice(0, zoneIdx);
  const family = isIP(clean);
  if (family === 4) {
    return isPrivateOrDisallowedIpv4(clean);
  }
  if (family === 6) {
    const hextets = parseIpv6Hextets(clean);
    if (!hextets) return true;
    const addr = ipv6ToBigInt(hextets);
    for (const [prefix, prefixLen] of IPV6_BLOCKED_CIDRS) {
      if (matchesIpv6Cidr(addr, prefix, prefixLen)) {
        return true;
      }
    }
    return false;
  }
  return true;
}

function validateBaseUrl(baseUrl: string, allowLoopbackHttp: boolean): URL {
  if (typeof baseUrl !== "string" || baseUrl.length === 0 || containsControlChar(baseUrl)) {
    throw new RangeError("Paymos baseUrl must be a valid URL string.");
  }
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new RangeError("Paymos baseUrl is not a valid URL.");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new RangeError("Paymos baseUrl must not contain userinfo.");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new RangeError("Paymos baseUrl must not contain query parameters or fragments.");
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new RangeError("Paymos baseUrl must not contain a custom path prefix.");
  }

  if (parsed.origin === PAYMOS_API_BASE_URL) {
    return parsed;
  }

  if (allowLoopbackHttp) {
    const host = parsed.hostname.toLowerCase();
    const isLoopbackHost = host === "127.0.0.1" || host === "::1" || host === "[::1]" || host === "localhost";
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && isLoopbackHost) {
      return parsed;
    }
  }

  throw new RangeError(
    `Untrusted Paymos API baseUrl "${parsed.origin}". Only ${PAYMOS_API_BASE_URL} is permitted.`,
  );
}

function assertSafeResourceId(id: unknown, label: string): string {
  if (typeof id !== "string" || !SAFE_RESOURCE_ID_RE.test(id.trim())) {
    throw new RangeError(`${label} must be a valid Paymos identifier.`);
  }
  return id.trim();
}

function firstHeaderString(headers: IncomingHttpHeaders, name: string): string | undefined {
  const val = headers[name.toLowerCase()];
  if (typeof val === "string") return val;
  if (Array.isArray(val) && val.length > 0 && typeof val[0] === "string") return val[0];
  return undefined;
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRetryableMethodFor5xxOrTransport(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}

function isRetryableMethodFor429(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS" || method === "POST";
}

interface RawTransportResponse {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
}

/**
 * Direct `node:http` / `node:https` request bypassing all `HTTP_PROXY`/`HTTPS_PROXY` env vars,
 * enforcing DNS SSRF protection, rejecting 3xx redirects, and capping response bodies at `<= 1 MiB`.
 */
function executeDirectRequest(params: {
  readonly baseUrl: URL;
  readonly method: string;
  readonly pathWithQuery: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: Buffer | undefined;
  readonly timeoutMs: number;
  readonly allowLoopbackHttp: boolean;
}): Promise<RawTransportResponse> {
  return new Promise((resolve, reject) => {
    const isHttps = params.baseUrl.protocol === "https:";
    const port = params.baseUrl.port
      ? Number(params.baseUrl.port)
      : isHttps
        ? 443
        : 80;

    const reqHeaders: Record<string, string | number> = { ...params.headers };
    if (params.body && params.body.byteLength > 0) {
      reqHeaders["Content-Length"] = params.body.byteLength;
    }

    const reqOptions: RequestOptions = {
      protocol: params.baseUrl.protocol,
      hostname: params.baseUrl.hostname.replace(/^\[|\]$/g, ""),
      port,
      method: params.method,
      path: params.pathWithQuery,
      headers: reqHeaders,
      // Explicitly disable shared agents & ignore proxy environment variables
      agent: false,
      timeout: params.timeoutMs,
      lookup: (hostname, options, callback) => {
        dnsLookup(hostname, options, (dnsErr, address, family) => {
          if (dnsErr) {
            callback(dnsErr, address as string, family as number);
            return;
          }
          if (!params.allowLoopbackHttp) {
            if (Array.isArray(address)) {
              for (const entry of address) {
                if (isPrivateOrDisallowedIp(entry.address)) {
                  callback(
                    new Error("SSRF guard blocked connection to non-public IP address."),
                    address as unknown as string,
                    family as number,
                  );
                  return;
                }
              }
            } else if (typeof address === "string" && isPrivateOrDisallowedIp(address)) {
              callback(
                new Error("SSRF guard blocked connection to non-public IP address."),
                address,
                family as number,
              );
              return;
            }
          }
          callback(null, address as string, family as number);
        });
      },
    };

    const transportFn = isHttps ? httpsRequest : httpRequest;
    let settled = false;
    let activeRes: { destroy: () => void } | undefined;

    const finishResolve = (value: RawTransportResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      resolve(value);
    };
    const finishReject = (reason: unknown): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      reject(reason);
    };

    const req = transportFn(reqOptions, (res) => {
      activeRes = res;
      const status = res.statusCode ?? 0;
      // Never follow 3xx redirects so signed Authorization headers never leak
      if (status >= 300 && status < 400) {
        res.destroy();
        finishReject(
          new PaymosHttpError(
            502,
            createProblemDetails({
              status: 502,
              code: "unexpected_redirect",
              title: "Unexpected HTTP redirect",
              detail: "Paymos BFF client refuses to follow HTTP redirects for security.",
            }),
          ),
        );
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on("data", (chunk: Buffer | string) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.byteLength;
        if (totalBytes > MAX_PAYLOAD_BYTES) {
          res.destroy();
          finishReject(
            new PaymosHttpError(
              502,
              createProblemDetails({
                status: 502,
                code: "response_too_large",
                title: "Upstream response too large",
                detail: `Upstream response exceeded maximum size of ${MAX_PAYLOAD_BYTES} bytes.`,
              }),
            ),
          );
          return;
        }
        chunks.push(buf);
      });

      res.on("end", () => {
        finishResolve({
          status,
          headers: res.headers,
          body: Buffer.concat(chunks, totalBytes),
        });
      });

      res.on("error", (streamErr) => {
        finishReject(streamErr);
      });
    });

    // Explicit total wall-clock deadline covering BOTH request send and response body streaming
    const deadlineTimer = setTimeout(() => {
      const timeoutError = new Error(
        `Paymos API request exceeded wall-clock deadline of ${params.timeoutMs}ms.`,
      );
      activeRes?.destroy();
      req.destroy(timeoutError);
      finishReject(timeoutError);
    }, params.timeoutMs);
    if (typeof deadlineTimer.unref === "function") {
      deadlineTimer.unref();
    }

    req.on("timeout", () => {
      const timeoutError = new Error(`Paymos API request timed out after ${params.timeoutMs}ms.`);
      req.destroy(timeoutError);
      finishReject(timeoutError);
    });

    req.on("error", (netErr) => {
      finishReject(netErr);
    });

    if (params.body && params.body.byteLength > 0) {
      req.write(params.body);
    }
    req.end();
  });
}

// ---------------------------------------------------------------------------
// Per-endpoint Closed Query Validators
// ---------------------------------------------------------------------------

function assertClosedQueryKeys(
  query: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  endpoint: string,
): void {
  for (const key of Object.keys(query)) {
    if (!allowed.has(key)) {
      throw new RangeError(`Unsupported query parameter "${key}" on ${endpoint}.`);
    }
  }
}

function parseQueryLimit(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > 100) {
    throw new RangeError("limit must be an integer between 1 and 100.");
  }
  return value;
}

function parseQueryCursor(value: unknown): string {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > 512 ||
    containsControlChar(value)
  ) {
    throw new RangeError("cursor must be a non-empty string without control characters.");
  }
  return value;
}

function parseQueryUnixSeconds(value: unknown, fieldName: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > MAX_UNIX_SECONDS_9999
  ) {
    throw new RangeError(
      `${fieldName} must be an integer Unix timestamp between 0 and ${MAX_UNIX_SECONDS_9999}.`,
    );
  }
  return value;
}

function parseQueryRfc3339(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || !RFC3339_TZ_RE.test(value) || !Number.isFinite(Date.parse(value))) {
    throw new RangeError(
      `${fieldName} must be a valid RFC 3339 timestamp with explicit timezone (e.g. 2026-01-01T00:00:00Z).`,
    );
  }
  return value;
}

function parseQueryStatusEnum(
  value: unknown,
  validator: (v: unknown) => boolean,
  label: string,
): string | readonly string[] {
  if (typeof value === "string") {
    if (!validator(value)) {
      throw new RangeError(`Unsupported ${label} "${value}".`);
    }
    return value;
  }
  if (Array.isArray(value) && value.length > 0) {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of value) {
      if (typeof item !== "string" || !validator(item)) {
        throw new RangeError(`Unsupported ${label} "${String(item)}".`);
      }
      if (seen.has(item)) {
        throw new RangeError(`Duplicate ${label} "${item}" is not allowed.`);
      }
      seen.add(item);
      out.push(item);
    }
    return out;
  }
  throw new RangeError(`${label} must be a valid status string or non-empty array of unique statuses.`);
}

const INVOICES_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
  "project_id",
]);

const WITHDRAWALS_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);

const REFUNDS_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "invoice_id",
  "status",
  "created_from",
  "created_to",
]);

const PAYMENT_CHANNELS_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_id",
  "project_id",
]);

const PAYMENT_CHANNEL_DEPOSITS_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "project_id",
  "payment_channel_id",
  "confirmed_from",
]);

function validateListInvoicesQuery(query?: ListInvoicesQuery): Record<string, string | number | readonly string[]> | undefined {
  if (query === undefined) return undefined;
  assertClosedQueryKeys(query as unknown as Record<string, unknown>, INVOICES_QUERY_KEYS, "GET /v1/invoices");
  const out: Record<string, string | number | readonly string[]> = {};
  if (query.limit !== undefined) out.limit = parseQueryLimit(query.limit);
  if (query.cursor !== undefined) out.cursor = parseQueryCursor(query.cursor);
  if (query.status !== undefined) out.status = parseQueryStatusEnum(query.status, isPaymosInvoiceStatus, "invoice status");
  if (query.external_order_id !== undefined) out.external_order_id = assertValidExternalOrderId(query.external_order_id, "invoice");
  if (query.project_id !== undefined) out.project_id = assertValidProjectId(query.project_id);
  const createdFrom = query.created_from !== undefined ? parseQueryUnixSeconds(query.created_from, "created_from") : undefined;
  const createdTo = query.created_to !== undefined ? parseQueryUnixSeconds(query.created_to, "created_to") : undefined;
  if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
    throw new RangeError("created_from must be strictly less than created_to.");
  }
  if (createdFrom !== undefined) out.created_from = createdFrom;
  if (createdTo !== undefined) out.created_to = createdTo;
  return out;
}

function validateListWithdrawalsQuery(query?: ListWithdrawalsQuery): Record<string, string | number | readonly string[]> | undefined {
  if (query === undefined) return undefined;
  assertClosedQueryKeys(query as unknown as Record<string, unknown>, WITHDRAWALS_QUERY_KEYS, "GET /v1/withdrawals");
  const out: Record<string, string | number | readonly string[]> = {};
  if (query.limit !== undefined) out.limit = parseQueryLimit(query.limit);
  if (query.cursor !== undefined) out.cursor = parseQueryCursor(query.cursor);
  if (query.status !== undefined) out.status = parseQueryStatusEnum(query.status, isPaymosWithdrawalStatus, "withdrawal status");
  if (query.external_order_id !== undefined) out.external_order_id = assertValidExternalOrderId(query.external_order_id, "withdrawal");
  const createdFrom = query.created_from !== undefined ? parseQueryUnixSeconds(query.created_from, "created_from") : undefined;
  const createdTo = query.created_to !== undefined ? parseQueryUnixSeconds(query.created_to, "created_to") : undefined;
  if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
    throw new RangeError("created_from must be strictly less than created_to.");
  }
  if (createdFrom !== undefined) out.created_from = createdFrom;
  if (createdTo !== undefined) out.created_to = createdTo;
  return out;
}

function validateListRefundsQuery(query?: ListRefundsQuery): Record<string, string | number | readonly string[]> | undefined {
  if (query === undefined) return undefined;
  assertClosedQueryKeys(query as unknown as Record<string, unknown>, REFUNDS_QUERY_KEYS, "GET /v1/refunds");
  const out: Record<string, string | number | readonly string[]> = {};
  if (query.limit !== undefined) out.limit = parseQueryLimit(query.limit);
  if (query.cursor !== undefined) out.cursor = parseQueryCursor(query.cursor);
  if (query.invoice_id !== undefined) out.invoice_id = assertValidInvoiceId(query.invoice_id);
  if (query.status !== undefined) out.status = parseQueryStatusEnum(query.status, isPaymosWithdrawalStatus, "refund status");
  const createdFrom = query.created_from !== undefined ? parseQueryRfc3339(query.created_from, "created_from") : undefined;
  const createdTo = query.created_to !== undefined ? parseQueryRfc3339(query.created_to, "created_to") : undefined;
  if (createdFrom !== undefined && createdTo !== undefined && Date.parse(createdFrom) >= Date.parse(createdTo)) {
    throw new RangeError("created_from must be strictly less than created_to.");
  }
  if (createdFrom !== undefined) out.created_from = createdFrom;
  if (createdTo !== undefined) out.created_to = createdTo;
  return out;
}

function validateListPaymentChannelsQuery(
  query?: ListPaymentChannelsQuery,
): Record<string, string | number | readonly string[]> | undefined {
  if (query === undefined) return undefined;
  assertClosedQueryKeys(query as unknown as Record<string, unknown>, PAYMENT_CHANNELS_QUERY_KEYS, "GET /v1/payment-channels");
  const out: Record<string, string | number | readonly string[]> = {};
  if (query.limit !== undefined) out.limit = parseQueryLimit(query.limit);
  if (query.cursor !== undefined) out.cursor = parseQueryCursor(query.cursor);
  if (query.status !== undefined) {
    out.status = parseQueryStatusEnum(
      query.status,
      isPaymosPaymentChannelStatus,
      "payment channel status",
    );
  }
  if (query.external_id !== undefined) out.external_id = assertValidExternalId(query.external_id);
  if (query.project_id !== undefined) out.project_id = assertValidProjectId(query.project_id);
  return out;
}

function parseDepositBlocked(rawBlocked: unknown): PaymosDepositBlockedInfo | undefined {
  if (rawBlocked === undefined || rawBlocked === null) return undefined;
  if (typeof rawBlocked !== "object" || Array.isArray(rawBlocked)) {
    throw new SyntaxError("Invalid blocked object on /v1/payment-channel-deposits response.");
  }
  const rec = rawBlocked as Record<string, unknown>;
  if (
    typeof rec.deposit_id !== "string" ||
    rec.deposit_id.trim().length === 0 ||
    typeof rec.reason !== "string" ||
    rec.reason.trim().length === 0
  ) {
    throw new SyntaxError(
      "blocked on /v1/payment-channel-deposits must contain non-empty deposit_id and reason strings.",
    );
  }
  return Object.freeze({ deposit_id: rec.deposit_id, reason: rec.reason });
}

// ---------------------------------------------------------------------------
// PaymosServerBffClient
// ---------------------------------------------------------------------------

export class PaymosServerBffClient {
  readonly #paymentSigner: PaymosMerchantSigner | undefined;
  readonly #payoutSigner: PaymosMerchantSigner | undefined;
  readonly #environment: PaymosKeyEnvironment | undefined;
  readonly #baseUrl: URL;
  readonly #allowLoopbackHttp: boolean;
  readonly #userAgent: string;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;

  constructor(options: PaymosServerBffClientOptions = {}) {
    const userAgent = options.userAgent ?? PAYMOS_USER_AGENT;
    if (!userAgent.startsWith("paymos-") || containsControlChar(userAgent)) {
      throw new RangeError('userAgent must start with "paymos-" and contain no control characters.');
    }
    this.#userAgent = userAgent;
    this.#allowLoopbackHttp = options.allowLoopbackHttpForTesting === true;
    this.#baseUrl = validateBaseUrl(
      options.baseUrl ?? PAYMOS_API_BASE_URL,
      this.#allowLoopbackHttp,
    );
    this.#timeoutMs =
      typeof options.timeoutMs === "number" && options.timeoutMs >= 100 && options.timeoutMs <= 120_000
        ? Math.trunc(options.timeoutMs)
        : DEFAULT_TIMEOUT_MS;
    this.#maxRetries =
      typeof options.maxRetries === "number" && options.maxRetries >= 0 && options.maxRetries <= 5
        ? Math.trunc(options.maxRetries)
        : DEFAULT_MAX_RETRIES;
    this.#baseDelayMs =
      typeof options.baseDelayMs === "number" && options.baseDelayMs >= 0 && options.baseDelayMs <= 10_000
        ? Math.trunc(options.baseDelayMs)
        : DEFAULT_BASE_DELAY_MS;

    let paySigner = options.paymentSigner;
    let outSigner = options.payoutSigner;

    if (options.payment) {
      const s = new PaymosMerchantSigner({
        apiKey: options.payment.apiKey,
        apiSecret: options.payment.apiSecret,
        userAgent,
        now: options.now,
      });
      if (s.scope !== "payment") {
        throw new RangeError("options.payment must use a Payment key pair (pk_* / sk_*).");
      }
      paySigner = s;
    }

    if (options.payout) {
      const s = new PaymosMerchantSigner({
        apiKey: options.payout.apiKey,
        apiSecret: options.payout.apiSecret,
        userAgent,
        now: options.now,
      });
      if (s.scope !== "payout") {
        throw new RangeError("options.payout must use a Payout key pair (rk_* / rs_*).");
      }
      outSigner = s;
    }

    if (options.apiKey !== undefined || options.apiSecret !== undefined) {
      const s = new PaymosMerchantSigner({
        apiKey: options.apiKey ?? "",
        apiSecret: options.apiSecret ?? "",
        userAgent,
        now: options.now,
      });
      if (s.scope === "payment") {
        paySigner = paySigner ?? s;
      } else {
        outSigner = outSigner ?? s;
      }
    }

    if (paySigner && outSigner && paySigner.environment !== outSigner.environment) {
      throw new PaymosPartitionConflictError(
        "Payment signer and Payout signer must target the same Paymos environment (live or test).",
      );
    }

    this.#paymentSigner = paySigner;
    this.#payoutSigner = outSigner;
    this.#environment = paySigner?.environment ?? outSigner?.environment;
  }

  get environment(): PaymosKeyEnvironment | undefined {
    return this.#environment;
  }

  get isTest(): boolean | undefined {
    return this.#environment === undefined ? undefined : this.#environment === "test";
  }

  #requirePaymentSigner(): PaymosMerchantSigner {
    if (!this.#paymentSigner) {
      throw new RangeError(
        "This operation requires a Payment key pair (pk_* / sk_*). Configure `payment` or `apiKey`/`apiSecret`.",
      );
    }
    return this.#paymentSigner;
  }

  #requirePayoutSigner(): PaymosMerchantSigner {
    if (!this.#payoutSigner) {
      throw new RangeError(
        "This operation requires a Payout key pair (rk_* / rs_*). Configure `payout` or `apiKey`/`apiSecret`.",
      );
    }
    return this.#payoutSigner;
  }

  async #sendRequest(params: {
    readonly method: string;
    readonly path: string;
    readonly query?: PaymosQueryInput | undefined;
    readonly body?: Record<string, unknown> | null | undefined;
    readonly signer: PaymosMerchantSigner | null;
  }): Promise<unknown> {
    const upperMethod = params.method.toUpperCase();
    const rawBodyString =
      params.body !== undefined && params.body !== null ? JSON.stringify(params.body) : "";
    const bodyBuffer =
      rawBodyString.length > 0 ? Buffer.from(rawBodyString, "utf8") : undefined;

    if (bodyBuffer && bodyBuffer.byteLength > MAX_PAYLOAD_BYTES) {
      throw new RangeError(`Request payload exceeds maximum size of ${MAX_PAYLOAD_BYTES} bytes.`);
    }

    let attempt = 0;
    while (true) {
      let pathWithQuery: string;
      let headers: Readonly<Record<string, string>>;

      if (params.signer) {
        const signed = params.signer.sign({
          method: upperMethod,
          path: params.path,
          query: params.query,
          body: bodyBuffer,
        });
        pathWithQuery = signed.pathWithQuery;
        headers = signed.headers;
      } else {
        const validated = validateApiPath(params.path, {
          allowUnsignedTimePath: true,
          query: params.query,
        });
        pathWithQuery = validated.pathWithQuery;
        headers = Object.freeze({
          "User-Agent": this.#userAgent,
          Accept: "application/json",
        });
      }

      let rawResponse: RawTransportResponse;
      try {
        rawResponse = await executeDirectRequest({
          baseUrl: this.#baseUrl,
          method: upperMethod,
          pathWithQuery,
          headers,
          body: bodyBuffer,
          timeoutMs: this.#timeoutMs,
          allowLoopbackHttp: this.#allowLoopbackHttp,
        });
      } catch (transportErr) {
        if (transportErr instanceof PaymosHttpError) {
          throw transportErr;
        }
        if (attempt < this.#maxRetries && isRetryableMethodFor5xxOrTransport(upperMethod)) {
          attempt++;
          await sleepMs(this.#baseDelayMs * attempt);
          continue;
        }
        const safeText =
          transportErr instanceof Error
            ? PaymosRedactor.redactText(transportErr.message)
            : "Transport failure contacting Paymos API.";
        throw new PaymosHttpError(
          503,
          createProblemDetails({
            status: 503,
            code: "transport_error",
            title: "Upstream transport failure",
            detail: safeText,
          }),
        );
      }

      const status = rawResponse.status;
      const retryAfter = parseRetryAfterSeconds(firstHeaderString(rawResponse.headers, "retry-after"));
      const requestId = firstHeaderString(rawResponse.headers, "x-request-id");

      if (status >= 200 && status < 300) {
        if (rawResponse.body.byteLength === 0) {
          return {};
        }
        return parseStrictJsonValue(rawResponse.body);
      }

      const shouldRetry429 = status === 429 && isRetryableMethodFor429(upperMethod);
      const shouldRetry5xx = status >= 500 && status <= 599 && isRetryableMethodFor5xxOrTransport(upperMethod);
      if (attempt < this.#maxRetries && (shouldRetry429 || shouldRetry5xx)) {
        attempt++;
        const delayMs =
          retryAfter !== undefined
            ? Math.min(retryAfter * 1000, 10_000)
            : this.#baseDelayMs * attempt;
        await sleepMs(delayMs);
        continue;
      }

      const parsedProblem =
        parseProblemDetails(rawResponse.body, status) ??
        createProblemDetails({
          status,
          code: `http_${status}`,
          title: `Paymos API returned HTTP ${status}`,
          detail: `Paymos API request failed with HTTP status ${status}.`,
          ...(retryAfter !== undefined ? { retryAfterSeconds: retryAfter } : {}),
        });
      throw new PaymosHttpError(status, parsedProblem, {
        retryAfterSeconds: retryAfter,
        requestId,
      });
    }
  }

  // -------------------------------------------------------------------------
  // Public Unsigned System Time (`GET /v1/time`)
  // -------------------------------------------------------------------------

  async getServerTime(): Promise<PaymosSystemTimeResult> {
    const raw = await this.#sendRequest({
      method: "GET",
      path: PAYMOS_TIME_PATH,
      signer: null,
    });
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new PaymosHttpError(
        502,
        createProblemDetails({
          status: 502,
          code: "invalid_upstream_response",
          title: "Invalid /v1/time response",
          detail: "Expected a JSON object containing server_time.",
        }),
      );
    }
    const rec = raw as Record<string, unknown>;
    const serverTime = rec.server_time;
    if (typeof serverTime !== "number" || !Number.isSafeInteger(serverTime) || serverTime < 1) {
      throw new PaymosHttpError(
        502,
        createProblemDetails({
          status: 502,
          code: "invalid_upstream_response",
          title: "Invalid /v1/time response",
          detail: "Missing integer server_time field in /v1/time response.",
        }),
      );
    }
    return Object.freeze({
      server_time: serverTime,
      ...(typeof rec.timestamp_iso === "string" ? { timestamp_iso: rec.timestamp_iso } : {}),
    });
  }

  async getTime(): Promise<PaymosSystemTimeResult> {
    return this.getServerTime();
  }

  // -------------------------------------------------------------------------
  // Invoices (`pk_*` Payment key)
  // -------------------------------------------------------------------------

  async createInvoice(input: PaymosCreateInvoiceFormValues): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const resolved = await paymosInvoiceResolver()(input);
    if (Object.keys(resolved.errors).length > 0) {
      throw new RangeError("Invalid Paymos invoice payload.");
    }
    const payload = resolved.values as unknown as Record<string, unknown>;
    const data = await this.#sendRequest({
      method: "POST",
      path: "/v1/invoices",
      body: payload,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/invoices.");
    }
    const record = data as Record<string, unknown>;
    const invoiceId = typeof record.invoice_id === "string" ? record.invoice_id : undefined;
    if (record.payment_url !== undefined && record.payment_url !== null && invoiceId) {
      const check = validateCheckoutUrl(record.payment_url, invoiceId);
      if (!check.valid) {
        throw new PaymosHttpError(
          502,
          createProblemDetails({
            status: 502,
            code: "invalid_checkout_url",
            title: "Invalid Hosted Checkout URL",
            detail: check.reason ?? "Upstream returned an untrusted payment_url.",
          }),
        );
      }
    }
    return record;
  }

  async getInvoice(invoiceId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertValidInvoiceId(invoiceId);
    const data = await this.#sendRequest({
      method: "GET",
      path: `/v1/invoices/${id}`,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/invoices/{id}.");
    }
    return data as Record<string, unknown>;
  }

  async listInvoices(query?: ListInvoicesQuery): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const validatedQuery = validateListInvoicesQuery(query);
    const data = await this.#sendRequest({
      method: "GET",
      path: "/v1/invoices",
      query: validatedQuery,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/invoices.");
    }
    return data as Record<string, unknown>;
  }

  async cancelInvoice(invoiceId: string, reason: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertValidInvoiceId(invoiceId);
    const validReason = assertValidCancelReason(reason);
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/invoices/${id}/cancel`,
      body: { reason: validReason },
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/invoices/{id}/cancel.");
    }
    return data as Record<string, unknown>;
  }

  async confirmInvoicePayment(
    invoiceId: string,
    selection: ConfirmInvoicePaymentSelection,
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertValidInvoiceId(invoiceId);
    if (!selection || typeof selection !== "object") {
      throw new TypeError("confirmInvoicePayment requires { currency, network }.");
    }
    const currency = typeof selection.currency === "string" ? selection.currency.trim() : "";
    const network = typeof selection.network === "string" ? selection.network.trim() : "";
    if (!isPaymosCryptoAsset(currency)) {
      throw new RangeError(
        `Unsupported Paymos settlement currency "${currency}" for confirmInvoicePayment.`,
      );
    }
    if (!isPaymosDepositNetwork(network) || !isAssetCompatibleWithNetwork(currency, network, "deposit")) {
      throw new RangeError(
        `Asset "${currency}" is not supported on deposit network "${network}" for confirmInvoicePayment.`,
      );
    }
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/invoices/${id}/confirm-payment`,
      body: { currency, network },
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/invoices/{id}/confirm-payment.");
    }
    return data as Record<string, unknown>;
  }

  // -------------------------------------------------------------------------
  // Withdrawals (`rk_*` Payout key)
  // -------------------------------------------------------------------------

  async createWithdrawal(
    input: PaymosCreateWithdrawalFormValues,
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePayoutSigner();
    const resolved = await paymosWithdrawalResolver()(input);
    if (Object.keys(resolved.errors).length > 0) {
      throw new RangeError("Invalid Paymos withdrawal payload.");
    }
    const payload = resolved.values as unknown as Record<string, unknown>;
    const data = await this.#sendRequest({
      method: "POST",
      path: "/v1/withdrawals",
      body: payload,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/withdrawals.");
    }
    return data as Record<string, unknown>;
  }

  async getWithdrawal(withdrawalId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePayoutSigner();
    const id = assertSafeResourceId(withdrawalId, "withdrawal_id");
    const data = await this.#sendRequest({
      method: "GET",
      path: `/v1/withdrawals/${id}`,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/withdrawals/{id}.");
    }
    return data as Record<string, unknown>;
  }

  async listWithdrawals(query?: ListWithdrawalsQuery): Promise<Record<string, unknown>> {
    const signer = this.#requirePayoutSigner();
    const validatedQuery = validateListWithdrawalsQuery(query);
    const data = await this.#sendRequest({
      method: "GET",
      path: "/v1/withdrawals",
      query: validatedQuery,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/withdrawals.");
    }
    return data as Record<string, unknown>;
  }

  async cancelWithdrawal(withdrawalId: string, reason: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePayoutSigner();
    const id = assertSafeResourceId(withdrawalId, "withdrawal_id");
    const validReason = assertValidCancelReason(reason);
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/withdrawals/${id}/cancel`,
      body: { reason: validReason },
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/withdrawals/{id}/cancel.");
    }
    return data as Record<string, unknown>;
  }

  // -------------------------------------------------------------------------
  // Refunds (`pk_*` Payment key)
  // -------------------------------------------------------------------------

  async createRefund(input: PaymosCreateRefundFormValues): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const resolved = await paymosRefundResolver()(input);
    if (Object.keys(resolved.errors).length > 0) {
      throw new RangeError("Invalid Paymos refund payload.");
    }
    const payload = resolved.values as unknown as Record<string, unknown>;
    const data = await this.#sendRequest({
      method: "POST",
      path: "/v1/refunds",
      body: payload,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/refunds.");
    }
    return data as Record<string, unknown>;
  }

  async getRefund(refundId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(refundId, "refund_id");
    const data = await this.#sendRequest({
      method: "GET",
      path: `/v1/refunds/${id}`,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/refunds/{id}.");
    }
    return data as Record<string, unknown>;
  }

  async listRefunds(query?: ListRefundsQuery): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const validatedQuery = validateListRefundsQuery(query);
    const data = await this.#sendRequest({
      method: "GET",
      path: "/v1/refunds",
      query: validatedQuery,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/refunds.");
    }
    return data as Record<string, unknown>;
  }

  // -------------------------------------------------------------------------
  // Payment Channels & Deposits (`pk_*` Payment key)
  // -------------------------------------------------------------------------

  async createPaymentChannel(
    input: PaymosCreatePaymentChannelFormValues,
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const resolved = await paymosPaymentChannelResolver()(input);
    if (Object.keys(resolved.errors).length > 0) {
      throw new RangeError("Invalid Paymos payment channel payload.");
    }
    const payload = resolved.values as unknown as Record<string, unknown>;
    const data = await this.#sendRequest({
      method: "POST",
      path: "/v1/payment-channels",
      body: payload,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from POST /v1/payment-channels.");
    }
    return data as Record<string, unknown>;
  }

  async getPaymentChannel(channelId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(channelId, "payment_channel_id");
    const data = await this.#sendRequest({
      method: "GET",
      path: `/v1/payment-channels/${id}`,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/payment-channels/{id}.");
    }
    return data as Record<string, unknown>;
  }

  async listPaymentChannels(query?: ListPaymentChannelsQuery): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const validatedQuery = validateListPaymentChannelsQuery(query);
    const data = await this.#sendRequest({
      method: "GET",
      path: "/v1/payment-channels",
      query: validatedQuery,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/payment-channels.");
    }
    return data as Record<string, unknown>;
  }

  async blockPaymentChannel(channelId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(channelId, "payment_channel_id");
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/payment-channels/${id}/block`,
      signer,
    });
    return (data && typeof data === "object" && !Array.isArray(data)
      ? data
      : {}) as Record<string, unknown>;
  }

  async unblockPaymentChannel(channelId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(channelId, "payment_channel_id");
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/payment-channels/${id}/unblock`,
      signer,
    });
    return (data && typeof data === "object" && !Array.isArray(data)
      ? data
      : {}) as Record<string, unknown>;
  }

  async getPaymentChannelDeposit(depositId: string): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(depositId, "deposit_id");
    const data = await this.#sendRequest({
      method: "GET",
      path: `/v1/payment-channel-deposits/${id}`,
      signer,
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new SyntaxError("Expected JSON object from GET /v1/payment-channel-deposits/{id}.");
    }
    return data as Record<string, unknown>;
  }

  /**
   * Lists Payment Channel deposits with the exact closed 5-parameter contract
   * (`limit`, `cursor`, `project_id`, `payment_channel_id`, `confirmed_from` Unix seconds `0..253402300799`).
   *
   * Requires non-null string `next_cursor` in responses and validates optional paired `blocked: { deposit_id, reason }`.
   * When `paginateAll` is `true`, binds `confirmed_from` across page 2+, stops cleanly when `items.length === 0`
   * or `blocked` is present, and rejects repeated cursors on non-empty pages.
   */
  async listPaymentChannelDeposits(
    query: ListPaymentChannelDepositsQuery = {},
    options: { readonly paginateAll?: boolean; readonly maxPages?: number } = {},
  ): Promise<PaymosPaginatedListResult<PaymosPaymentChannelDepositRecord>> {
    const signer = this.#requirePaymentSigner();
    assertClosedQueryKeys(
      query as unknown as Record<string, unknown>,
      PAYMENT_CHANNEL_DEPOSITS_QUERY_KEYS,
      "GET /v1/payment-channel-deposits",
    );
    const maxPages =
      typeof options.maxPages === "number" && options.maxPages >= 1 && options.maxPages <= 1000
        ? Math.trunc(options.maxPages)
        : DEFAULT_MAX_PAGES;

    const baseFilters: Record<string, string | number> = {};
    if (query.limit !== undefined) baseFilters.limit = parseQueryLimit(query.limit);
    if (query.project_id !== undefined) baseFilters.project_id = assertValidProjectId(query.project_id);
    if (query.payment_channel_id !== undefined) {
      baseFilters.payment_channel_id = assertSafeResourceId(
        query.payment_channel_id,
        "payment_channel_id",
      );
    }
    const boundConfirmedFrom =
      query.confirmed_from !== undefined
        ? parseQueryUnixSeconds(query.confirmed_from, "confirmed_from")
        : undefined;
    if (boundConfirmedFrom !== undefined) {
      baseFilters.confirmed_from = boundConfirmedFrom;
    }

    const fetchPage = async (cursorValue?: string): Promise<PaymosPaginatedListResult<PaymosPaymentChannelDepositRecord>> => {
      const pageQuery: Record<string, string | number> = {
        ...baseFilters,
        ...(boundConfirmedFrom !== undefined ? { confirmed_from: boundConfirmedFrom } : {}),
        ...(cursorValue !== undefined ? { cursor: parseQueryCursor(cursorValue) } : {}),
      };
      const raw = await this.#sendRequest({
        method: "GET",
        path: "/v1/payment-channel-deposits",
        query: pageQuery,
        signer,
      });
      if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
        throw new SyntaxError("Expected JSON object from GET /v1/payment-channel-deposits.");
      }
      const rec = raw as Record<string, unknown>;
      const list = Array.isArray(rec.items)
        ? rec.items
        : Array.isArray(rec.data)
          ? rec.data
          : null;
      if (!list) {
        throw new SyntaxError("Expected items array on /v1/payment-channel-deposits response.");
      }
      if (typeof rec.next_cursor !== "string" || rec.next_cursor.length === 0) {
        throw new SyntaxError(
          "Expected non-null string next_cursor on /v1/payment-channel-deposits response.",
        );
      }
      const blocked = parseDepositBlocked(rec.blocked);
      return Object.freeze({
        items: Object.freeze(list as PaymosPaymentChannelDepositRecord[]),
        next_cursor: rec.next_cursor,
        ...(blocked !== undefined ? { blocked } : {}),
        raw: rec,
      });
    };

    if (!options.paginateAll) {
      return fetchPage(query.cursor);
    }

    const collected: PaymosPaymentChannelDepositRecord[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined = query.cursor;
    let latestCursor = "";
    let latestBlocked: PaymosDepositBlockedInfo | undefined;
    let lastRaw: Record<string, unknown> = {};
    let pages = 0;

    while (pages < maxPages) {
      pages++;
      if (cursor !== undefined) {
        seenCursors.add(cursor);
      }
      const page = await fetchPage(cursor);
      lastRaw = page.raw;
      latestCursor = page.next_cursor;
      latestBlocked = page.blocked;
      for (const item of page.items) {
        collected.push(item);
      }

      // Stop cleanly on empty page or blocked frontier without throwing repeated-cursor
      if (page.items.length === 0 || page.blocked !== undefined) {
        return Object.freeze({
          items: Object.freeze(collected),
          next_cursor: latestCursor,
          ...(latestBlocked !== undefined ? { blocked: latestBlocked } : {}),
          raw: lastRaw,
        });
      }

      // On non-empty pages, a repeated cursor is an infinite pagination loop -> reject!
      if (seenCursors.has(page.next_cursor) || page.next_cursor === cursor) {
        throw new RangeError(
          `Repeated pagination cursor "${page.next_cursor}" detected on /v1/payment-channel-deposits.`,
        );
      }
      cursor = page.next_cursor;
    }

    return Object.freeze({
      items: Object.freeze(collected),
      next_cursor: latestCursor,
      ...(latestBlocked !== undefined ? { blocked: latestBlocked } : {}),
      raw: lastRaw,
    });
  }

  async *iteratePaymentChannelDeposits(
    query: ListPaymentChannelDepositsQuery = {},
    options: { readonly maxPages?: number } = {},
  ): AsyncGenerator<readonly PaymosPaymentChannelDepositRecord[]> {
    const maxPages =
      typeof options.maxPages === "number" && options.maxPages >= 1 && options.maxPages <= 1000
        ? Math.trunc(options.maxPages)
        : DEFAULT_MAX_PAGES;
    const seenCursors = new Set<string>();
    let cursor = query.cursor;
    let pages = 0;

    while (pages < maxPages) {
      pages++;
      if (cursor !== undefined) {
        seenCursors.add(cursor);
      }
      const page = await this.listPaymentChannelDeposits(
        {
          ...query,
          ...(cursor !== undefined ? { cursor } : {}),
        },
        { paginateAll: false },
      );
      yield page.items;
      if (page.items.length === 0 || page.blocked !== undefined) {
        return;
      }
      if (seenCursors.has(page.next_cursor) || page.next_cursor === cursor) {
        throw new RangeError(
          `Repeated pagination cursor "${page.next_cursor}" detected on /v1/payment-channel-deposits.`,
        );
      }
      cursor = page.next_cursor;
    }
  }

  // -------------------------------------------------------------------------
  // Balances (`GET /v1/balances` — Payout key `rk_*` ONLY, top-level JSON array!)
  // -------------------------------------------------------------------------

  async getBalances(): Promise<readonly PaymosAssetBalance[]> {
    const signer = this.#requirePayoutSigner();
    const data = await this.#sendRequest({
      method: "GET",
      path: "/v1/balances",
      signer,
    });
    if (!Array.isArray(data)) {
      throw new PaymosHttpError(
        502,
        createProblemDetails({
          status: 502,
          code: "invalid_upstream_response",
          title: "Invalid /v1/balances response",
          detail: "Expected a top-level JSON array of asset balance objects from GET /v1/balances.",
        }),
      );
    }
    return Object.freeze(data as PaymosAssetBalance[]);
  }

  // -------------------------------------------------------------------------
  // Sandbox Simulation Helpers (`test` credentials only)
  // -------------------------------------------------------------------------

  async simulateInvoicePayment(
    invoiceId: string,
    body?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertValidInvoiceId(invoiceId);
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/sandbox/invoices/${id}/simulate-payment`,
      body: body ?? null,
      signer,
    });
    return (data && typeof data === "object" && !Array.isArray(data)
      ? data
      : {}) as Record<string, unknown>;
  }

  async simulateWithdrawalCompletion(
    withdrawalId: string,
    body?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePayoutSigner();
    const id = assertSafeResourceId(withdrawalId, "withdrawal_id");
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/sandbox/withdrawals/${id}/simulate-completion`,
      body: body ?? null,
      signer,
    });
    return (data && typeof data === "object" && !Array.isArray(data)
      ? data
      : {}) as Record<string, unknown>;
  }

  async simulateRefund(
    refundId: string,
    status: "completed" | "failed" | "cancelled",
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(refundId, "refund_id");
    if (status !== "completed" && status !== "failed" && status !== "cancelled") {
      throw new RangeError('Refund simulation status must be "completed", "failed", or "cancelled".');
    }
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/sandbox/refunds/${id}/simulate`,
      body: { status },
      signer,
    });
    return (data && typeof data === "object" && !Array.isArray(data)
      ? data
      : {}) as Record<string, unknown>;
  }

  async simulatePaymentChannelDeposit(
    channelId: string,
    body?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const signer = this.#requirePaymentSigner();
    const id = assertSafeResourceId(channelId, "payment_channel_id");
    const data = await this.#sendRequest({
      method: "POST",
      path: `/v1/sandbox/payment-channels/${id}/simulate-deposit`,
      body: body ?? null,
      signer,
    });
    return (data && typeof data === "object" && !Array.isArray(data)
      ? data
      : {}) as Record<string, unknown>;
  }

  /**
   * Formats any BFF failure into a hardened RFC 9457 `application/problem+json` response
   * suitable for forwarding directly back to React Hook Form (`applyPaymosProblemToForm`).
   * Never leaks API keys, stack traces, or raw internal exception strings.
   */
  toProblemDetailsResponse(caught: unknown): PaymosHttpJsonResponse {
    if (caught instanceof PaymosHttpError) {
      return buildProblemDetailsHttpResponse({
        status: caught.status,
        title: caught.problem.title,
        type: caught.problem.type,
        ...(caught.problem.code !== undefined ? { code: caught.problem.code } : {}),
        ...(caught.problem.detail !== undefined ? { detail: caught.problem.detail } : {}),
        ...(caught.problem.field !== undefined ? { field: caught.problem.field } : {}),
        ...(caught.problem.errors !== undefined ? { errors: caught.problem.errors } : {}),
        ...(caught.retryAfterSeconds !== undefined
          ? { retryAfterSeconds: caught.retryAfterSeconds }
          : {}),
      });
    }
    if (caught instanceof RangeError || caught instanceof TypeError || caught instanceof SyntaxError) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: "The request payload failed Paymos validation.",
      });
    }
    return buildProblemDetailsHttpResponse({
      status: 502,
      code: "upstream_error",
      title: "Bad Gateway",
      detail: "Unable to process Paymos request.",
    });
  }

  /**
   * Parses a raw JSON request body in a BFF route handler safely with strict RFC 8259 checks.
   */
  parseBffRequestBody(rawBody: string | Uint8Array): Record<string, unknown> {
    return parseStrictJsonObject(rawBody, { maxBytes: MAX_PAYLOAD_BYTES });
  }
}

export function createPaymosServerBffClient(
  options: PaymosServerBffClientOptions = {},
): PaymosServerBffClient {
  return new PaymosServerBffClient(options);
}
