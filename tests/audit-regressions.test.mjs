import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect as netConnect } from "node:net";
import { EventEmitter } from "node:events";
import { performance } from "node:perf_hooks";

import {
  canTransitionInvoiceStatus,
  createProblemDetails,
  isCanonicalNonNegativeDecimal18,
  isPaymosPaymentChannelStatus,
  parseStrictJsonValue,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PaymosAmountInput,
  PaymosCheckoutRedirectButton,
  PaymosInvoiceFieldset,
  PaymosNetworkSelect,
  paymosCancelReasonRules,
  paymosClientIdRules,
  paymosExternalOrderIdRules,
  paymosInvoiceResolver,
  paymosPaymentChannelResolver,
  reconcilePaymosInvoiceState,
  reconcilePaymosInvoiceWebhook,
  redactSecrets,
  redactText,
  sanitizePaymosInvoiceState,
  scrubControlChars,
  validateDestinationAddress,
  validateProblemTypeUri,
} from "../dist/esm/index.js";

import {
  createPaymosServerBffClient,
  createPaymosWebhookHandler,
  createSignedTestWebhook,
  InMemoryWebhookReplayStore,
  isPrivateOrDisallowedIp,
  PaymosMerchantSigner,
  validateApiPath,
  verifyPaymosWebhookSignature,
} from "../dist/esm/server.js";

function startLoopback(handler) {
  return new Promise((resolve) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

function findEls(node, pred, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (Array.isArray(node)) {
    for (const c of node) findEls(c, pred, acc);
    return acc;
  }
  if (pred(node)) acc.push(node);
  if (node.props?.children !== undefined) findEls(node.props.children, pred, acc);
  return acc;
}

test("[C2] GET /v1/balances requires Payout key (rk_*) and rejects Payment key (pk_*)", async () => {
  const paySigner = new PaymosMerchantSigner({ apiKey: "pk_test_1", apiSecret: "sk_test_1" });
  const outSigner = new PaymosMerchantSigner({ apiKey: "rk_test_1", apiSecret: "rs_test_1" });

  assert.throws(() => paySigner.sign({ method: "GET", path: "/v1/balances" }), /Payout/i);
  const signed = outSigner.sign({ method: "GET", path: "/v1/balances", timestamp: 1700000000 });
  assert.ok(signed.authorization.startsWith("HMAC-SHA256 rk_test_1:"));

  const payOnlyClient = createPaymosServerBffClient({
    payment: { apiKey: "pk_test_1", apiSecret: "sk_test_1" },
  });
  await assert.rejects(() => payOnlyClient.getBalances(), /Payout/i);
});

test("[H1] Redactor closes all 11 auth-param / quoted-token / tchar bypasses while keeping WWW-Authenticate & JSON Zero-FP", () => {
  const mustRedact = [
    ['Authorization: Basic "first", token=SECRET99', "SECRET99"],
    ['Authorization: Basic "", SECRET99', "SECRET99"],
    ['Authorization: Basic "abc123", "SECRET99"', "SECRET99"],
    [`${["Authorization", "Bearer"].join(": ")} "first"; secret=SECRET99`, "SECRET99"],
    ['Basic realm="ok", id="SECRET99"', "SECRET99"],
    ['Basic realm="", id="SECRET99"', "SECRET99"],
    ['Basic a+b="SECRET99"', "SECRET99"],
    ['Basic a$b="SECRET99"', "SECRET99"],
    ['Basic $b="SECRET99"', "SECRET99"],
    ["Basic , , SECRET99", "SECRET99"],
    ['Basic realm="ok", bareTokenSecret99', "bareTokenSecret99"],
  ];

  for (const [input, secret] of mustRedact) {
    const out = redactText(input);
    assert.ok(!out.includes(secret), `Secret leaked for ${JSON.stringify(input)} -> ${out}`);
    assert.ok(out.includes("[REDACTED]"), `Expected redaction marker for ${JSON.stringify(input)}`);
  }

  // Zero-FP checks
  assert.equal(redactText('WWW-Authenticate: Basic realm = "Paymos"'), 'WWW-Authenticate: Basic realm = "Paymos"');
  assert.equal(
    redactText('WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"'),
    'WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"',
  );
  const jsonChallenge = '{"auth": "Basic realm=\\"Paymos\\"", "currency": "USD"}';
  assert.equal(redactText(jsonChallenge), jsonChallenge);

  // JSON sibling after quoted auth token MUST NOT be swallowed
  const quotedWithJsonSibling = 'Authorization: Basic "abc123", "currency": "USD"';
  const cleanQuotedSibling = redactText(quotedWithJsonSibling);
  assert.ok(!cleanQuotedSibling.includes("abc123"));
  assert.ok(cleanQuotedSibling.includes('"currency": "USD"'));
});

test("[H2] TRON Base58Check verifies 25-byte 0x41 prefix + SHA-256d checksum in pure browser-safe JS", () => {
  assert.equal(validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRC20").valid, true);
  assert.equal(validateDestinationAddress("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", "TRC20").valid, true);
  // Corrupted last checksum char
  assert.equal(validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", "TRC20").valid, false);
  // All-1s invalid Base58Check
  assert.equal(validateDestinationAddress("T111111111111111111111111111111111", "TRC20").valid, false);
});

test("[H3, H4, M3] Invoice state enforces updated_at monotonicity, occurred_at fallback, atomic (amount, currency), and awaiting_client-only cancel", () => {
  // [M3] Only awaiting_client may transition to cancelled
  assert.equal(canTransitionInvoiceStatus("awaiting_client", "cancelled"), true);
  assert.equal(canTransitionInvoiceStatus("awaiting_payment", "cancelled"), false);
  assert.equal(canTransitionInvoiceStatus("confirming", "cancelled"), false);
  assert.equal(canTransitionInvoiceStatus("underpaid_waiting", "cancelled"), false);
  assert.equal(canTransitionInvoiceStatus("cancelled", "cancelled"), true);

  // [H4] Atomic (amount, currency) pairing
  assert.throws(
    () => sanitizePaymosInvoiceState({ invoice_id: "inv_1", status: "awaiting_payment", amount: "10.00" }),
    /atomic pair/i,
  );
  assert.throws(
    () => sanitizePaymosInvoiceState({ invoice_id: "inv_1", status: "awaiting_payment", currency: "USD" }),
    /atomic pair/i,
  );

  // Reject fiat-vs-crypto cross-domain replacement (10000 JPY -> 10000 USDT)
  const jpyInv = sanitizePaymosInvoiceState({
    invoice_id: "inv_fx_1",
    status: "awaiting_payment",
    amount: "10000",
    currency: "JPY",
    updated_at: 1700000100,
  });
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(jpyInv, {
        invoice_id: "inv_fx_1",
        status: "confirming",
        amount: "10000",
        currency: "USDT",
        updated_at: 1700000200,
      }),
    /currency/i,
  );

  // [H3] Stale updated_at rejected on non-terminal AND same-terminal transitions; occurred_at fallback propagated
  const fromWebhook = reconcilePaymosInvoiceWebhook(null, {
    event_id: "evt_u1",
    event_type: "invoice.confirming",
    version: 1,
    occurred_at: 1700000500,
    data: { invoice_id: "inv_stale_1", status: "confirming", is_test: false },
  });
  assert.equal(fromWebhook.updated_at, 1700000500);

  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(fromWebhook, {
        event_id: "evt_u2",
        event_type: "invoice.awaiting_payment",
        version: 1,
        occurred_at: 1700000400, // older than 1700000500 -> stale!
        data: { invoice_id: "inv_stale_1", status: "awaiting_payment", is_test: false },
      }),
    /stale/i,
  );

  const paid = reconcilePaymosInvoiceState(fromWebhook, {
    invoice_id: "inv_stale_1",
    status: "paid",
    is_test: false,
    updated_at: 1700000600,
  });
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(paid, {
        invoice_id: "inv_stale_1",
        status: "paid",
        is_test: false,
        updated_at: 1700000550, // stale same-terminal update
      }),
    /stale/i,
  );
});

test("[H5, H6, H7, H9, M8] BFF confirmInvoicePayment, closed query allowlists, deposits blocked/empty stop, and Slowloris wall-clock deadline", async () => {
  let seenConfirmBody = null;
  const mock = await startLoopback((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (url.pathname === "/v1/invoices/inv_confirm_1/confirm-payment") {
        seenConfirmBody = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ invoice_id: "inv_confirm_1", status: "awaiting_payment" }));
        return;
      }
      if (url.pathname === "/v1/payment-channel-deposits") {
        const cursor = url.searchParams.get("cursor");
        if (url.searchParams.get("confirmed_from") === "0" && !cursor) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              items: [{ id: "dep_blocked_1" }],
              next_cursor: "cur_hold",
              blocked: { deposit_id: "dep_blocked_2", reason: "confirming_reorg" },
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ items: [], next_cursor: "cur_empty" }));
        return;
      }
      if (url.pathname === "/v1/invoices/inv_slowloris") {
        // Trickle 1 byte every 40ms to bypass idle socket timeout and test wall-clock deadline
        res.writeHead(200, { "Content-Type": "application/json" });
        res.write("{");
        const iv = setInterval(() => {
          if (res.writableEnded || res.destroyed) {
            clearInterval(iv);
            return;
          }
          res.write(" ");
        }, 40);
        res.on("close", () => clearInterval(iv));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: [] }));
    });
  });

  try {
    const client = createPaymosServerBffClient({
      payment: { apiKey: "pk_test_1", apiSecret: "sk_test_1" },
      payout: { apiKey: "rk_test_1", apiSecret: "rs_test_1" },
      baseUrl: mock.baseUrl,
      allowLoopbackHttpForTesting: true,
      timeoutMs: 180,
      maxRetries: 0,
    });

    // [H5] confirmInvoicePayment validates (currency, network) and sends body
    await assert.rejects(() => client.confirmInvoicePayment("inv_confirm_1", { currency: "XAUT", network: "TRC20" }));
    await client.confirmInvoicePayment("inv_confirm_1", { currency: "USDT", network: "TRC20" });
    assert.deepEqual(seenConfirmBody, { currency: "USDT", network: "TRC20" });

    // [H6] Closed query allowlists reject unsupported keys & invalid bounds
    await assert.rejects(() => client.listInvoices({ client_id: "c1" }), /Unsupported query parameter/i);
    await assert.rejects(() => client.listInvoices({ created_from: 200, created_to: 100 }), /created_from/i);
    await assert.rejects(() => client.listInvoices({ status: ["paid", "paid"] }), /Duplicate/i);
    await assert.rejects(() => client.listWithdrawals({ currency: "USDT" }), /Unsupported query parameter/i);
    await assert.rejects(() => client.listWithdrawals({ project_id: "prj_1" }), /Unsupported query parameter/i);
    await assert.rejects(() => client.listRefunds({ created_from: "2026-01-01" }), /RFC 3339/i);
    await assert.rejects(
      () =>
        client.listRefunds({
          created_from: "2026-02-01T00:00:00Z",
          created_to: "2026-01-01T00:00:00Z",
        }),
      /created_from/i,
    );
    await assert.rejects(() => client.listPaymentChannels({ external_id: "x".repeat(129) }), /128/);

    // [H7, M8] Closed 5-param deposits query (`confirmed_from: 0` allowed, `status`/`confirmed_to` rejected, `blocked` parsed & stops cleanly)
    await assert.rejects(() => client.listPaymentChannelDeposits({ status: "confirmed" }), /Unsupported query parameter/i);
    await assert.rejects(() => client.listPaymentChannelDeposits({ confirmed_to: 1700000100 }), /Unsupported query parameter/i);

    const blockedPage = await client.listPaymentChannelDeposits(
      { confirmed_from: 0, limit: 10 },
      { paginateAll: true },
    );
    assert.equal(blockedPage.items.length, 1);
    assert.equal(blockedPage.next_cursor, "cur_hold");
    assert.deepEqual(blockedPage.blocked, { deposit_id: "dep_blocked_2", reason: "confirming_reorg" });

    // [H9] Slowloris 40ms-trickle aborts at ~180ms wall-clock deadline
    const t0 = Date.now();
    await assert.rejects(() => client.getInvoice("inv_slowloris"), /wall-clock|timed out|transport/i);
    assert.ok(Date.now() - t0 < 1000, "Slowloris request should abort near timeoutMs");
  } finally {
    await mock.close();
  }
});

test("[H8] isPrivateOrDisallowedIp blocks all special-purpose IPv4 & IPv6 CIDRs including non-compressed forms", () => {
  const blocked = [
    "127.0.0.1",
    "10.0.0.1",
    "169.254.169.254",
    "192.88.99.1", // 6to4 relay anycast
    "100.64.0.1",
    "::1",
    "0:0:0:0:0:0:0:1",
    "0:0:0:0:0:ffff:127.0.0.1",
    "::ffff:127.0.0.1",
    "::ffff:0:10.0.0.1", // IPv4-translated
    "::127.0.0.1", // IPv4-compatible
    "64:ff9b::10.0.0.1", // NAT64 well-known
    "64:ff9b:1::1", // NAT64 local
    "2002:c0a8:0101::1", // 6to4
    "2001:0::1", // Teredo
    "100::1", // Discard
    "2001:db8::1", // Docs
    "fec0::1", // Site-local
    "fc00::1", // ULA
    "fe80::1", // Link-local
    "ff02::1", // Multicast
  ];
  for (const ip of blocked) {
    assert.equal(isPrivateOrDisallowedIp(ip), true, `Expected ${ip} to be blocked`);
  }

  for (const allowed of ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]) {
    assert.equal(isPrivateOrDisallowedIp(allowed), false, `Expected public IP ${allowed} to be allowed`);
  }
});

test("[H10, H11, H12, H13, M6, M7, L5] Webhook event<->status alignment, %5fmethod 405, 408 timeout, 503 store faults, opaque 401, 403-before-state", async () => {
  const now = 1700000000;
  const secret = "test_audit_wh_secret";

  // [M6] Opaque constant 401 reason across malformed, bad sig, and expired timestamp
  const validSigned = createSignedTestWebhook({
    secret,
    timestamp: now,
    payload: {
      event_id: "evt_opaque",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: now,
      data: { invoice_id: "inv_opaque", status: "paid", is_test: false },
    },
  });
  const rMalformed = verifyPaymosWebhookSignature({ rawBody: validSigned.rawBody, signatureHeader: "bad", secrets: [secret, "s2"], nowSeconds: now });
  const rWrongSig = verifyPaymosWebhookSignature({ rawBody: validSigned.rawBody, signatureHeader: `t=${now},v1=${"0".repeat(64)}`, secrets: [secret, "s2"], nowSeconds: now });
  const rStaleTs = verifyPaymosWebhookSignature({ rawBody: validSigned.rawBody, signatureHeader: validSigned.header, secrets: [secret, "s2"], nowSeconds: now + 9999 });
  assert.equal(rMalformed.reason, rWrongSig.reason);
  assert.equal(rWrongSig.reason, rStaleTs.reason);

  // [H11] Percent-encoded %5fmethod=DELETE -> 405 BEFORE body read; malformed %ZZ -> 400
  let readCalled = false;
  const baseHandler = createPaymosWebhookHandler({
    secrets: secret,
    expectedEnvironment: "live",
    now: () => now,
  });
  const resPctMethod = await baseHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook?%5fmethod=DELETE",
    headers: { "content-type": "application/json" },
    readBody: async () => {
      readCalled = true;
      return Buffer.alloc(0);
    },
  });
  assert.equal(resPctMethod.status, 405);
  assert.equal(resPctMethod.headers.allow, "POST");
  assert.equal(readCalled, false);

  const resBadPct = await baseHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook?x=%ZZ",
    headers: { "content-type": "application/json" },
    rawBody: "{}",
  });
  assert.equal(resBadPct.status, 400);

  // [H10] 1-to-1 event_type <-> data.status mismatches rejected with 400 BEFORE replay store
  const mismatches = [
    { event_id: "evt_m1", event_type: "invoice.paid", version: 1, occurred_at: now, data: { invoice_id: "inv_m1", status: "expired", is_test: false } },
    { event_id: "evt_m2", event_type: "invoice.paid_late", version: 1, occurred_at: now, data: { invoice_id: "inv_m2", status: "cancelled", is_test: false, paid_late_at: now } },
    { event_id: "evt_m3", event_type: "invoice.paid_late", version: 1, occurred_at: now, data: { invoice_id: "inv_m3", status: "expired", is_final: false, is_test: false, paid_late_at: now } },
    { event_id: "evt_m4", event_type: "withdrawal.completed", version: 1, occurred_at: now, data: { withdrawal_id: "wdr_m4", status: "failed", is_test: false } },
    { event_id: "evt_m5", event_type: "payment_channel.deposit.confirmed", version: 1, occurred_at: now, data: { deposit_id: "dep_m5", status: "confirming", is_test: false } },
  ];
  for (const payload of mismatches) {
    const s = createSignedTestWebhook({ secret, timestamp: now, payload });
    const res = await baseHandler.handleHttpRequest({
      method: "POST",
      url: "/webhook",
      headers: { "content-type": "application/json", "x-webhook-signature": s.header },
      rawBody: s.rawBody,
    });
    assert.equal(res.status, 400, `Expected 400 for mismatched ${payload.event_type}`);
  }

  // [M7] 403 is_test isolation checked BEFORE getInvoiceState; throwing getInvoiceState -> 503
  let stateCalls = 0;
  const stateFailHandler = createPaymosWebhookHandler({
    secrets: secret,
    expectedEnvironment: "live",
    now: () => now,
    getInvoiceState: async () => {
      stateCalls++;
      throw new Error("DB down");
    },
  });
  const sbxEv = createSignedTestWebhook({
    secret,
    timestamp: now,
    payload: {
      event_id: "evt_sbx_m7",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: now,
      data: { invoice_id: "inv_sbx_m7", status: "paid", is_test: true },
    },
  });
  const res403 = await stateFailHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": sbxEv.header },
    rawBody: sbxEv.rawBody,
  });
  assert.equal(res403.status, 403);
  assert.equal(stateCalls, 0, "getInvoiceState MUST NOT be called when is_test fails 403");

  const res503State = await stateFailHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": validSigned.header },
    rawBody: validSigned.rawBody,
  });
  assert.equal(res503State.status, 503);

  // [H12] Throwing replayStore.begin & false complete() -> 503
  const brokenReplayHandler = createPaymosWebhookHandler({
    secrets: secret,
    expectedEnvironment: "live",
    now: () => now,
    replayStore: {
      begin: async () => {
        throw new Error("Redis offline");
      },
      complete: async () => true,
      release: async () => true,
    },
  });
  const res503Begin = await brokenReplayHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": validSigned.header },
    rawBody: validSigned.rawBody,
  });
  assert.equal(res503Begin.status, 503);

  const falseCompleteHandler = createPaymosWebhookHandler({
    secrets: secret,
    expectedEnvironment: "live",
    now: () => now,
    replayStore: {
      begin: async () => ({ accepted: true, status: "acquired", leaseToken: Buffer.alloc(16, 1) }),
      complete: async () => false,
      release: async () => true,
    },
  });
  const res503Complete = await falseCompleteHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": validSigned.header },
    rawBody: validSigned.rawBody,
  });
  assert.equal(res503Complete.status, 503);

  // [L5] Saturated InMemoryWebhookReplayStore (all active in-flight leases) -> 503 in O(1)
  const satStore = new InMemoryWebhookReplayStore({ maxEntries: 16, leaseTtlSeconds: 600 });
  for (let i = 0; i < 16; i++) {
    assert.equal(satStore.begin(`inflight_${i}`, now).accepted, true);
  }
  const satBegin = satStore.begin("inflight_17", now);
  assert.equal(satBegin.accepted, false);
  assert.equal(satBegin.status, "saturated");

  const satHandler = createPaymosWebhookHandler({
    secrets: secret,
    expectedEnvironment: "live",
    replayStore: satStore,
    now: () => now,
  });
  const res503Sat = await satHandler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": validSigned.header },
    rawBody: validSigned.rawBody,
  });
  assert.equal(res503Sat.status, 503);

  // [H13] bodyTimeoutMs -> 408 Request Timeout via nodeListener
  const timeoutHandler = createPaymosWebhookHandler({
    secrets: secret,
    bodyTimeoutMs: 80,
    now: () => now,
  });
  const fakeReq = new EventEmitter();
  fakeReq.method = "POST";
  fakeReq.url = "/webhook";
  fakeReq.headers = { "content-type": "application/json" };
  fakeReq.pause = () => {};
  fakeReq.destroy = () => {};

  let writtenStatus = 0;
  let writtenBody = "";
  const fakeRes = {
    headersSent: false,
    writeHead(s) {
      writtenStatus = s;
      this.headersSent = true;
    },
    end(b) {
      writtenBody = String(b ?? "");
    },
  };
  await timeoutHandler.nodeListener(fakeReq, fakeRes);
  assert.equal(writtenStatus, 408);
  assert.equal(JSON.parse(writtenBody).code, "request_timeout");
});

test("[M1, M2, M4, M5, M9, L1, L2, L3, L4, L5] Remaining Medium & Low audit regressions", async () => {
  // [M1] Payment channel external_id capped at 128
  const pcResolver = paymosPaymentChannelResolver();
  assert.deepEqual((await pcResolver({ project_id: "prj_1", external_id: "a".repeat(128) })).errors, {});
  assert.ok((await pcResolver({ project_id: "prj_1", external_id: "a".repeat(129) })).errors.external_id);

  // [M2] parseStrictJsonValue string maxBytes check (fixed input.length * 3 > maxBytes)
  assert.throws(() => parseStrictJsonValue(`{"a":"${"x".repeat(50)}"}`, { maxBytes: 32 }), RangeError);

  // [M4] PaymosCheckoutRedirectButton fails closed on missing/empty invoiceId
  const missingIdBtn = PaymosCheckoutRedirectButton({
    invoiceId: "",
    paymentUrl: "https://checkout.paymos.io/invoice/inv_1",
    as: "link",
  });
  assert.equal(missingIdBtn.type, "button");
  assert.equal(missingIdBtn.props.disabled, true);
  assert.equal(missingIdBtn.props["data-paymos-checkout-valid"], "false");

  // [M5] PaymosInvoiceFieldset resolves currency dynamically when selectedCurrency is omitted
  const fieldsetNoCurrency = PaymosInvoiceFieldset({
    register: (name, opts) => ({ name, _rules: opts }),
  });
  const amountCompEl = findEls(fieldsetNoCurrency, (n) => n.type === PaymosAmountInput).at(0);
  assert.ok(amountCompEl);
  const renderedAmount = PaymosAmountInput(amountCompEl.props);
  const inputs = findEls(renderedAmount, (n) => n.type === "input" && n.props?.name === "amount");
  const amtValidate = inputs.at(0).props._rules.validate;
  assert.equal(amtValidate("100", { currency: "JPY" }), true);
  assert.equal(typeof amtValidate("100.5", { currency: "JPY" }), "string");

  // [M9] validateApiPath rejects percent-encoded C0/DEL; rules reject untrimmed oversized input
  assert.throws(() => validateApiPath("/v1/invoices/inv%0a1"), /matrix|traversal/i);
  assert.throws(() => validateApiPath("/v1/invoices/inv%1f1"), /matrix|traversal/i);
  assert.throws(() => validateApiPath("/v1/invoices/inv%7f1"), /matrix|traversal/i);
  assert.equal(typeof paymosExternalOrderIdRules("invoice").validate(" ".repeat(120) + "order-12345", {}), "string");
  assert.equal(typeof paymosClientIdRules().validate(" ".repeat(195) + "client-1", {}), "string");
  assert.equal(typeof paymosCancelReasonRules().validate(" ".repeat(495) + "cancel", {}), "string");

  // [L1] PaymosNetworkSelect has NO duplicate "(TRC20) (TRC20)"
  const netSelect = PaymosNetworkSelect({ kind: "deposit", currency: "USDT" });
  const optLabels = findEls(netSelect, (n) => n.type === "option").map((o) => String(o.props.children));
  assert.ok(optLabels.includes("Tron (TRC20)"));
  assert.ok(!optLabels.some((l) => l.includes("(TRC20) (TRC20)")));
  assert.ok(!optLabels.some((l) => l.includes("(ERC20) (ERC20)")));

  // [L2, L3] Unicode scalar count on title (200 emoji valid, 201 rejected) & int32 quantity + 20-digit unit_amount
  const invRes = paymosInvoiceResolver();
  assert.equal(isCanonicalNonNegativeDecimal18("9".repeat(20) + ".123456789012345678"), true);
  assert.equal(isCanonicalNonNegativeDecimal18("9".repeat(21)), false);

  const okEmoji = await invRes({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord-emoji",
    products: [
      {
        title: "\u{1F600}".repeat(200),
        quantity: 2_147_483_647,
        unit_amount: "12345678901234567890.00",
        description: "\u{1F600}".repeat(2000),
      },
    ],
  });
  assert.deepEqual(okEmoji.errors, {});

  const badEmoji = await invRes({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord-emoji-bad",
    products: [{ title: "\u{1F600}".repeat(201), quantity: 1, unit_amount: "1.00" }],
  });
  assert.ok(badEmoji.errors.products);

  // [L4] validateProblemTypeUri rejects port/userinfo/query; createProblemDetails redacts field
  assert.equal(
    validateProblemTypeUri("https://paymos.io:8443/docs/errors/codes#bad"),
    "https://paymos.io/docs/errors/codes#internal_error",
  );
  assert.equal(
    validateProblemTypeUri("https://user@paymos.io/docs/errors/codes#bad"),
    "https://paymos.io/docs/errors/codes#internal_error",
  );
  assert.equal(
    validateProblemTypeUri("https://paymos.io/docs/errors/codes?leak=1"),
    "https://paymos.io/docs/errors/codes#internal_error",
  );
  const fakeKey = ["sk", "test", "fieldLeak1234567890"].join("_");
  const prob = createProblemDetails({ status: 400, title: "Bad", field: `bad_${fakeKey}` });
  assert.ok(!prob.field.includes(fakeKey));

  // [L5] Complete PAYMOS_NETWORK_CHAIN_IDS map
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.ERC20, 1);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.BEP20, 56);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.POLYGON, 137);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.ARBITRUM, 42161);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.OPTIMISM, 10);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.BASE, 8453);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.AVAX, 43114);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.PLASMA, 9745);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TON, -239);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SOL, -2);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.NEAR, -15);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SUI, -21);
});

test("[R2-H1] Nested SGR stack stripper collapses depth-2..depth-20000 SGRs in O(N) and fails closed beyond budget", () => {
  const nestedRepros = [
    "sk_te\x1b\x1b[\x1b[0m0mMst_SECRET99",
    "sk_te\x1b\x1b[\x1b[\x1b[\x1b[0m0m0m0mMst_SECRET99",
    "sk_te\x1b\x1b[\x1b[\x1b[\x1b[0m0m0m0m[0mst_SECRET99",
    "sk_te\x1bPfoo\x1b\x1b[\x1b[\x1b[\x1b[0m0m0m0m\\st_SECRET99",
    "sk_te\x1b\x9b\x9b\x9b\x9b0m0m0m0mMst_SECRET99",
  ];

  for (const repro of nestedRepros) {
    const redacted = redactSecrets(repro);
    assert.ok(!redacted.includes("SECRET99"), `Nested SGR leaked SECRET99: ${JSON.stringify(repro)} -> ${redacted}`);
    assert.ok(redacted.includes("[REDACTED]"));

    const scrubbed = scrubControlChars(repro);
    assert.ok(!scrubbed.includes("[0mM"), `scrubControlChars left residual [0mM: ${JSON.stringify(scrubbed)}`);
    assert.equal(scrubbed, "sk_test_SECRET99");
  }

  // Depth = 20,000 nested SGR must collapse in single O(N) pass (< 500ms) and redact SECRET99
  const depth20k = `sk_te\x1b${"\x1b[".repeat(20_000)}${"0m".repeat(20_000)}Mst_SECRET99`;
  const t0 = performance.now();
  const red20k = redactSecrets(depth20k);
  const elapsedMs = performance.now() - t0;
  assert.ok(!red20k.includes("SECRET99"), "depth-20000 nested SGR leaked SECRET99");
  assert.ok(red20k.includes("[REDACTED]"));
  assert.ok(elapsedMs < 1500, `depth-20000 SGR took too long (${elapsedMs.toFixed(1)}ms)`);
  assert.equal(scrubControlChars(depth20k), "sk_test_SECRET99");

  // Exceeding MAX_NESTED_SGR_DEPTH (65,536) fails closed to "[REDACTED]"
  const depth70k = `sk_te${"\x1b[".repeat(70_000)}${"0m".repeat(70_000)}st_SECRET99`;
  assert.equal(redactSecrets(depth70k), "[REDACTED]");
  assert.equal(scrubControlChars(depth70k), "[REDACTED]");
});

test("[R2-H2] Auth-header short-token, HMAC-SHA256, and unprefixed quoted-first-token continuations redact while preserving Zero-FP", () => {
  const authBearer = ["Authorization", "Bearer"].join(": ");
  const cases = [
    ['Authorization: Basic ok, id="SECRET99"', "SECRET99"],
    ["Authorization: Basic ok, SECRETTOKEN99", "SECRETTOKEN99"],
    [`${authBearer} ok, id="SECRET99"`, "SECRET99"],
    ['Authorization: Token ok, id="SECRET99"', "SECRET99"],
    ['Authorization: HMAC-SHA256 "", id="SECRET99"', "SECRET99"],
    ['Authorization: HMAC-SHA256 "ok", id="SECRET99"', "SECRET99"],
    ['Authorization: HMAC-SHA256 ok, id="SECRET99"', "SECRET99"],
    ['Basic "ok", id="SECRET99"', "SECRET99"],
  ];

  for (const [input, secret] of cases) {
    const out = redactSecrets(input);
    assert.ok(!out.includes(secret), `Secret leaked for ${JSON.stringify(input)} -> ${out}`);
    assert.ok(out.includes("[REDACTED]"));
  }

  // Zero-FP checks
  assert.equal(
    redactSecrets('WWW-Authenticate: Basic realm = "Paymos"'),
    'WWW-Authenticate: Basic realm = "Paymos"',
  );
  const safeJson = '{"msg":"Basic \\"ok\\"","id":"public-order-456"}';
  assert.equal(redactSecrets(safeJson), safeJson);

  // Base64 `==` or literal `[REDACTED]` prefix inside Authorization header must NOT bypass trailing auth-params
  const b64FollowedBySecret = redactSecrets('Authorization: Basic dXNlcjpwYXNz==, id="SECRET99"');
  assert.equal(b64FollowedBySecret, "Authorization: Basic [REDACTED]");
  const literalRedactedPrefix = redactSecrets('Authorization: Basic [REDACTED], id="SECRET99"');
  assert.equal(literalRedactedPrefix, "Authorization: Basic [REDACTED]");

  // Zero-FP on JSON sibling, next HTTP header line, and unprefixed log line
  const jsonAuthHeader = redactSecrets('{"Authorization":"Basic dXNlcjpwYXNz==","note":"ok"}');
  assert.ok(!jsonAuthHeader.includes("dXNlcjpwYXNz=="));
  assert.ok(jsonAuthHeader.includes('"note":"ok"'));
  const unprefixedBasicB64 = redactSecrets("Basic dXNlcjpwYXNz==, note=ok");
  assert.ok(!unprefixedBasicB64.includes("dXNlcjpwYXNz=="));
  assert.ok(unprefixedBasicB64.includes("note=ok"));
});

test("[R2-H3] Live TCP Slowloris against webhook nodeListener receives HTTP 408 application/problem+json BEFORE socket close", async () => {
  const handler = createPaymosWebhookHandler({
    secrets: "test_r2_slowloris_secret",
    bodyTimeoutMs: 100,
    now: () => 1700000000,
  });

  const server = createServer((req, res) => {
    void handler.nodeListener(req, res);
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const rawResponse = await new Promise((resolve, reject) => {
      const chunks = [];
      const sock = netConnect({ host: "127.0.0.1", port }, () => {
        sock.write(
          "POST /webhook HTTP/1.1\r\n" +
            "Host: 127.0.0.1\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 500\r\n" +
            "\r\n" +
            "{",
        );
        // Deliberately stop sending remaining 499 bytes (Slowloris)
      });
      sock.on("data", (chunk) => chunks.push(chunk));
      sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("close", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("error", (err) => {
        if (chunks.length > 0) resolve(Buffer.concat(chunks).toString("utf8"));
        else reject(err);
      });
      setTimeout(() => {
        sock.destroy();
        reject(new Error("Slowloris TCP test timed out waiting for HTTP 408"));
      }, 3000).unref();
    });

    assert.ok(rawResponse.startsWith("HTTP/1.1 408 "), `Expected HTTP 408 response, got: ${rawResponse}`);
    const lower = rawResponse.toLowerCase();
    assert.ok(lower.includes("content-type: application/problem+json; charset=utf-8"));
    assert.ok(lower.includes("connection: close"));
    const bodyIdx = rawResponse.indexOf("\r\n\r\n");
    assert.ok(bodyIdx > 0);
    const problem = JSON.parse(rawResponse.slice(bodyIdx + 4));
    assert.equal(problem.status, 408);
    assert.equal(problem.code, "request_timeout");
  } finally {
    await new Promise((done) => server.close(() => done()));
  }
});

test("[R2-M1] listPaymentChannels validates PaymentChannelStatus enum and accepts repeated status arrays", async () => {
  assert.deepEqual([...PAYMOS_PAYMENT_CHANNEL_STATUSES], ["active", "blocked", "provisioning"]);
  assert.equal(isPaymosPaymentChannelStatus("active"), true);
  assert.equal(isPaymosPaymentChannelStatus("blocked"), true);
  assert.equal(isPaymosPaymentChannelStatus("provisioning"), true);
  assert.equal(isPaymosPaymentChannelStatus("bogus_invalid_status"), false);

  let lastSearch = "";
  const mock = await startLoopback((req, res) => {
    lastSearch = new URL(req.url, "http://127.0.0.1").search;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ items: [] }));
  });

  try {
    const client = createPaymosServerBffClient({
      payment: { apiKey: "pk_test_1", apiSecret: "sk_test_1" },
      baseUrl: mock.baseUrl,
      allowLoopbackHttpForTesting: true,
      maxRetries: 0,
    });

    await assert.rejects(() => client.listPaymentChannels({ status: "bogus_invalid_status" }), /payment channel status/i);
    await assert.rejects(() => client.listPaymentChannels({ status: ["active", "active"] }), /Duplicate/i);

    await client.listPaymentChannels({ status: ["blocked", "active"] });
    assert.equal(lastSearch, "?status=active&status=blocked");
  } finally {
    await mock.close();
  }
});

test("[R2-L1] invoice.* webhook omitting data.status still reconciles against previousInvoiceState", async () => {
  const now = 1700000200;
  const secret = "test_r2_l1_secret";
  const states = new Map([
    ["inv_l1_paid", { invoice_id: "inv_l1_paid", status: "paid", is_test: false, updated_at: 1700000100 }],
    ["inv_l1_wait", { invoice_id: "inv_l1_wait", status: "awaiting_payment", is_test: false, updated_at: 1700000100 }],
    ["inv_l1_conf", { invoice_id: "inv_l1_conf", status: "confirming", is_test: false, updated_at: 1700000100 }],
  ]);

  let lastReconciled = null;
  const handler = createPaymosWebhookHandler({
    secrets: secret,
    expectedEnvironment: "live",
    now: () => now,
    getInvoiceState: (id) => states.get(id) ?? null,
    onEvent: async (_env, ctx) => {
      lastReconciled = ctx.reconciledInvoice ?? null;
    },
  });

  // 1. Regressing terminal `paid` -> `awaiting_payment` with OMITTED data.status MUST fail 400!
  const regressed = createSignedTestWebhook({
    secret,
    timestamp: now,
    payload: {
      event_id: "evt_l1_regress",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: now,
      data: { invoice_id: "inv_l1_paid", is_test: false },
    },
  });
  const resRegress = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": regressed.header },
    rawBody: regressed.rawBody,
  });
  assert.equal(resRegress.status, 400);

  // 2. Cancelling `awaiting_payment` with OMITTED data.status MUST fail 400!
  const badCancel = createSignedTestWebhook({
    secret,
    timestamp: now,
    payload: {
      event_id: "evt_l1_cancel",
      event_type: "invoice.cancelled",
      version: 1,
      occurred_at: now,
      data: { invoice_id: "inv_l1_wait", is_test: false },
    },
  });
  const resCancel = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": badCancel.header },
    rawBody: badCancel.rawBody,
  });
  assert.equal(resCancel.status, 400);

  // 3. Valid progression `confirming` -> `paid` with OMITTED data.status succeeds & reconciles inferred status!
  const okPaid = createSignedTestWebhook({
    secret,
    timestamp: now,
    payload: {
      event_id: "evt_l1_ok",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: now,
      data: { invoice_id: "inv_l1_conf", is_test: false },
    },
  });
  const resOk = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": okPaid.header },
    rawBody: okPaid.rawBody,
  });
  assert.equal(resOk.status, 200);
  assert.equal(lastReconciled?.status, "paid");
});

// ---------------------------------------------------------------------------
// Round-3 Audit Regressions: [H1] quoted whitespace auth values, [H2] embedded
// 2-byte ESC inside CSI, [H3] VT500-aborted control strings (O(N))
// ---------------------------------------------------------------------------

test("[R3-H1] Quoted Authorization values with interior whitespace redact cleanly while keeping WWW-Authenticate & JSON siblings Zero-FP", () => {
  const authBearer = ["Authorization", "Bearer"].join(": ");
  const cases = [
    ['Authorization: Basic "ok SECRET2"', ["SECRET2"]],
    [`${authBearer} "ok SECRET2"`, ["SECRET2"]],
    ['Authorization: HMAC-SHA256 "ok SECRET2"', ["SECRET2"]],
    ['Authorization: Basic "ok SECRET2", id="SECRET3"', ["SECRET2", "SECRET3"]],
    ['Authorization: Basic "ok SECRET2', ["SECRET2"]],
  ];
  for (const [input, secrets] of cases) {
    const out = redactSecrets(input);
    for (const secret of secrets) {
      assert.ok(!out.includes(secret), `Secret ${secret} leaked for ${JSON.stringify(input)} -> ${out}`);
    }
    assert.ok(out.includes("[REDACTED]"));
  }

  // JSON-embedded quoted auth values with spaces & trailing params MUST redact secret AND keep JSON sibling!
  const jsonQuoted = '{"Authorization": "Basic \\"ok SECRET2\\"", "public": "hello"}';
  const jsonQuotedOut = redactSecrets(jsonQuoted);
  assert.ok(!jsonQuotedOut.includes("SECRET2"), `Leaked in JSON: ${jsonQuotedOut}`);
  assert.ok(jsonQuotedOut.includes('"public": "hello"'), `Swallowed JSON sibling: ${jsonQuotedOut}`);

  const jsonQuotedWithParam = '{"Authorization": "Basic \\"ok SECRET2\\", id=\\"SECRET3\\"", "public": "hello"}';
  const jsonQuotedWithParamOut = redactSecrets(jsonQuotedWithParam);
  assert.ok(!jsonQuotedWithParamOut.includes("SECRET2"));
  assert.ok(!jsonQuotedWithParamOut.includes("SECRET3"));
  assert.ok(jsonQuotedWithParamOut.includes('"public": "hello"'));

  // Empty scheme inside JSON string must NOT eat closing JSON quote / sibling
  const jsonEmptyBasic = '{"Authorization": "Basic ", "public": "hello"}';
  assert.equal(redactSecrets(jsonEmptyBasic), jsonEmptyBasic);

  // Zero-FP checks remain untouched
  assert.equal(
    redactSecrets('WWW-Authenticate: Basic realm = "Paymos"'),
    'WWW-Authenticate: Basic realm = "Paymos"',
  );
  assert.equal(
    redactSecrets('{"msg":"Basic \\"ok\\"","id":"public-order-456"}'),
    '{"msg":"Basic \\"ok\\"","id":"public-order-456"}',
  );
});

test("[R3-H2] Embedded 2-byte ESC inside CSI collapses in O(N) without leaking secrets or leaving [31m fragments", () => {
  const probes = [
    "sk_te\x1b[3\x1bM1mst_SECRET99",
    "sk_te\x1b[3\x1b\x1b[0mM1mst_SECRET99",
    "sk_te\x1b[3\x1b\x00M1mst_SECRET99",
    "sk_te\x1b[3\x1bM1;4\x1b7mst_SECRET99",
    "sk_te\x1b\x1bM[0mst_SECRET99",
  ];
  for (const input of probes) {
    const scrubbed = scrubControlChars(input);
    assert.equal(scrubbed, "sk_test_SECRET99", `scrubControlChars left residue for ${JSON.stringify(input)}: ${JSON.stringify(scrubbed)}`);
    const redacted = redactSecrets(input);
    assert.ok(!redacted.includes("SECRET99"), `redactSecrets leaked for ${JSON.stringify(input)}: ${redacted}`);
    assert.ok(!redacted.includes("[31m"));
  }
});

test("[R3-H3] VT500-aborted control strings (SGR, CAN, SUB, ST) redact outer & inner secrets cleanly in O(N)", () => {
  const outerProbes = [
    "sk_te\x1bPfoo\x1b[0mst_SECRET99",
    "sk_te\x1b_foo\x1b[0mst_SECRET99",
    "sk_te\x1b^foo\x1b[0mst_SECRET99",
    "sk_te\x1bXfoo\x1b[0mst_SECRET99",
    "sk_te\x1b]0;foo\x1b[0mst_SECRET99",
    "sk_te\x1bPfoo\x18st_SECRET99",
    "sk_te\x1bPfoo\x1ast_SECRET99",
    "sk_te\x1bPfoo\x1b[0m\x1b\\st_SECRET99",
    "sk_te\x1bPfoo\x1b[\x1b[0m0mst_SECRET99",
    "sk_te\x90foo\x1b[0mst_SECRET99",
    "sk_te\x9d0;foo\x1b[0mst_SECRET99",
  ];
  for (const input of outerProbes) {
    const scrubbed = scrubControlChars(input);
    assert.equal(scrubbed, "sk_test_SECRET99", `scrubControlChars failed on ${JSON.stringify(input)}: ${JSON.stringify(scrubbed)}`);
    const redacted = redactSecrets(input);
    assert.ok(!redacted.includes("SECRET99"), `redactSecrets leaked on ${JSON.stringify(input)}: ${redacted}`);
    assert.ok(!redacted.includes("Pfoo"));
  }

  // Secrets INSIDE an aborted DCS/OSC body must STILL be redacted!
  const innerSecret = ["sk_live_", "SECRET99"].join("");
  const innerProbes = [
    `\x1b]0;${innerSecret}\x1b[0m`,
    `\x1bP${innerSecret}\x1b[0m`,
    `\x1b]0;sk_li\x1b[0mve_SECRET99\x1b[0m`,
  ];
  for (const input of innerProbes) {
    const redacted = redactSecrets(input);
    assert.ok(!redacted.includes("SECRET99"), `Inner aborted control-string secret leaked: ${redacted}`);
  }

  // Strictly O(N) on adversarial repeated aborted DCS/SGR floods
  const floods = [
    "\x1bP\x1b\x1b[0m".repeat(20_000),
    "\x1bP\x1b[0m".repeat(20_000),
    `\x1bP${"\x1b[0m".repeat(20_000)}`,
  ];
  for (const flood of floods) {
    const t0 = performance.now();
    const out = redactSecrets(flood);
    const scrubbed = scrubControlChars(flood);
    const elapsed = performance.now() - t0;
    assert.equal(typeof out, "string");
    assert.equal(typeof scrubbed, "string");
    assert.ok(elapsed < 1500, `Aborted control-string flood took ${elapsed.toFixed(1)}ms`);
  }
});
