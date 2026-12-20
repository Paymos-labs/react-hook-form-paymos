import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

import {
  createPaymosServerBffClient,
  createPaymosWebhookHandler,
  createSignedTestWebhook,
  InMemoryWebhookReplayStore,
  PaymosHttpError,
  PaymosMerchantSigner,
  validateApiPath,
} from "../dist/esm/server.js";

const TEST_PAY_KEY = "pk_test_bff_key";
const TEST_PAY_SECRET = "sk_test_bff_secret";
const TEST_OUT_KEY = "rk_test_bff_key";
const TEST_OUT_SECRET = "rs_test_bff_secret";
const TEST_WH_SECRET = "test_webhook_signing_secret_primary";
const TEST_WH_SECRET_ROTATED = "test_webhook_signing_secret_secondary";

function startLoopbackServer(handler) {
  return new Promise((resolve) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

test("PaymosMerchantSigner & validateApiPath reject matrix params (;/ %3B), traversal, /v1/time, scope/env mismatches", () => {
  // Matrix params `;` and `%3B` / `%3b` MUST be rejected
  assert.throws(() => validateApiPath("/v1/invoices;foo=bar"), /matrix/i);
  assert.throws(() => validateApiPath("/v1/invoices%3Bfoo=bar"), /matrix/i);
  assert.throws(() => validateApiPath("/v1/invoices/inv_1%3badmin=1"), /matrix/i);
  assert.throws(() => validateApiPath("/v1/../admin"), /traversal|start with/i);
  assert.throws(() => validateApiPath("/v1/invoices/%2e%2e/balances"), /matrix|traversal/i);
  assert.throws(() => validateApiPath("/v1/time"), /unsigned/i);

  const paySigner = new PaymosMerchantSigner({ apiKey: TEST_PAY_KEY, apiSecret: TEST_PAY_SECRET });
  assert.equal(paySigner.scope, "payment");
  assert.equal(paySigner.environment, "test");
  assert.ok(!paySigner.toString().includes(TEST_PAY_SECRET));
  assert.ok(!JSON.stringify(paySigner).includes(TEST_PAY_SECRET));

  // Payment key cannot sign /v1/withdrawals
  assert.throws(() => paySigner.sign({ method: "POST", path: "/v1/withdrawals", body: "{}" }), /Payout/i);

  // Payout key cannot sign /v1/invoices
  const outSigner = new PaymosMerchantSigner({ apiKey: TEST_OUT_KEY, apiSecret: TEST_OUT_SECRET });
  assert.throws(() => outSigner.sign({ method: "POST", path: "/v1/invoices", body: "{}" }), /Payment/i);

  // Live key cannot sign /v1/sandbox/*
  const liveSigner = new PaymosMerchantSigner({
    apiKey: "pk_live_unit",
    apiSecret: ["sk", "live", "unit"].join("_"),
  });
  assert.throws(
    () => liveSigner.sign({ method: "POST", path: "/v1/sandbox/invoices/inv_1/simulate-payment" }),
    /Sandbox/i,
  );
});

test("PaymosServerBffClient: all BFF endpoints, confirmed_from binding across page 2+, unsigned /v1/time, top-level /v1/balances array, proxy bypass & SSRF guards", async () => {
  const seenRequests = [];

  const mock = await startLoopbackServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const url = new URL(req.url, "http://127.0.0.1");
      seenRequests.push({
        method: req.method,
        pathname: url.pathname,
        search: url.search,
        headers: req.headers,
        body: bodyStr,
      });

      if (url.pathname === "/v1/time") {
        // Unsigned endpoint: MUST have zero Authorization & zero X-Request-Timestamp
        assert.equal(req.headers.authorization, undefined);
        assert.equal(req.headers["x-request-timestamp"], undefined);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ server_time: 1700000123 }));
        return;
      }

      if (url.pathname === "/v1/balances") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify([{ currency: "USDT", available: "120.50" }]));
        return;
      }

      if (url.pathname === "/v1/invoices" && req.method === "POST") {
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_bff_1",
            status: "awaiting_client",
            payment_url: "https://checkout.paymos.io/invoice/inv_bff_1",
          }),
        );
        return;
      }

      if (url.pathname === "/v1/invoices/inv_bff_1/cancel" && req.method === "POST") {
        const parsed = JSON.parse(bodyStr);
        assert.equal(parsed.reason, "Customer cancelled");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ invoice_id: "inv_bff_1", status: "cancelled" }));
        return;
      }

      if (url.pathname === "/v1/withdrawals" && req.method === "POST") {
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "wdr_bff_1", status: "created" }));
        return;
      }

      if (url.pathname === "/v1/withdrawals/wdr_bff_1/cancel" && req.method === "POST") {
        const parsed = JSON.parse(bodyStr);
        assert.equal(parsed.reason, "Duplicate payout");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "wdr_bff_1", status: "cancelled" }));
        return;
      }

      if (url.pathname === "/v1/refunds" && req.method === "POST") {
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ withdrawal_id: "wdr_ref_1", mode: "full", status: "created" }));
        return;
      }

      if (url.pathname === "/v1/payment-channels" && req.method === "POST") {
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "pch_1", project_id: "prj_1", external_id: "user-1" }));
        return;
      }

      if (url.pathname === "/v1/payment-channel-deposits") {
        // Verify confirmed_from (Unix seconds) is strictly bound across page 1, page 2, and page 3!
        assert.equal(url.searchParams.get("confirmed_from"), "1700000000");
        const cursor = url.searchParams.get("cursor");
        if (!cursor) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ items: [{ id: "dep_1" }], next_cursor: "cur_2" }));
          return;
        }
        if (cursor === "cur_2") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ items: [{ id: "dep_2" }], next_cursor: "cur_3" }));
          return;
        }
        if (cursor === "cur_3") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ items: [{ id: "dep_3" }], next_cursor: "cur_done" }));
          return;
        }
        if (cursor === "cur_loop") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ items: [{ id: "dep_loop" }], next_cursor: "cur_loop" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ items: [], next_cursor: "cur_done" }));
        return;
      }

      if (url.pathname === "/v1/invoices/inv_redirect") {
        res.writeHead(302, { Location: "https://evil.example/steal" });
        res.end();
        return;
      }

      if (url.pathname === "/v1/invoices/inv_huge") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("x".repeat(1_100_000));
        return;
      }

      res.writeHead(404, { "Content-Type": "application/problem+json" });
      res.end(
        JSON.stringify({
          type: "https://paymos.io/docs/errors/codes#not_found",
          title: "Not Found",
          status: 404,
          code: "not_found",
          detail: "Invoice not found.",
        }),
      );
    });
  });

  // Set hostile proxy environment variables to verify direct socket proxy bypass
  const prevHttpProxy = process.env.HTTP_PROXY;
  const prevHttpsProxy = process.env.HTTPS_PROXY;
  process.env.HTTP_PROXY = "http://127.0.0.1:1";
  process.env.HTTPS_PROXY = "http://127.0.0.1:1";

  try {
    // SSRF host lock rejects untrusted baseUrl
    assert.throws(() => createPaymosServerBffClient({ baseUrl: "https://evil.example" }), /Untrusted/i);
    assert.throws(() => createPaymosServerBffClient({ baseUrl: "http://169.254.169.254" }), /Untrusted/i);

    const client = createPaymosServerBffClient({
      payment: { apiKey: TEST_PAY_KEY, apiSecret: TEST_PAY_SECRET },
      payout: { apiKey: TEST_OUT_KEY, apiSecret: TEST_OUT_SECRET },
      baseUrl: mock.baseUrl,
      allowLoopbackHttpForTesting: true,
      maxRetries: 0,
    });

    const serverTime = await client.getServerTime();
    assert.equal(serverTime.server_time, 1700000123);

    const balances = await client.getBalances();
    assert.equal(Array.isArray(balances), true);
    assert.equal(balances.at(0).currency, "USDT");

    const inv = await client.createInvoice({
      project_id: "prj_1",
      amount: "49.99",
      currency: "USD",
      external_order_id: "ord-bff-1",
    });
    assert.equal(inv.invoice_id, "inv_bff_1");

    const cancelledInv = await client.cancelInvoice("inv_bff_1", "Customer cancelled");
    assert.equal(cancelledInv.status, "cancelled");

    const wd = await client.createWithdrawal({
      amount: "10.00",
      currency: "USDT",
      network: "TRC20",
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      external_order_id: "wdr-bff-1",
    });
    assert.equal(wd.id, "wdr_bff_1");

    const cancelledWd = await client.cancelWithdrawal("wdr_bff_1", "Duplicate payout");
    assert.equal(cancelledWd.status, "cancelled");

    const ref = await client.createRefund({
      invoice_id: "inv_bff_1",
      mode: "full",
      external_order_id: "ref-bff-1",
    });
    assert.equal(ref.mode, "full");

    const ch = await client.createPaymentChannel({ project_id: "prj_1", external_id: "user-1" });
    assert.equal(ch.id, "pch_1");

    // Multi-page payment channel deposit pagination binding confirmed_from (Unix seconds) across page 2+
    const allDeps = await client.listPaymentChannelDeposits(
      { confirmed_from: 1700000000, limit: 1 },
      { paginateAll: true },
    );
    assert.deepEqual(
      allDeps.items.map((d) => d.id),
      ["dep_1", "dep_2", "dep_3"],
    );
    assert.equal(allDeps.next_cursor, "cur_done");

    // Repeated cursor on non-empty page rejected
    await assert.rejects(
      () =>
        client.listPaymentChannelDeposits(
          { confirmed_from: 1700000000, cursor: "cur_loop" },
          { paginateAll: true },
        ),
      /Repeated pagination cursor/i,
    );

    // 3xx redirect blocked
    await assert.rejects(() => client.getInvoice("inv_redirect"), (err) => {
      assert.ok(err instanceof PaymosHttpError);
      assert.equal(err.code, "unexpected_redirect");
      return true;
    });

    // > 1 MiB upstream response blocked
    await assert.rejects(() => client.getInvoice("inv_huge"), (err) => {
      assert.ok(err instanceof PaymosHttpError);
      assert.equal(err.code, "response_too_large");
      return true;
    });

    // RFC 9457 error formatting
    try {
      await client.getInvoice("inv_missing");
      assert.fail("Expected 404 PaymosHttpError");
    } catch (caught) {
      const formatted = client.toProblemDetailsResponse(caught);
      assert.equal(formatted.status, 404);
      assert.equal(formatted.headers["content-type"], "application/problem+json; charset=utf-8");
      assert.equal(formatted.problem.code, "not_found");
    }
  } finally {
    if (prevHttpProxy === undefined) delete process.env.HTTP_PROXY;
    else process.env.HTTP_PROXY = prevHttpProxy;
    if (prevHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
    else process.env.HTTPS_PROXY = prevHttpsProxy;
    await mock.close();
  }
});

test("createPaymosWebhookHandler: exact 405->413->415->400->401->403->409 precedence, 128-bit lease tokens, checkout URLs & reorg/paid_late", async () => {
  const now = 1700000000;
  const invoiceStates = new Map();
  const receivedEvents = [];
  const replayStore = new InMemoryWebhookReplayStore({ ttlSeconds: 3600, maxEntries: 64 });

  const handler = createPaymosWebhookHandler({
    secrets: [TEST_WH_SECRET, TEST_WH_SECRET_ROTATED],
    expectedEnvironment: "live",
    replayStore,
    now: () => now,
    getInvoiceState: (id) => invoiceStates.get(id) ?? null,
    onEvent: async (envelope, ctx) => {
      receivedEvents.push(envelope);
      if (ctx.reconciledInvoice) {
        invoiceStates.set(ctx.reconciledInvoice.invoice_id, ctx.reconciledInvoice);
      }
    },
  });

  // 1. 405 Method Not Allowed BEFORE body read (including X-HTTP-Method* & _method query)
  let bodyWasRead = false;
  for (const req of [
    { method: "GET", url: "/webhook", headers: {} },
    { method: "POST", url: "/webhook", headers: { "x-http-method-override": "DELETE" } },
    { method: "POST", url: "/webhook", headers: { "x-http-method": "PUT" } },
    { method: "POST", url: "/webhook?_method=DELETE", headers: {} },
  ]) {
    const res = await handler.handleHttpRequest({
      ...req,
      readBody: async () => {
        bodyWasRead = true;
        return Buffer.alloc(0);
      },
    });
    assert.equal(res.status, 405);
    assert.equal(res.headers.allow, "POST");
    assert.equal(res.headers["content-type"], "application/problem+json; charset=utf-8");
    assert.equal(bodyWasRead, false, "Body MUST NOT be read on 405");
  }

  // 2. 413 Payload Too Large BEFORE 415 (even with wrong Content-Type & gzip Content-Encoding!)
  const res413 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "text/plain",
      "content-encoding": "gzip",
    },
    rawBody: Buffer.alloc(1_048_577, 0x61),
  });
  assert.equal(res413.status, 413);

  // 3. 415 Unsupported Media Type (gzip encoding, text/plain, charset=latin1)
  for (const headers of [
    { "content-type": "application/json", "content-encoding": "gzip" },
    { "content-type": "text/plain; charset=utf-8" },
    { "content-type": "application/json; charset=latin1" },
  ]) {
    const res415 = await handler.handleHttpRequest({
      method: "POST",
      url: "/webhook",
      headers,
      rawBody: "{}",
    });
    assert.equal(res415.status, 415);
  }

  // 4. 400 on unexpected query string & duplicate X-Webhook-Signature
  const signedValid = createSignedTestWebhook({
    secret: TEST_WH_SECRET_ROTATED,
    timestamp: now,
    payload: {
      event_id: "evt_confirming_1",
      event_type: "invoice.confirming",
      version: 1,
      occurred_at: now,
      data: {
        invoice_id: "inv_wh_1",
        status: "confirming",
        is_test: false,
        payment_url: "https://checkout.paymos.io/invoice/inv_wh_1",
      },
    },
  });

  const resQuery400 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook?foo=bar",
    headers: {
      "content-type": "application/json; charset=utf-8",
      "x-webhook-signature": signedValid.header,
    },
    rawBody: signedValid.rawBody,
  });
  assert.equal(resQuery400.status, 400);

  const resDupSig400 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": [signedValid.header, signedValid.header],
    },
    rawBody: signedValid.rawBody,
  });
  assert.equal(resDupSig400.status, 400);

  // 5. 401 on missing / wrong signature
  const res401 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": `t=${now},v1=${"0".repeat(64)}`,
    },
    rawBody: signedValid.rawBody,
  });
  assert.equal(res401.status, 401);

  // 6. 403 on is_test environment mismatch (sandbox event sent to live endpoint)
  const sandboxSigned = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: now,
    payload: {
      event_id: "evt_sandbox_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: now,
      data: { invoice_id: "inv_sbx_1", status: "paid", is_test: true },
    },
  });
  const res403 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": sandboxSigned.header,
    },
    rawBody: sandboxSigned.rawBody,
  });
  assert.equal(res403.status, 403);

  // 7. 400 on payment_url present on NON-invoice event
  const badNonInvUrl = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: now,
    payload: {
      event_id: "evt_wd_url",
      event_type: "withdrawal.completed",
      version: 1,
      occurred_at: now,
      data: {
        withdrawal_id: "wdr_1",
        is_test: false,
        payment_url: "https://checkout.paymos.io/invoice/inv_wh_1",
      },
    },
  });
  const resNonInv400 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": badNonInvUrl.header,
    },
    rawBody: badNonInvUrl.rawBody,
  });
  assert.equal(resNonInv400.status, 400);

  // 8. 200 valid delivery -> 409 replay on duplicate event_id
  const res200 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "application/json; charset=utf-8",
      "content-encoding": "identity",
      "x-webhook-signature": signedValid.header,
    },
    rawBody: signedValid.rawBody,
  });
  assert.equal(res200.status, 200);
  assert.equal(invoiceStates.get("inv_wh_1").status, "confirming");

  const res409 = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": signedValid.header,
    },
    rawBody: signedValid.rawBody,
  });
  assert.equal(res409.status, 409);

  // 9. Valid reorg rewind: confirming -> awaiting_payment
  const reorgSigned = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: now,
    payload: {
      event_id: "evt_reorg_1",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: now + 5,
      data: { invoice_id: "inv_wh_1", status: "awaiting_payment", is_test: false },
    },
  });
  const resReorg = await handler.handleHttpRequest({
    method: "POST",
    url: "/webhook",
    headers: { "content-type": "application/json", "x-webhook-signature": reorgSigned.header },
    rawBody: reorgSigned.rawBody,
  });
  assert.equal(resReorg.status, 200);
  assert.equal(invoiceStates.get("inv_wh_1").status, "awaiting_payment");

  // 10. Expired + valid paid_late_at >= expires_at -> write-once overwrite rejected 400
  const expiredSigned = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: now,
    payload: {
      event_id: "evt_exp_1",
      event_type: "invoice.expired",
      version: 1,
      occurred_at: now + 10,
      data: {
        invoice_id: "inv_wh_1",
        status: "expired",
        is_test: false,
        expires_at: now + 10,
      },
    },
  });
  assert.equal(
    (
      await handler.handleHttpRequest({
        method: "POST",
        url: "/webhook",
        headers: { "content-type": "application/json", "x-webhook-signature": expiredSigned.header },
        rawBody: expiredSigned.rawBody,
      })
    ).status,
    200,
  );

  const paidLateSigned = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: now,
    payload: {
      event_id: "evt_late_1",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: now + 20,
      data: {
        invoice_id: "inv_wh_1",
        status: "expired",
        is_test: false,
        expires_at: now + 10,
        paid_late_at: now + 20,
      },
    },
  });
  assert.equal(
    (
      await handler.handleHttpRequest({
        method: "POST",
        url: "/webhook",
        headers: { "content-type": "application/json", "x-webhook-signature": paidLateSigned.header },
        rawBody: paidLateSigned.rawBody,
      })
    ).status,
    200,
  );

  // Attempting to overwrite write-once paid_late_at MUST fail with 400
  const paidLateOverwrite = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: now,
    payload: {
      event_id: "evt_late_2",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: now + 30,
      data: {
        invoice_id: "inv_wh_1",
        status: "expired",
        is_test: false,
        expires_at: now + 10,
        paid_late_at: now + 30,
      },
    },
  });
  assert.equal(
    (
      await handler.handleHttpRequest({
        method: "POST",
        url: "/webhook",
        headers: { "content-type": "application/json", "x-webhook-signature": paidLateOverwrite.header },
        rawBody: paidLateOverwrite.rawBody,
      })
    ).status,
    400,
  );

  // 11. 128-bit CSPRNG lease token ownership verification on InMemoryWebhookReplayStore
  const lease = replayStore.begin("evt_lease_test", now);
  assert.equal(lease.accepted, true);
  assert.equal(lease.leaseToken.byteLength, 16);
  const forgedToken = randomBytes(16);
  assert.equal(replayStore.complete("evt_lease_test", forgedToken, now), false);
  assert.equal(replayStore.release("evt_lease_test", forgedToken), false);
  assert.equal(replayStore.begin("evt_lease_test", now).status, "in_flight");
  assert.equal(replayStore.complete("evt_lease_test", lease.leaseToken, now), true);
  assert.equal(replayStore.begin("evt_lease_test", now).status, "processed");
});
