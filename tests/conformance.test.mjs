import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  applyPaymosProblemToForm,
  parseProblemDetails,
  paymosInvoiceResolver,
  paymosRefundResolver,
  validateCheckoutUrl,
  validateDestinationAddress,
} from "../dist/esm/index.js";
import {
  signPaymosRequest,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/esm/server.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const contractPath = resolve(__dirname, "fixtures", "contract.json");
const contractText = readFileSync(contractPath, "utf8");
const contractNormalizedBytes = Buffer.from(contractText.replace(/\r\n/g, "\n"), "utf8");
const contract = JSON.parse(contractText);

const EXPECTED_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

test("contract.json fixture matches canonical SHA-256 byte-for-byte", () => {
  const actual = createHash("sha256").update(contractNormalizedBytes).digest("hex");
  assert.equal(actual, EXPECTED_CONTRACT_SHA256);
  assert.equal(contract.schema, 1);
  assert.equal(contract.base_url, "https://api.paymos.io");
});

test("vector 1: post_signing matches canonical HMAC-SHA256 signature and Authorization header", () => {
  const v = contract.vectors.post_signing;
  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
    timestamp: v.timestamp,
  });
  assert.equal(signed.bodyHash, v.body_sha256);
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
  assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
  assert.equal(signed.headers.Authorization, v.authorization);
  assert.ok(signed.headers["User-Agent"].startsWith(contract.user_agent_prefix));
});

test("vector 2: post_empty_body_signing uses empty string bodyHash (never sha256(''))", () => {
  const v = contract.vectors.post_empty_body_signing;
  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
    timestamp: v.timestamp,
  });
  assert.equal(signed.bodyHash, "");
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
});

test("vector 3: get_query_signing canonicalizes RFC 3986 query before sorting", () => {
  const v = contract.vectors.get_query_signing;
  // Pass unsorted query params to prove RFC 3986 encode-before-sort produces the exact canonical string
  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: {
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    },
    timestamp: v.timestamp,
  });
  assert.equal(signed.query, v.query);
  assert.equal(signed.signature, v.signature);
});

test("vectors 4-19: all 16 ton_webhooks vectors verify and match expected fields + TON address checks", () => {
  const ton = contract.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    const verified = verifyPaymosWebhook({
      rawBody: vec.raw_body,
      signatureHeader: vec.header,
      secrets: ton.secret,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
    });
    assert.equal(verified.envelope.event_id, vec.event_id, `event_id mismatch for ${vec.name}`);
    assert.equal(verified.envelope.event_type, vec.event_type, `event_type mismatch for ${vec.name}`);
    assert.equal(verified.envelope.version, vec.version, `version mismatch for ${vec.name}`);

    for (const assertion of vec.expect) {
      let cursor = verified.envelope.data;
      for (const segment of assertion.path) {
        assert.ok(cursor && typeof cursor === "object", `missing segment ${segment} in ${vec.name}`);
        cursor = cursor[segment];
      }
      assert.equal(cursor, assertion.value, `${vec.name}: ${assertion.path.join(".")}`);

      // Verify our pure browser-safe TON address validator accepts every TON destination/payment address in contract.json
      const lastSeg = assertion.path.at(-1);
      if (lastSeg === "destination_address" || lastSeg === "address") {
        const addrCheck = validateDestinationAddress(cursor, "TON");
        assert.equal(addrCheck.valid, true, `TON address rejected for ${vec.name}: ${cursor}`);
      }
    }
  }
});

test("vector 16: webhook dual-v1 rotation header verifies in constant time", () => {
  const w = contract.vectors.webhook;
  const sigRes = verifyPaymosWebhookSignature({
    rawBody: w.raw_body,
    signatureHeader: w.header,
    secrets: w.secret,
    nowSeconds: w.now,
    toleranceSeconds: w.tolerance_seconds,
  });
  assert.equal(sigRes.valid, true);
  assert.equal(sigRes.timestamp, w.timestamp);
  assert.equal(sigRes.matchedSecretIndex, 0);

  const verified = verifyPaymosWebhook({
    rawBody: w.raw_body,
    signatureHeader: w.header,
    secrets: ["wrong-secret-first", w.secret],
    nowSeconds: w.now,
    toleranceSeconds: w.tolerance_seconds,
  });
  assert.equal(verified.matchedSecretIndex, 1);
  assert.equal(verified.envelope.event_id, "evt_123");
  assert.equal(verified.envelope.data.invoice_id, "inv_123");
});

test("vectors 17-18: problem_details flat and multi vectors parse and map cleanly onto RHF setError", () => {
  const flatVec = contract.vectors.problem_details.flat;
  const parsedFlat = parseProblemDetails(flatVec);
  assert.ok(parsedFlat);
  assert.equal(parsedFlat.status, 409);
  assert.equal(parsedFlat.code, "conflict");
  assert.equal(parsedFlat.field, "client_request_id");

  const flatCalls = [];
  const flatResult = applyPaymosProblemToForm(flatVec, (name, error, opts) => {
    flatCalls.push({ name, error, opts });
  });
  assert.deepEqual(flatResult.mappedFields, ["client_request_id"]);
  assert.equal(flatResult.rootErrorSet, true);
  assert.equal(flatCalls.at(0).name, "client_request_id");
  assert.equal(flatCalls.at(0).error.type, "conflict");
  assert.equal(flatCalls.at(0).error.message, "Conflict.");
  assert.equal(flatCalls.at(1).name, "root.paymos");

  const multiVec = contract.vectors.problem_details.multi;
  const parsedMulti = parseProblemDetails(multiVec);
  assert.ok(parsedMulti);
  assert.equal(parsedMulti.status, 400);
  assert.equal(parsedMulti.code, "validation_failed");
  assert.equal(parsedMulti.errors?.length, 1);

  const multiCalls = [];
  const multiResult = applyPaymosProblemToForm(multiVec, (name, error, opts) => {
    multiCalls.push({ name, error, opts });
  });
  assert.deepEqual(multiResult.mappedFields, ["address"]);
  assert.equal(multiCalls.at(0).name, "address");
  assert.equal(multiCalls.at(0).error.type, "field_required");
  assert.equal(multiCalls.at(0).error.message, "Required.");
  assert.equal(multiCalls.at(1).name, "root.paymos");
});

test("vector 19: invoices product vectors (single, multi, legacy, null) pass paymosInvoiceResolver & checkout URL check", async () => {
  const resolver = paymosInvoiceResolver();
  const inv = contract.vectors.invoices;

  for (const key of [
    "create_single_product",
    "create_multi_product",
    "legacy_without_products",
    "null_products",
  ]) {
    const entry = inv[key];
    const res = await resolver(entry.body);
    assert.deepEqual(res.errors, {}, `Unexpected errors for invoice vector ${key}`);
    assert.equal(res.values.project_id, entry.body.project_id);
    assert.equal(res.values.amount, entry.body.amount);
    assert.equal(res.values.currency, entry.body.currency);
    assert.equal(res.values.external_order_id, entry.body.external_order_id);

    const urlCheck = validateCheckoutUrl(entry.response.payment_url, entry.response.invoice_id);
    assert.equal(urlCheck.valid, true, `Checkout URL check failed for ${key}`);
  }
});

test("vector 20: refunds create, overpayment, and rejected_fields match paymosRefundResolver", async () => {
  const resolver = paymosRefundResolver();
  const ref = contract.vectors.refunds;

  const fullRes = await resolver(ref.create.body);
  assert.deepEqual(fullRes.errors, {});
  assert.equal(fullRes.values.mode, "full");

  const overRes = await resolver(ref.overpayment.body);
  assert.deepEqual(overRes.errors, {});
  assert.equal(overRes.values.mode, "overpayment");

  for (const forbidden of ref.create.rejected_fields) {
    const badRes = await resolver({
      ...ref.create.body,
      [forbidden]: "10.00",
    });
    assert.ok(badRes.errors[forbidden], `Expected forbidden refund field "${forbidden}" to fail`);
  }
});
