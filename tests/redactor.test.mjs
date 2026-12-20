import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";

import {
  PaymosRedactor,
  redactHeaderValue,
  redactObject,
  redactText,
} from "../dist/esm/index.js";

const AUTH_BEARER = ["Authorization", "Bearer"].join(": ");
const LONG_SK_LIVE = ["sk", "live", "a1b2c3d4e5f6g7h8i9j0k1l2"].join("_");
const LONG_RS_LIVE = ["rs", "live", "z9y8x7w6v5u4t3s2r1q0p9o8"].join("_");
const TEST_WHSEC = ["whsec", "testFixtureSecret987654"].join("_");

test("PaymosRedactor scrubs Paymos prefixes, HMAC headers, webhook signatures, and objects", () => {
  const sample = `Failed with ${LONG_SK_LIVE} and ${LONG_RS_LIVE} and ${TEST_WHSEC}`;
  const clean = PaymosRedactor.redactText(sample);
  assert.ok(!clean.includes(LONG_SK_LIVE));
  assert.ok(!clean.includes(LONG_RS_LIVE));
  assert.ok(!clean.includes(TEST_WHSEC));
  assert.ok(clean.includes("[REDACTED]"));

  const hmacHeader = `Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=`;
  const cleanHmac = redactText(hmacHeader);
  assert.ok(!cleanHmac.includes("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));

  const bearerLine = `${AUTH_BEARER} eyJhbGciOiJIUzI1NiJ9.secretpayload.sig12345`;
  const cleanBearer = redactText(bearerLine);
  assert.ok(!cleanBearer.includes("secretpayload"));

  const whHeader = "X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
  const cleanWh = redactText(whHeader);
  assert.ok(!cleanWh.includes("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"));

  assert.equal(redactHeaderValue("Authorization", "HMAC-SHA256 pk_test_1:sig"), "[REDACTED]");
  assert.equal(redactHeaderValue("X-Webhook-Signature", "t=1,v1=deadbeef"), "[REDACTED]");
  assert.equal(redactHeaderValue("Content-Type", "application/json"), "application/json");

  const scrubbedObj = redactObject({
    apiSecret: LONG_SK_LIVE,
    nested: { note: `key=${LONG_RS_LIVE}`, ok: "49.99" },
  });
  assert.equal(scrubbedObj.apiSecret, "[REDACTED]");
  assert.ok(!scrubbedObj.nested.note.includes(LONG_RS_LIVE));
  assert.equal(scrubbedObj.nested.ok, "49.99");
});

test("PaymosRedactor blocks spaced multi-'=', empty comma slots, ';' BWS params, empty realm='', RFC 9110 tchar keys, and bare tokens after comma", () => {
  const cases = [
    // Spaced multi-'='
    ['Authorization: Basic realm = "Paymos", token = = topSecretValue123', "topSecretValue123"],
    ['Authorization: Basic realm = "Paymos", k = = = ultraSecret999', "ultraSecret999"],
    // Empty comma slots `, ,` and `,,,`
    ["Authorization: Basic , , commaSlotSecret123", "commaSlotSecret123"],
    ["Authorization: Basic ,,, tripleCommaSecret456", "tripleCommaSecret456"],
    // Semicolon / BWS parameters
    ['Authorization: Basic realm="Paymos"; secret = semiParamSecret789', "semiParamSecret789"],
    [`${AUTH_BEARER} ; bareSemiSecret321`, "bareSemiSecret321"],
    // Empty quoted param `realm=""` followed by bare token
    ['Authorization: Basic realm="", afterEmptyQuotedSecret', "afterEmptyQuotedSecret"],
    // RFC 9110 tchar arbitrary-length keys (&, ', `)
    ["Authorization: Basic a&b'c`d!#$%*+-.^_|~=tcharKeySecret555", "tcharKeySecret555"],
    // Bare token after comma under Authorization:
    ['Authorization: Basic realm="Paymos", bareAfterCommaSecret888', "bareAfterCommaSecret888"],
    ['Authorization: Basic realm="Paymos", , afterEmptyCommaBareSecret999', "afterEmptyCommaBareSecret999"],
  ];

  for (const [input, secret] of cases) {
    const out = redactText(input);
    assert.ok(!out.includes(secret), `Secret leaked for input: ${JSON.stringify(input)} -> ${out}`);
    assert.ok(out.includes("[REDACTED]"), `Expected redaction marker for: ${JSON.stringify(input)}`);
  }
});

test("PaymosRedactor blocks CSI/ESC/NUL-split headers and bare-ESC + C0/DEL/SGR re-fusion (including >256-char OSC/DCS/APC and VT500 inside 7-bit ST)", () => {
  const secret = "splicedHeaderSecret98765";
  const longBody = "A".repeat(420);

  const evasions = [
    // CSI SGR split
    `Auth\x1b[31morization: Basic ${secret}`,
    // NUL split
    `Auth\x00orization: Basic ${secret}`,
    // Bare ESC + BEL + '[' re-fusing into CSI sequence
    `Auth\x1b\x07[31morization: Basic ${secret}`,
    // Bare ESC + DEL + SGR + '[' re-fusing into CSI
    `Auth\x1b\x7f\x1b[32m[31morization: Basic ${secret}`,
    // Bare ESC + C0 + ']' re-fusing into >256-char OSC with VT500 C0/DEL + SGR inside 7-bit ST (`ESC \`)
    `Auth\x1b\x07]0;${longBody}\x1b\x07\x7f\x1b[0m\\orization: Basic ${secret}`,
    // Bare ESC + DCS (>256 chars) with VT500 C0 inside ST
    `Auth\x1b\x08P${longBody}\x1b\x07\\orization: Basic ${secret}`,
    // Bare ESC + APC (>256 chars) with SGR inside ST
    `Auth\x1b\x00_${longBody}\x1b\x1b[31m\\orization: Basic ${secret}`,
    // Bare ESC + 2-byte ESC final re-fusion (`ESC BEL 7`)
    `Auth\x1b\x077orization: Basic ${secret}`,
  ];

  for (const input of evasions) {
    const out = redactText(input);
    assert.ok(!out.includes(secret), `Evasion bypassed redactor! Output: ${JSON.stringify(out)}`);
  }
});

test("PaymosRedactor preserves Zero-FP on WWW-Authenticate: Basic realm = \"Paymos\" and safe JSON", () => {
  const wwwAuth = 'WWW-Authenticate: Basic realm = "Paymos"';
  assert.equal(redactText(wwwAuth), wwwAuth);

  const safeJson = '{"realm":"Paymos","amount":"49.99","currency":"USD","status":"awaiting_payment"}';
  assert.equal(redactText(safeJson), safeJson);

  const safeUnprefixedMixed = "Basic dXNlcjpwYXNz==, note=ok";
  const cleanUnprefixedMixed = redactText(safeUnprefixedMixed);
  assert.ok(!cleanUnprefixedMixed.includes("dXNlcjpwYXNz=="));
  assert.ok(cleanUnprefixedMixed.includes("[REDACTED]"));
  assert.ok(cleanUnprefixedMixed.includes("note=ok"));

  const safeJsonAuth = '{"Authorization":"Basic dXNlcjpwYXNz==","note":"ok"}';
  const cleanJsonAuth = redactText(safeJsonAuth);
  assert.ok(!cleanJsonAuth.includes("dXNlcjpwYXNz=="));
  assert.ok(cleanJsonAuth.includes('"note":"ok"'));

  const safeMultilineHeader = "Authorization: Basic dXNlcjpwYXNz==\nX-Note: ok";
  const cleanMultilineHeader = redactText(safeMultilineHeader);
  assert.ok(!cleanMultilineHeader.includes("dXNlcjpwYXNz=="));
  assert.ok(cleanMultilineHeader.includes("X-Note: ok"));
});

test("PaymosRedactor stays strictly O(N) on 1 MiB adversarial ESC/OSC/comma floods", () => {
  const floods = [
    `${"\x1b\x07]0;".repeat(64_000)}`, // 256 KiB unterminated OSC flood
    `Authorization: Basic ${", ".repeat(200_000)}endSecretToken`, // ~400 KiB comma flood
    `${"\x1b\x1b[31m".repeat(120_000)}safe tail`, // ~840 KiB bare-ESC + SGR flood
    `{"ok":true,"pad":"${"x".repeat(1_048_576)}"}`, // 1 MiB safe JSON
  ];

  for (const flood of floods) {
    const start = performance.now();
    const out = redactText(flood);
    const elapsedMs = performance.now() - start;
    assert.equal(typeof out, "string");
    assert.ok(elapsedMs < 1500, `Redactor took too long (${elapsedMs.toFixed(1)}ms) on ${flood.length}-char flood`);
  }
});
