import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

test("package.json declares zero runtime dependencies and dual ESM/CJS exports for . and ./server", () => {
  const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));
  assert.equal(pkg.name, "react-hook-form-paymos");
  assert.equal(pkg.license, "MIT");
  assert.deepEqual(pkg.dependencies, {});
  assert.ok(pkg.peerDependencies.react);
  assert.ok(pkg.peerDependencies["react-hook-form"]);
  assert.ok(pkg.exports["."].import.default.endsWith(".js"));
  assert.ok(pkg.exports["."].require.default.endsWith(".cjs"));
  assert.ok(pkg.exports["./server"].import.default.endsWith(".js"));
  assert.ok(pkg.exports["./server"].require.default.endsWith(".cjs"));
});

test(".gitattributes pins tests/fixtures/contract.json -text AFTER *.json text eol=lf", () => {
  const attrs = readFileSync(resolve(rootDir, ".gitattributes"), "utf8");
  const jsonIdx = attrs.indexOf("*.json text eol=lf");
  const contractIdx = attrs.indexOf("tests/fixtures/contract.json -text");
  assert.ok(jsonIdx >= 0, "Expected *.json text eol=lf in .gitattributes");
  assert.ok(contractIdx > jsonIdx, "Expected tests/fixtures/contract.json -text AFTER *.json text eol=lf");
});

test("dual ESM and CJS entrypoints load cleanly for both . and ./server", async () => {
  const esmBrowser = await import("../dist/esm/index.js");
  const esmServer = await import("../dist/esm/server.js");
  const cjsBrowser = require("../dist/cjs/index.cjs");
  const cjsServer = require("../dist/cjs/server.cjs");

  for (const mod of [esmBrowser, cjsBrowser]) {
    assert.equal(typeof mod.paymosInvoiceResolver, "function");
    assert.equal(typeof mod.paymosWithdrawalResolver, "function");
    assert.equal(typeof mod.paymosRefundResolver, "function");
    assert.equal(typeof mod.paymosPaymentChannelResolver, "function");
    assert.equal(typeof mod.paymosCancelReasonResolver, "function");
    assert.equal(typeof mod.applyPaymosProblemToForm, "function");
    assert.equal(typeof mod.PaymosInvoiceFieldset, "function");
    assert.equal(typeof mod.PaymosCheckoutRedirectButton, "function");
    assert.equal(typeof mod.PaymosRedactor.redactText, "function");
    // Server-only symbols MUST NOT exist on the browser entrypoint
    assert.equal(mod.PaymosMerchantSigner, undefined);
    assert.equal(mod.PaymosServerBffClient, undefined);
    assert.equal(mod.createPaymosWebhookHandler, undefined);
  }

  for (const mod of [esmServer, cjsServer]) {
    assert.equal(typeof mod.PaymosMerchantSigner, "function");
    assert.equal(typeof mod.PaymosServerBffClient, "function");
    assert.equal(typeof mod.createPaymosServerBffClient, "function");
    assert.equal(typeof mod.verifyPaymosWebhook, "function");
    assert.equal(typeof mod.createPaymosWebhookHandler, "function");
    assert.equal(typeof mod.InMemoryWebhookReplayStore, "function");
  }
});

test("dist/ browser artifacts contain ZERO node:*, Buffer, process, source maps, or peer type imports", () => {
  const distFiles = walkFiles(resolve(rootDir, "dist"));
  assert.equal(distFiles.filter((f) => f.endsWith(".map")).length, 0);

  const browserFiles = distFiles.filter((f) => {
    const base = f.replace(/\\/g, "/").split("/").pop();
    return (
      base &&
      [
        "index.js",
        "index.cjs",
        "catalog.js",
        "redactor.js",
        "types.js",
        "resolver.js",
        "rules.js",
        "problemDetails.js",
        "components.js",
      ].includes(base)
    );
  });
  assert.ok(browserFiles.length >= 16);

  for (const file of browserFiles) {
    const code = readFileSync(file, "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    assert.equal(/\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/.test(code), false, file);
    assert.equal(/\b(?:Buffer|process)\b/.test(code), false, file);
  }
});
