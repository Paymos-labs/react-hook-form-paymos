import test from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { Controller, useForm } from "react-hook-form";

import {
  applyPaymosProblemToForm,
  PaymosAmountInput,
  PaymosCheckoutRedirectButton,
  PaymosCurrencySelect,
  PaymosInvoiceFieldset,
  PaymosNetworkSelect,
  paymosInvoiceResolver,
} from "../dist/esm/index.js";

function findElements(node, predicate, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (Array.isArray(node)) {
    for (const child of node) findElements(child, predicate, acc);
    return acc;
  }
  if (predicate(node)) acc.push(node);
  const children = node.props?.children;
  if (children !== undefined) {
    findElements(children, predicate, acc);
  }
  return acc;
}

test("PaymosCurrencySelect renders 4 stablecoins, gold-backed XAUT separately, and 45 fiats in invoice mode only", () => {
  const invoiceEl = PaymosCurrencySelect({ mode: "invoice", value: "USD" });
  const optgroups = findElements(invoiceEl, (n) => n.type === "optgroup");
  assert.equal(optgroups.length, 3);
  assert.ok(optgroups.at(0).props.label.includes("Stablecoins"));
  assert.ok(optgroups.at(1).props.label.includes("Gold-backed"));
  assert.ok(optgroups.at(2).props.label.includes("45 ISO 4217"));

  const options = findElements(invoiceEl, (n) => n.type === "option");
  // 1 placeholder + 4 stablecoins + 1 XAUT + 45 fiats = 51 options
  assert.equal(options.length, 51);

  const withdrawalEl = PaymosCurrencySelect({ mode: "withdrawal", value: "USDT" });
  const wdGroups = findElements(withdrawalEl, (n) => n.type === "optgroup");
  assert.equal(wdGroups.length, 2); // No fiats in withdrawal mode
  const wdOptions = findElements(withdrawalEl, (n) => n.type === "option");
  assert.equal(wdOptions.length, 6); // placeholder + 5 crypto assets
});

test("PaymosNetworkSelect auto-disables for fiat currencies and excludes NEAR/SUI in withdrawal mode", () => {
  const fiatNetEl = PaymosNetworkSelect({ kind: "deposit", currency: "USD" });
  const fiatSelect = findElements(fiatNetEl, (n) => n.type === "select").at(0);
  assert.equal(fiatSelect.props.disabled, true);
  assert.equal(fiatSelect.props["data-paymos-fiat-network-disabled"], "true");

  const usdtDeposit = PaymosNetworkSelect({ kind: "deposit", currency: "USDT" });
  const depositValues = findElements(usdtDeposit, (n) => n.type === "option")
    .map((o) => o.props.value)
    .filter(Boolean);
  assert.equal(depositValues.length, 11);
  assert.ok(depositValues.includes("NEAR"));

  const usdtWithdrawal = PaymosNetworkSelect({ kind: "withdrawal", currency: "USDT" });
  const wdValues = findElements(usdtWithdrawal, (n) => n.type === "option")
    .map((o) => o.props.value)
    .filter(Boolean);
  assert.equal(wdValues.length, 10);
  assert.ok(!wdValues.includes("NEAR"));
  assert.ok(!wdValues.includes("SUI"));
});

test("PaymosAmountInput renders text decimal input with currency-aware decimals (0/2/3/6dp)", () => {
  for (const [currency, expectedDp, expectedMode] of [
    ["JPY", "0", "numeric"],
    ["USD", "2", "decimal"],
    ["KWD", "3", "decimal"],
    ["XAUT", "6", "decimal"],
  ]) {
    const el = PaymosAmountInput({ currency, value: "" });
    const input = findElements(el, (n) => n.type === "input").at(0);
    assert.equal(input.props.type, "text");
    assert.equal(input.props.inputMode, expectedMode);
    assert.equal(input.props["data-paymos-decimals"], expectedDp);
  }
});

test("PaymosCheckoutRedirectButton strictly allows only bound checkout.paymos.io & pay.paymos.io URLs", () => {
  const redirected = [];
  const validBtn = PaymosCheckoutRedirectButton({
    invoiceId: "inv_01J9VALID",
    paymentUrl: "https://checkout.paymos.io/invoice/inv_01J9VALID",
    onRedirect: (u) => redirected.push(u),
  });
  assert.equal(validBtn.type, "button");
  assert.equal(validBtn.props.disabled, false);
  assert.equal(validBtn.props["data-paymos-checkout-valid"], "true");
  validBtn.props.onClick();
  assert.deepEqual(redirected, ["https://checkout.paymos.io/invoice/inv_01J9VALID"]);

  const validLink = PaymosCheckoutRedirectButton({
    invoiceId: "inv_01J9SHORT",
    paymentUrl: "https://pay.paymos.io/i/inv_01J9SHORT",
    as: "link",
  });
  assert.equal(validLink.type, "a");
  assert.equal(validLink.props.href, "https://pay.paymos.io/i/inv_01J9SHORT");
  assert.equal(validLink.props.rel, "noopener noreferrer");

  // Hostile / mismatched URLs MUST render disabled <button> and NEVER open or set href
  const hostileUrls = [
    "https://evil.example/invoice/inv_01J9VALID",
    "https://checkout.paymos.io/invoice/inv_DIFFERENT",
    "https://checkout.paymos.io/invoice/inv_01J9VALID?redirect=https://evil.example",
    "javascript:alert(1)",
    "http://checkout.paymos.io/invoice/inv_01J9VALID",
    "",
    null,
  ];
  for (const hostile of hostileUrls) {
    let calledRedirect = false;
    let invalidReason = "";
    const blocked = PaymosCheckoutRedirectButton({
      invoiceId: "inv_01J9VALID",
      paymentUrl: hostile,
      as: "link",
      onRedirect: () => {
        calledRedirect = true;
      },
      onInvalidUrl: (r) => {
        invalidReason = r;
      },
    });
    assert.equal(blocked.type, "button", `Hostile URL must never render <a>: ${String(hostile)}`);
    assert.equal(blocked.props.disabled, true);
    assert.equal(blocked.props.href, undefined);
    assert.equal(blocked.props["data-paymos-checkout-valid"], "false");
    blocked.props.onClick({ preventDefault() {} });
    assert.equal(calledRedirect, false);
    assert.ok(invalidReason.length > 0);
  }
});

test("PaymosInvoiceFieldset binds cleanly to real react-hook-form@7 Controller when control is passed", () => {
  const fakeControl = { _subjects: {}, _options: {} };
  const fieldset = PaymosInvoiceFieldset({
    control: fakeControl,
    selectedCurrency: "USDT",
    legend: "New Paymos Invoice",
    showCustomerFeePercent: true,
    showClientId: true,
    errors: {
      root: { paymos: { type: "rate_limit", message: "Too many requests." } },
    },
  });
  assert.equal(fieldset.type, "fieldset");
  const rootAlert = findElements(
    fieldset,
    (n) => n.props && n.props["data-paymos-root-error"] === "true",
  );
  assert.equal(rootAlert.length, 1);
  assert.equal(rootAlert.at(0).props.children, "Too many requests.");

  // Verify Controller reference from real react-hook-form is used inside PaymosCurrencySelect
  const controlledCurrency = PaymosCurrencySelect({ control: fakeControl, name: "currency" });
  assert.equal(controlledCurrency.type, Controller);
  assert.equal(controlledCurrency.props.name, "currency");
});

test("real react-hook-form@7 useForm + paymosInvoiceResolver + react-dom/server SSR (when installed)", async (t) => {
  let renderToStaticMarkup;
  try {
    ({ renderToStaticMarkup } = await import("react-dom/server"));
  } catch {
    t.skip("react-dom not installed in local devDependencies (verified in Docker E2E)");
    return;
  }

  function SampleInvoiceForm() {
    const form = useForm({
      resolver: paymosInvoiceResolver(),
      defaultValues: {
        project_id: "prj_live_demo",
        currency: "USD",
        amount: "49.99",
        network: "",
        external_order_id: "order-ssr-1",
      },
    });
    // Also verify applyPaymosProblemToForm accepts real form.setError signature without throwing
    assert.equal(typeof form.setError, "function");
    const problemRes = applyPaymosProblemToForm(
      { status: 400, title: "Bad Request", code: "invalid_amount", field: "amount", detail: "Bad amount" },
      form.setError,
    );
    assert.deepEqual(problemRes.mappedFields, ["amount"]);

    return createElement(
      "form",
      null,
      createElement(PaymosInvoiceFieldset, {
        control: form.control,
        selectedCurrency: "USD",
        legend: "Paymos Checkout",
        showCustomerFeePercent: true,
      }),
      createElement(PaymosCheckoutRedirectButton, {
        invoiceId: "inv_ssr_1",
        paymentUrl: "https://checkout.paymos.io/invoice/inv_ssr_1",
        label: "Pay now",
      }),
    );
  }

  const html = renderToStaticMarkup(createElement(SampleInvoiceForm));
  assert.ok(html.includes("Paymos Checkout"));
  assert.ok(html.includes('data-paymos-fiat-network-disabled="true"'));
  assert.ok(html.includes('data-paymos-checkout-valid="true"'));
  assert.ok(html.includes("49.99"));
});
