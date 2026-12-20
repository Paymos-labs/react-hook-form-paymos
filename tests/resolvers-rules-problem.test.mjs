import test from "node:test";
import assert from "node:assert/strict";

import {
  applyPaymosProblemToForm,
  canTransitionInvoiceStatus,
  getCompatibleNetworksForAsset,
  getCurrencyDecimals,
  isPaymosGoldBackedAsset,
  isPaymosStablecoin,
  isReorgRewindTransition,
  normalizeSafeRhfFieldPath,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  paymosAmountRules,
  paymosCancelReasonResolver,
  paymosCustomerFeePercentRules,
  paymosDestinationAddressRules,
  paymosExternalOrderIdRules,
  paymosInvoiceResolver,
  paymosNetworkRules,
  paymosPaymentChannelResolver,
  paymosProductItemRules,
  paymosRefundResolver,
  paymosWithdrawalResolver,
  reconcilePaymosInvoiceState,
  validateCheckoutUrl,
  validateDestinationAddress,
} from "../dist/esm/index.js";

test("catalog counts: 4 stablecoins strictly separate from gold-backed XAUT, 45 fiats, 13 deposit vs 11 withdrawal networks", () => {
  assert.equal(PAYMOS_STABLECOINS.length, 4);
  assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
  assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
  const goldAsset = PAYMOS_GOLD_BACKED_ASSETS.at(0);
  assert.equal(isPaymosStablecoin(goldAsset), false);
  assert.equal(isPaymosGoldBackedAsset(goldAsset), true);
  assert.equal(getCurrencyDecimals("XAUT"), 6);
  for (const s of PAYMOS_STABLECOINS) {
    assert.equal(getCurrencyDecimals(s), 2);
  }

  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  for (const zeroDp of ["JPY", "KRW", "VND", "CLP"]) {
    assert.equal(getCurrencyDecimals(zeroDp), 0);
  }
  for (const threeDp of ["BHD", "KWD"]) {
    assert.equal(getCurrencyDecimals(threeDp), 3);
  }
  const twoDpCount = PAYMOS_FIAT_CURRENCIES.filter((c) => getCurrencyDecimals(c) === 2).length;
  assert.equal(twoDpCount, 39);

  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.ok(PAYMOS_DEPOSIT_NETWORKS.includes("NEAR"));
  assert.ok(PAYMOS_DEPOSIT_NETWORKS.includes("SUI"));
  assert.ok(!PAYMOS_WITHDRAWAL_NETWORKS.includes("NEAR"));
  assert.ok(!PAYMOS_WITHDRAWAL_NETWORKS.includes("SUI"));

  assert.equal(getCompatibleNetworksForAsset("USD", "deposit").length, 0);
  assert.deepEqual([...getCompatibleNetworksForAsset("XAUT", "deposit")], ["ERC20"]);
  assert.deepEqual([...getCompatibleNetworksForAsset("DAI", "withdrawal")], ["ERC20"]);
  assert.ok(getCompatibleNetworksForAsset("USDT", "deposit").includes("NEAR"));
  assert.ok(!getCompatibleNetworksForAsset("USDT", "withdrawal").includes("NEAR"));
  assert.ok(getCompatibleNetworksForAsset("USDC", "deposit").includes("SUI"));
  assert.ok(!getCompatibleNetworksForAsset("USDC", "withdrawal").includes("SUI"));
});

test("paymosInvoiceResolver: enforces fiat decimals (0/2/3dp), stablecoins (2dp), XAUT (6dp), and forbids network on fiat", async () => {
  const resolver = paymosInvoiceResolver();

  // JPY 0dp
  const okJpy = await resolver({
    project_id: "prj_shop",
    amount: "1500",
    currency: "JPY",
    external_order_id: "ord-jpy-1",
  });
  assert.deepEqual(okJpy.errors, {});

  const badJpy = await resolver({
    project_id: "prj_shop",
    amount: "1500.5",
    currency: "JPY",
    external_order_id: "ord-jpy-2",
  });
  assert.ok(badJpy.errors.amount);

  // KWD 3dp
  const okKwd = await resolver({
    project_id: "prj_shop",
    amount: "12.345",
    currency: "KWD",
    external_order_id: "ord-kwd-1",
  });
  assert.deepEqual(okKwd.errors, {});

  const badKwd = await resolver({
    project_id: "prj_shop",
    amount: "12.3456",
    currency: "KWD",
    external_order_id: "ord-kwd-2",
  });
  assert.ok(badKwd.errors.amount);

  // XAUT 6dp
  const okXaut = await resolver({
    project_id: "prj_shop",
    amount: "0.015250",
    currency: "XAUT",
    network: "ERC20",
    external_order_id: "ord-xaut-1",
  });
  assert.deepEqual(okXaut.errors, {});

  const badXautNet = await resolver({
    project_id: "prj_shop",
    amount: "0.015250",
    currency: "XAUT",
    network: "TRC20",
    external_order_id: "ord-xaut-2",
  });
  assert.ok(badXautNet.errors.network);

  // Fiat MUST NOT include network
  const badFiatNet = await resolver({
    project_id: "prj_shop",
    amount: "49.99",
    currency: "USD",
    network: "TRC20",
    external_order_id: "ord-usd-1",
  });
  assert.equal(badFiatNet.errors.network.type, "network_forbidden_for_fiat");

  // Reject JS number float, zero, negative, scientific notation
  for (const badAmount of [49.99, "0", "0.00", "-10.00", "1e2", "01.00", "10.001"]) {
    const res = await resolver({
      project_id: "prj_shop",
      amount: badAmount,
      currency: "USDT",
      network: "TRC20",
      external_order_id: "ord-amt",
    });
    assert.ok(res.errors.amount, `Expected bad amount ${String(badAmount)} to be rejected`);
  }
});

test("paymosInvoiceResolver: case-sensitive ordinal wgt_ ban (WGT_* valid), strict int customer_fee_percent, products[]", async () => {
  const resolver = paymosInvoiceResolver();

  // Lowercase wgt_ rejected
  const badLower = await resolver({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "wgt_12345",
  });
  assert.equal(badLower.errors.external_order_id.type, "reserved_prefix");

  // Uppercase WGT_ ACCEPTED (case-sensitive ordinal rule!)
  const okUpper = await resolver({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "WGT_12345",
    customer_fee_percent: "50",
    client_id: "cust-42",
    products: [
      { title: "  Free Bonus  ", quantity: "2", unit_amount: "0.00", description: "   " },
      { title: "Pro Plan", quantity: 1, unit_amount: "10.000000000000000001", description: " Annual " },
    ],
  });
  assert.deepEqual(okUpper.errors, {});
  assert.equal(okUpper.values.external_order_id, "WGT_12345");
  assert.equal(okUpper.values.customer_fee_percent, 50);
  assert.equal(okUpper.values.products.at(0).title, "Free Bonus");
  assert.equal(okUpper.values.products.at(0).quantity, 2);
  assert.equal("description" in okUpper.values.products.at(0), false);
  assert.equal(okUpper.values.products.at(1).description, "Annual");

  // Float customer_fee_percent rejected
  const badFee = await resolver({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord-fee",
    customer_fee_percent: 12.5,
  });
  assert.ok(badFee.errors.customer_fee_percent);

  // Empty products[] rejected; >50 products rejected; nested row errors mapped for useFieldArray
  const emptyProducts = await resolver({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord-empty-p",
    products: [],
  });
  assert.equal(emptyProducts.errors.products.type, "min_items");

  const rowErrs = await resolver({
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord-bad-p",
    products: [
      { title: "Valid Item", quantity: 1, unit_amount: "5.00" },
      { title: " ", quantity: 0, unit_amount: "-1.00" },
    ],
  });
  assert.ok(Array.isArray(rowErrs.errors.products));
  assert.equal(rowErrs.errors.products.at(0), undefined);
  assert.ok(rowErrs.errors.products.at(1).title);
  assert.ok(rowErrs.errors.products.at(1).quantity);
  assert.ok(rowErrs.errors.products.at(1).unit_amount);
});

test("paymosWithdrawalResolver & validateDestinationAddress: 5-field schema, rejects project_id & NEAR/SUI, validates EVM/TRON/TON/SOL", async () => {
  const resolver = paymosWithdrawalResolver();

  const evmAddr = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e";
  const tronAddr = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb";
  const tonRaw = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e";
  const tonFriendly = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
  const solAddr = "11111111111111111111111111111111"; // 32 zero bytes in Base58 (System Program)

  assert.equal(validateDestinationAddress(evmAddr, "ERC20").valid, true);
  assert.equal(validateDestinationAddress(evmAddr, "PLASMA").valid, true);
  assert.equal(validateDestinationAddress("0x1234", "ERC20").valid, false);
  assert.equal(validateDestinationAddress(tronAddr, "TRC20").valid, true);
  assert.equal(validateDestinationAddress(evmAddr, "TRC20").valid, false);
  assert.equal(validateDestinationAddress(tonRaw, "TON").valid, true);
  assert.equal(validateDestinationAddress(tonFriendly, "TON").valid, true);
  assert.equal(validateDestinationAddress("-1:" + "a".repeat(64), "TON").valid, false);
  // Corrupt last char of TON CRC16
  assert.equal(
    validateDestinationAddress("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9d", "TON").valid,
    false,
  );
  assert.equal(validateDestinationAddress(solAddr, "SOL").valid, true);
  assert.equal(validateDestinationAddress("1111111111111111111111111111111", "SOL").valid, false);
  assert.equal(validateDestinationAddress(evmAddr, "NEAR").valid, false);
  assert.equal(validateDestinationAddress(evmAddr, "SUI").valid, false);

  // Valid withdrawal allowing lowercase wgt_ external_order_id (no wgt_ ban on withdrawals) & 18dp on BEP20
  const okBep20 = await resolver({
    amount: "25.123456789012345678",
    currency: "USDT",
    network: "BEP20",
    destination_address: evmAddr,
    external_order_id: "wgt_payout_1",
  });
  assert.deepEqual(okBep20.errors, {});

  // Rejects project_id on withdrawals
  const withProjectId = await resolver({
    project_id: "prj_1",
    amount: "25.00",
    currency: "USDT",
    network: "TRC20",
    destination_address: tronAddr,
    external_order_id: "payout-2",
  });
  assert.equal(withProjectId.errors.project_id.type, "forbidden_field");

  // Rejects deposit-only NEAR and SUI
  for (const depositOnly of ["NEAR", "SUI"]) {
    const res = await resolver({
      amount: "10.00",
      currency: depositOnly === "NEAR" ? "USDT" : "USDC",
      network: depositOnly,
      destination_address: evmAddr,
      external_order_id: "payout-3",
    });
    assert.equal(res.errors.network.type, "deposit_only_network");
  }
});

test("paymosPaymentChannelResolver & paymosCancelReasonResolver (UTF-16 code units)", async () => {
  const pcResolver = paymosPaymentChannelResolver({ defaultProjectId: "prj_default" });
  const okPc = await pcResolver({ project_id: "", external_id: "user-wallet-1" });
  assert.deepEqual(okPc.errors, {});
  assert.equal(okPc.values.project_id, "prj_default");
  assert.equal(okPc.values.external_id, "user-wallet-1");

  const cancelResolver = paymosCancelReasonResolver();
  const okCancel = await cancelResolver({ reason: "Customer requested cancellation" });
  assert.deepEqual(okCancel.errors, {});

  // 251 surrogate-pair emoji = 502 UTF-16 code units -> rejected (> 500 UTF-16 code units)
  const overUtf16 = await cancelResolver({ reason: "\u{1F600}".repeat(251) });
  assert.equal(overUtf16.errors.reason.type, "max_length");

  // 250 surrogate-pair emoji = 500 UTF-16 code units -> accepted
  const exactUtf16 = await cancelResolver({ reason: "\u{1F600}".repeat(250) });
  assert.deepEqual(exactUtf16.errors, {});
});

test("field-level RegisterOptions rules validate cleanly", () => {
  const amtRule = paymosAmountRules("XAUT");
  assert.equal(amtRule.validate("0.123456", {}), true);
  assert.equal(typeof amtRule.validate("0.1234567", {}), "string");

  const netRule = paymosNetworkRules("USD", "deposit");
  assert.equal(netRule.validate("", {}), true);
  assert.equal(typeof netRule.validate("TRC20", {}), "string");

  const wdNetRule = paymosNetworkRules("USDC", "withdrawal");
  assert.equal(wdNetRule.validate("BASE", {}), true);
  assert.equal(typeof wdNetRule.validate("SUI", {}), "string");

  const orderRule = paymosExternalOrderIdRules("invoice");
  assert.equal(typeof orderRule.validate("wgt_1", {}), "string");
  assert.equal(orderRule.validate("WGT_1", {}), true);

  const addrRule = paymosDestinationAddressRules("TRC20");
  assert.equal(addrRule.validate("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", {}), true);
  assert.equal(typeof addrRule.validate("bad", {}), "string");

  const feeRule = paymosCustomerFeePercentRules();
  assert.equal(feeRule.validate("100", {}), true);
  assert.equal(typeof feeRule.validate("100.5", {}), "string");

  const prodRules = paymosProductItemRules();
  assert.equal(prodRules.unit_amount.validate("0.00", {}), true);
  assert.equal(typeof prodRules.quantity.validate(0, {}), "string");
});

test("applyPaymosProblemToForm: normalizes nested paths, scrubs leaked secrets, and blocks prototype pollution", () => {
  assert.equal(normalizeSafeRhfFieldPath("products[0].title"), "products.0.title");
  assert.equal(normalizeSafeRhfFieldPath("__proto__.polluted"), null);
  assert.equal(normalizeSafeRhfFieldPath("constructor.prototype.x"), null);
  assert.equal(normalizeSafeRhfFieldPath("products.prototype.title"), null);

  const fakeSecret = ["sk", "test", "secretLeak1234567890"].join("_");
  const calls = [];
  const res = applyPaymosProblemToForm(
    {
      type: "https://paymos.io/docs/errors/codes#validation_failed",
      title: "Bad Request",
      status: 400,
      detail: `Rejected request containing ${fakeSecret}`,
      code: "validation_failed",
      errors: [
        { field: "products[0].title", message: `Invalid title with ${fakeSecret}`, code: "invalid_title" },
        { field: "__proto__.admin", message: "Should be dropped" },
        { field: "constructor.pollute", message: "Should also be dropped" },
      ],
    },
    (name, error) => calls.push({ name, error }),
  );

  assert.deepEqual(res.mappedFields, ["products.0.title"]);
  assert.equal(res.droppedFields.length, 2);
  assert.equal(calls.length, 2); // products.0.title + root.paymos
  assert.equal(calls.at(0).name, "products.0.title");
  assert.ok(!calls.at(0).error.message.includes(fakeSecret));
  assert.ok(calls.at(0).error.message.includes("[REDACTED]"));
  assert.equal(calls.at(1).name, "root.paymos");
  assert.ok(!calls.at(1).error.message.includes(fakeSecret));
});

test("invoice lifecycle reorg rewinds and write-once paid_late_at >= expires_at + Checkout URL binding", () => {
  assert.equal(isReorgRewindTransition("confirming", "awaiting_payment"), true);
  assert.equal(isReorgRewindTransition("underpaid_waiting", "awaiting_payment"), true);
  assert.equal(canTransitionInvoiceStatus("confirming", "awaiting_payment"), true);
  assert.equal(canTransitionInvoiceStatus("underpaid_waiting", "awaiting_payment"), true);
  assert.equal(canTransitionInvoiceStatus("paid", "awaiting_payment"), false);

  const confirming = reconcilePaymosInvoiceState(null, {
    invoice_id: "inv_reorg_1",
    status: "confirming",
    is_test: false,
    payment_url: "https://checkout.paymos.io/invoice/inv_reorg_1",
  });
  const rewound = reconcilePaymosInvoiceState(confirming, {
    invoice_id: "inv_reorg_1",
    status: "awaiting_payment",
    is_test: false,
  });
  assert.equal(rewound.status, "awaiting_payment");

  const expired = reconcilePaymosInvoiceState(rewound, {
    invoice_id: "inv_reorg_1",
    status: "expired",
    is_test: false,
    expires_at: 1700001000,
  });
  const paidLate = reconcilePaymosInvoiceState(expired, {
    invoice_id: "inv_reorg_1",
    status: "expired",
    is_test: false,
    paid_late_at: 1700002000,
  });
  assert.equal(paidLate.paid_late_at, 1700002000);

  // Write-once: overwriting paid_late_at with a different timestamp MUST throw
  assert.throws(() =>
    reconcilePaymosInvoiceState(paidLate, {
      invoice_id: "inv_reorg_1",
      status: "expired",
      is_test: false,
      paid_late_at: 1700003000,
    }),
  );

  // paid_late_at < expires_at MUST throw
  assert.throws(() =>
    reconcilePaymosInvoiceState(expired, {
      invoice_id: "inv_reorg_1",
      status: "expired",
      is_test: false,
      paid_late_at: 1700000500,
    }),
  );

  // Hosted Checkout URL binding
  assert.equal(validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_1", "inv_1").valid, true);
  assert.equal(validateCheckoutUrl("https://pay.paymos.io/i/inv_1", "inv_1").valid, true);
  assert.equal(validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_other", "inv_1").valid, false);
  assert.equal(validateCheckoutUrl("https://evil.example/invoice/inv_1", "inv_1").valid, false);
  assert.equal(validateCheckoutUrl("javascript:alert(1)", "inv_1").valid, false);
});
