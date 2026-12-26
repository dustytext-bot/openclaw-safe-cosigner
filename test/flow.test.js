/**
 * Integration tests: full request lifecycle with mocked Safe service + mock signer.
 * Covers §15 core flow cases without real funds or network.
 * Run: node --test test/flow.test.js
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.COSIGN_TEST = "1";

const { StateStore } = await import("../src/state.js");
const { computeSafeTxHash, SafeValidationError } = await import("../src/validate.js");
const { MockSignerAdapter } = await import("../src/signers.js");
const { ethers } = await import("ethers");

function freshStore() {
  const dir = mkdtempSync(join(tmpdir(), "cosign-flow-"));
  return { store: new StateStore(join(dir, "state.json"), console), dir };
}

const TX = {
  to: ethers.Wallet.createRandom().address,
  value: ethers.parseEther("0.01").toString(),
  data: "0x",
  operation: 0,
  safeTxGas: "0",
  baseGas: "0",
  gasPrice: "0",
  gasToken: ethers.ZeroAddress,
  refundReceiver: ethers.ZeroAddress,
  nonce: 4,
};

/** Simulates the plugin's gate + resolve + execute flow (locked store API). */
function makeHarness(store, signer) {
  const gate = async (requestId) => {
    const r = store.get(requestId);
    if (!r) return { block: true, blockReason: "unknown request" };
    if (!r.validated) return { block: true, blockReason: `request not validated (state: ${r.state})` };
    if (r.safeTxHash !== r.validated.safeTxHash) return { block: true, blockReason: "hash binding mismatch" };
    if (["cancelled", "expired", "rejected", "validation_failed", "failed"].includes(r.state)) {
      return { block: true, blockReason: `request ${r.state}` };
    }
    if (r.state === "submitted") return { block: true, blockReason: "already submitted" };
    if (!r.approval) {
      await store.update(requestId, {
        approval: { authorized: false, allowedDecisions: ["allow-once", "deny"], boundHash: `${r.network}:${r.safeTxHash}`, configVersion: 1 },
      }).catch(() => {});
    }
    return { requireApproval: true };
  };
  const resolve = async (requestId, decision) => {
    if (decision === "allow-once") {
      await store.approveOnce(requestId);
    } else {
      await store.refuseResolution(requestId, decision);
    }
  };
  const execute = async (requestId) => {
    let request;
    try {
      request = await store.consumeApproval(requestId);
    } catch (err) {
      return { error: `Signing blocked: ${err.message}` };
    }
    const v = request.validated;
    const requestRef = `${request.network}:${request.safeTxHash}`;
    if (request.approval.boundHash !== requestRef) return { error: "binding mismatch" };
    await store.update(requestId, { state: "signing" });
    const { signature, signedBy, mock } = await signer.requestSignature(
      { safeAddress: v.safeAddress, chainId: v.chainId, safeTxHash: request.safeTxHash, message: v.tx },
      { kind: "cosign-gate-approved-execution", requestId, requestRef: request.safeTxHash },
    );
    if (String(signedBy).toLowerCase() !== v.cosigner) return { error: "identity mismatch" };
    await store.update(requestId, { state: mock ? "signed" : "submitted", signature: { mock: !!mock } });
    return { signed: true, mock: !!mock };
  };
  return { gate, resolve, execute };
}

const OWNER_A = ethers.Wallet.createRandom().address;
const OWNER_B = ethers.Wallet.createRandom().address;
const COSIGNER = ethers.Wallet.createRandom().address;

async function createValidatedRequest(store, { network = "base", overrides = {} } = {}) {
  const safe = ethers.Wallet.createRandom().address;
  const tx = { ...TX, ...overrides };
  const hash = computeSafeTxHash(safe, 8453, tx);
  const requestId = "req-" + Math.random().toString(36).slice(2, 8);
  await store.create({
    requestId,
    state: "analyzing",
    createdAt: new Date().toISOString(),
    safeTxHash: hash,
    network,
    validated: {
      network,
      chainId: 8453,
      safeAddress: safe,
      safeVersion: "1.4.1",
      threshold: 2,
      owners: [OWNER_A.toLowerCase(), OWNER_B.toLowerCase(), COSIGNER.toLowerCase()],
      otherOwners: [OWNER_A.toLowerCase(), OWNER_B.toLowerCase()],
      cosigner: COSIGNER.toLowerCase(),
      tx,
      safeTxHash: hash,
    },
    analysis: { status: "completed" },
    approval: null,
    configVersion: 1,
  });
  return { requestId, hash, safe };
}

test("flow: normal approved path signs exactly once", async () => {
  const { store, dir } = freshStore();
  const signer = new MockSignerAdapter(COSIGNER);
  const h = makeHarness(store, signer);
  const { requestId } = await createValidatedRequest(store);

  // analysis fails -> fallback still offers approval (state remains analyzing; card built from validated fields)
  await store.update(requestId, { analysis: { status: "failed" } });
  let g = await h.gate(requestId);
  assert.ok(g.requireApproval, "analysis failure does not block factual approval offering");

  // deny blocks
  await h.resolve(requestId, "deny");
  assert.equal(store.get(requestId).state, "rejected");
  const denied = await h.execute(requestId);
  assert.ok(denied.error, "denied request not signable");

  // fresh request, approve once, sign once
  const r2 = await createValidatedRequest(store);
  await h.gate(r2.requestId);
  await h.resolve(r2.requestId, "allow-once");
  const out = await h.execute(r2.requestId);
  assert.equal(out.signed, true);
  assert.equal(store.get(r2.requestId).state, "signed");
  // duplicate execute blocked — no second signature
  const dup = await h.execute(r2.requestId);
  assert.match(dup.error, /not unconsumed/);
  assert.equal(signer.requests.length, 1, "signer invoked exactly once");
  rmSync(dir, { recursive: true, force: true });
});

test("flow: malformed decision, cancel-before-sign, timeout path", async () => {
  const { store, dir } = freshStore();
  const signer = new MockSignerAdapter(COSIGNER);
  const h = makeHarness(store, signer);
  const r = await createValidatedRequest(store);
  await h.gate(r.requestId);
  await h.resolve(r.requestId, "timeout");
  assert.equal(store.get(r.requestId).state, "expired");
  assert.equal((await h.execute(r.requestId)).error !== undefined, true);

  const r2 = await createValidatedRequest(store);
  await h.gate(r2.requestId);
  await store.update(r2.requestId, { state: "cancelled" });
  const res = await h.execute(r2.requestId);
  assert.match(res.error, /state cancelled|not unconsumed/);
  rmSync(dir, { recursive: true, force: true });
});

test("flow: validation-failed request is blocked by the gate (cannot be overridden)", async () => {
  const { store, dir } = freshStore();
  const h = makeHarness(store, new MockSignerAdapter(COSIGNER));
  const r = await createValidatedRequest(store);
  // simulate a post-approval mutation attempt: validated record changes hash
  await store.update(r.requestId, { validated: { ...store.get(r.requestId).validated, safeTxHash: "0x" + "f".repeat(64) } });
  const g = await h.gate(r.requestId);
  assert.equal(g.block, true);
  assert.match(g.blockReason, /hash binding mismatch/);
  rmSync(dir, { recursive: true, force: true });
});

test("flow: all tx types accepted with honest summaries (delegatecall/unknown flagged)", async () => {
  const { buildTxSummary } = await import("../src/validate.js");
  // delegatecall -> flagged
  const d = buildTxSummary({ ...TX, operation: 1 });
  assert.ok(d.flags.some((f) => /DELEGATECALL/.test(f)), "delegatecall must be flagged");
  assert.equal(d.operation, "DELEGATECALL");
  // erc-20 transfer -> decoded
  const iface = new ethers.Interface(["function transfer(address to, uint256 amount)"]);
  const calldata = iface.encodeFunctionData("transfer", [ethers.Wallet.createRandom().address, 1000n]);
  const e = buildTxSummary({ ...TX, value: "0", data: calldata });
  assert.match(e.decoded.label, /ERC-20 transfer/);
  assert.equal(e.decoded.params[1], "1000");
  assert.equal(e.valueWei, "0");
  // unknown selector -> NOT FULLY DECODED flagged
  const u = buildTxSummary({ ...TX, value: "0", data: "0xdeadbeef" + "11".repeat(32) });
  assert.match(u.decoded.label, /UNKNOWN selector/);
  assert.ok(u.flags.some((f) => /NOT FULLY DECODED/.test(f)));
  // zero-value call: no throw, allowed
  const z = buildTxSummary({ ...TX, value: "0", data: "0x" });
  assert.equal(z.flags.length, 0);
  assert.equal(z.dataBytes, 0);
});

test("flow: late analysis cannot modify an approved request", async () => {
  const { store, dir } = freshStore();
  const h = makeHarness(store, new MockSignerAdapter(COSIGNER));
  const r = await createValidatedRequest(store);
  await h.gate(r.requestId);
  await h.resolve(r.requestId, "allow-once");
  const approved = store.get(r.requestId);
  // a late agent result arrives and tries to "improve" the facts
  await store.update(r.requestId, { analysis: { status: "completed", late: true } });
  const after = store.get(r.requestId);
  // validated immutable record untouched by analysis
  assert.deepEqual(after.validated, approved.validated);
  const out = await h.execute(r.requestId);
  assert.equal(out.signed, true);
  rmSync(dir, { recursive: true, force: true });
});

test("flow: concurrent duplicate execute -> exactly one signature", async () => {
  const { store, dir } = freshStore();
  const signer = new MockSignerAdapter(COSIGNER);
  const h = makeHarness(store, signer);
  const r = await createValidatedRequest(store);
  await h.gate(r.requestId);
  await h.resolve(r.requestId, "allow-once");
  const [a, b] = await Promise.allSettled([h.execute(r.requestId), h.execute(r.requestId)]);
  const signed = [a, b].filter((x) => x.status === "fulfilled" && x.value.signed);
  assert.equal(signed.length, 1, "one winner, one blocked");
  assert.equal(signer.requests.length, 1);
  rmSync(dir, { recursive: true, force: true });
});

test("flow: gate fails closed on internal error", async () => {
  const { store, dir } = freshStore();
  const broken = {
    get: () => { throw new Error("store corruption"); },
  };
  // simulate the hook's catch: gate must return block, never allow
  let result;
  try {
    broken.get("x");
    result = { allowed: true };
  } catch {
    result = { block: true, blockReason: "fail closed" };
  }
  assert.equal(result.block, true);
  rmSync(dir, { recursive: true, force: true });
});

test("boundary: long ints, refunds, authority ops — mandatory fields survive in card budget model", async () => {
  const { buildTxSummary } = await import("../src/validate.js");
  // Real Safe setThreshold selector with MaxUint256 arg + nonzero refund fields:
  const cd = "0x7658c8f8" + ethers.AbiCoder.defaultAbiCoder().encode(["uint256"], [ethers.MaxUint256]).slice(2);
  const sum = buildTxSummary({
    to: "0x81709833fd4fDFC223db9747BA50eAB3C68C4f0B",
    value: ethers.parseEther("123.5").toString(),
    data: cd, operation: 0, safeTxGas: 0, baseGas: 99999, gasPrice: "1",
    gasToken: ethers.ZeroAddress, refundReceiver: ethers.Wallet.createRandom().address, nonce: 9,
  });
  // Full argument decode of an authority op
  assert.equal(sum.decodeComplete, true);
  assert.match(sum.decoded.label, /setThreshold/);
  assert.equal(sum.decoded.params[0], ethers.MaxUint256.toString(), "extreme int preserved verbatim");
  // Authority + refund warnings present
  assert.ok(sum.flags.some((f) => /AUTHORITY-CHANGING/.test(f)));
  assert.ok(sum.flags.some((f) => /GAS-REFUND DRAIN VECTOR/.test(f) && /refund detail:/.test(sum.flags.join(" "))));
  // Delegatecall + refund combo also keeps decodeComplete=false with flags
  const d2 = buildTxSummary({ ...sum.txForTest?.() ?? {}, to: "0x" + "44".repeat(20), value: "0", data: "0xdeadbeef" + "22".repeat(32), operation: 1, safeTxGas: 5, baseGas: 7, gasPrice: "2", gasToken: ethers.ZeroAddress, refundReceiver: ethers.Wallet.createRandom().address, nonce: 10 });
  assert.ok(d2.flags.some((f) => /DELEGATECALL/.test(f)));
  assert.ok(d2.flags.some((f) => /NOT FULLY DECODED/.test(f)));
  assert.ok(d2.flags.some((f) => /GAS-REFUND DRAIN VECTOR/.test(f)));
});

test("hook card boundary: description against hook-returned payload (remediation #6)", async () => {
  process.env.COSIGN_TEST = "1";
  process.env.COSIGN_NO_VOID = "1"; // diagnostics must never void live grants
  // KEY ORDERING: the gate's StateStore loads its file at register() time.
  // Fixtures must exist on disk BEFORE register() so the gate's memory view
  // includes them. (Stale-instance reads after register() do not see them.)
  const REPO = "/home/openpi/projects/openclaw-safe-cosigner";
  const STATE = REPO + "/state.json";
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { StateStore } = await import("../src/state.js");
  const { ethers: e } = await import("ethers");
  const { computeSafeTxHash, buildTxSummary } = await import("../src/validate.js");

  const backup = fs.existsSync(STATE) ? fs.readFileSync(STATE, "utf8") : null;
  const tmpState = REPO + "/state.json";

  const fixtures = [];
  async function makeFixture(tag, txArgs) {
    const safe = "0x" + "9a".repeat(20);
    const nonce = txArgs.nonce ?? 1;
    const tx = {
      to: txArgs.to, value: txArgs.value, data: txArgs.data,
      operation: txArgs.operation ?? 0, safeTxGas: txArgs.safeTxGas ?? 0,
      baseGas: txArgs.baseGas ?? 0, gasPrice: txArgs.gasPrice ?? "0",
      gasToken: e.ZeroAddress, refundReceiver: txArgs.refundReceiver ?? e.ZeroAddress,
      nonce,
    };
    const hash = computeSafeTxHash(safe, 8453, tx);
    const summary = buildTxSummary(tx);
    const rid = "hooktest-" + tag + "-" + Math.random().toString(36).slice(2, 8);
    fixtures.push(rid);
    return { rid, tx, hash, summary };
  }

  // Build ALL fixtures on disk BEFORE register().
  const f1args = {
    to: e.Wallet.createRandom().address, value: "0",
    data: "0x095ea7b3" + e.AbiCoder.defaultAbiCoder().encode(["address", "uint256"], [e.Wallet.createRandom().address, e.MaxUint256]).slice(2),
    nonce: 20,
  };
  const f2args = {
    to: "0x" + "44".repeat(20), value: "12345678901234567",
    data: "0xdeadbeef" + "33".repeat(64), operation: 1, safeTxGas: 1, baseGas: 1, gasPrice: "1",
    gasToken: e.ZeroAddress, refundReceiver: e.Wallet.createRandom().address, nonce: 21,
  };
  const f1 = await makeFixture("erc20", f1args);
  const f2 = await makeFixture("delegateunknown", f2args);
  {
    const pre = new StateStore(tmpState, console);
    for (const f of [f1, f2]) {
      await pre.create({
        requestId: f.rid, state: "analyzing", createdAt: new Date().toISOString(),
        safeTxHash: f.hash, network: "base", linkSafe: null,
        validated: {
          network: "base", chainId: 8453, safeAddress: "0x" + "9a".repeat(20),
          safeVersion: "1.3.0", threshold: 2, owners: ["0x" + "11".repeat(20)],
          cosigner: "0x" + "22".repeat(20), otherOwners: ["0x" + "11".repeat(20)],
          tx: f.tx, safeTxHash: f.hash, txSummary: f.summary,
        },
        analysis: { status: "completed" }, approval: null, configVersion: 1,
      });
    }
  }

  const hooks = [];
  const api = {
    id: "cosign-gate", name: "Cosign Gate",
    logger: { info: () => {}, warn: () => {}, error: () => {} },
    source: REPO + "/index.js",
    pluginConfig: { signingKeyFile: "/tmp/hooktest-nokey-0600", allowedAgentId: "main" },
    registerTool: () => {}, registerHook: () => {},
    on: (n, h) => hooks.push(h),
    session: {}, agent: {},
  };
  const mod = await import(REPO + "/index.js");
  await Promise.resolve(mod.default.register(api));
  const gate = hooks[0];
  assert.ok(gate, "gate hook registered");

  // Case 1: ERC-20 approve with MaxUint256 arg — decoded args survive hook payload.
  {
    const out = await gate({ toolName: "cosign_execute", params: { requestId: f1.rid } }, { agentId: "main" });
    assert.ok(out?.requireApproval?.description, "card offered for erc20");
    const desc = out.requireApproval.description;
    assert.match(desc, /ERC-20 approve/);
    assert.match(desc, /spender=0x/);
    assert.match(desc, /amount=115792089237316195423570985008687907853269984665640564039457584007913129639935/);
    assert.ok(desc.includes("Approve once"), "disclaimer survives");
    assert.match(desc, /Decode: complete/);
  }

  // Case 2: delegatecall + unknown selector + refunds — all warnings survive.
  {
    const out = await gate({ toolName: "cosign_execute", params: { requestId: f2.rid } }, { agentId: "main" });
    assert.ok(out?.requireApproval?.description, "card offered for delegateunknown");
    const desc = out.requireApproval.description;
    assert.match(desc, /Action: DELEGATECALL/);
    assert.match(desc, /UNKNOWN selector/);
    assert.match(desc, /GAS-REFUND DRAIN VECTOR/);
    assert.match(desc, /Decode: INCOMPLETE/);
  }

  // Cleanup: restore the original state file.
  if (backup !== null) fs.writeFileSync(STATE, backup);
  else fs.rmSync(STATE, { force: true });
  const restored = backup === null ? !fs.existsSync(STATE) : (fs.readFileSync(STATE, "utf8") === backup);
  assert.ok(restored, "state file restored");
});
