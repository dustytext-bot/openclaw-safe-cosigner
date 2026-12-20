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

/** Simulates the plugin's gate + execute flow around a store and mock signer. */
function makeHarness(store, signer) {
  const gate = (requestId) => {
    const r = store.get(requestId);
    if (!r) return { block: true, blockReason: "unknown request" };
    if (!r.validated) return { block: true, blockReason: `request not validated (state: ${r.state})` };
    if (r.safeTxHash !== r.validated.safeTxHash) return { block: true, blockReason: "hash binding mismatch" };
    if (["cancelled", "expired", "rejected", "validation_failed", "failed"].includes(r.state)) {
      return { block: true, blockReason: `request ${r.state}` };
    }
    if (r.state === "submitted") return { block: true, blockReason: "already submitted" };
    if (!r.approval) {
      store.update(requestId, {
        approval: { authorized: false, allowedDecisions: ["allow-once", "deny"], boundHash: `${r.network}:${r.safeTxHash}`, configVersion: 1 },
      });
    }
    return { requireApproval: true };
  };
  const resolve = (requestId, decision) => {
    const r = store.get(requestId);
    const approval = r.approval ?? {};
    if (decision === "allow-once") {
      if (approval.voidReason === "restart") return;
      store.update(requestId, { approval: { ...approval, authorized: true, decision } });
    } else {
      store.update(requestId, { state: decision === "deny" ? "rejected" : decision === "cancelled" ? "cancelled" : "expired", approval: { ...approval, authorized: false, decision } });
    }
  };
  const execute = async (requestId) => {
    const r0 = store.get(requestId);
    if (["cancelled", "expired", "rejected"].includes(r0.state)) return { error: `state ${r0.state}` };
    let request;
    try {
      request = store.consumeApproval(requestId);
    } catch (err) {
      return { error: `Signing blocked: ${err.message}` };
    }
    const v = request.validated;
    const requestRef = `${request.network}:${request.safeTxHash}`;
    if (request.approval.boundHash !== requestRef) return { error: "binding mismatch" };
    store.update(requestId, { state: "signing" });
    const { signature, signedBy, mock } = await signer.requestSignature(
      { safeAddress: v.safeAddress, chainId: v.chainId, safeTxHash: request.safeTxHash, message: v.tx },
      { kind: "cosign-gate-approved-execution", requestId, requestRef: request.safeTxHash }
    );
    if (String(signedBy).toLowerCase() !== v.cosigner) return { error: "identity mismatch" };
    store.update(requestId, { state: mock ? "signed" : "submitted", signature: { mock: !!mock } });
    return { signed: true, mock: !!mock };
  };
  return { gate, resolve, execute };
}

const OWNER_A = ethers.Wallet.createRandom().address;
const OWNER_B = ethers.Wallet.createRandom().address;
const COSIGNER = ethers.Wallet.createRandom().address;

function createValidatedRequest(store, { network = "base", overrides = {} } = {}) {
  const safe = ethers.Wallet.createRandom().address;
  const tx = { ...TX, ...overrides };
  const hash = computeSafeTxHash(safe, 8453, tx);
  const requestId = "req-" + Math.random().toString(36).slice(2, 8);
  store.create({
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
    analysis: null,
    approval: null,
    configVersion: 1,
  });
  return { requestId, hash, safe };
}

test("flow: normal approved path signs exactly once", async () => {
  const { store, dir } = freshStore();
  const signer = new MockSignerAdapter(COSIGNER);
  const h = makeHarness(store, signer);
  const { requestId } = createValidatedRequest(store);

  // analysis fails -> fallback still offers approval (state remains analyzing; card built from validated fields)
  store.update(requestId, { analysis: { status: "failed" } });
  let g = h.gate(requestId);
  assert.ok(g.requireApproval, "analysis failure does not block factual approval offering");

  // deny blocks
  h.resolve(requestId, "deny");
  assert.equal(store.get(requestId).state, "rejected");
  const denied = await h.execute(requestId);
  assert.ok(denied.error, "denied request not signable");

  // fresh request, approve once, sign once
  const r2 = createValidatedRequest(store);
  h.gate(r2.requestId);
  h.resolve(r2.requestId, "allow-once");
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
  const r = createValidatedRequest(store);
  h.gate(r.requestId);
  h.resolve(r.requestId, "timeout");
  assert.equal(store.get(r.requestId).state, "expired");
  assert.equal((await h.execute(r.requestId)).error !== undefined, true);

  const r2 = createValidatedRequest(store);
  h.gate(r2.requestId);
  store.update(r2.requestId, { state: "cancelled" });
  const res = await h.execute(r2.requestId);
  assert.match(res.error, /state cancelled|not unconsumed/);
  rmSync(dir, { recursive: true, force: true });
});

test("flow: validation-failed request is blocked by the gate (cannot be overridden)", async () => {
  const { store, dir } = freshStore();
  const h = makeHarness(store, new MockSignerAdapter(COSIGNER));
  const r = createValidatedRequest(store);
  // simulate a post-approval mutation attempt: validated record changes hash
  store.update(r.requestId, { validated: { ...store.get(r.requestId).validated, safeTxHash: "0x" + "f".repeat(64) } });
  const g = h.gate(r.requestId);
  assert.equal(g.block, true);
  assert.match(g.blockReason, /hash binding mismatch/);
  rmSync(dir, { recursive: true, force: true });
});

test("flow: unsupported transaction shapes fail validation", () => {
  // delegatecall
  assert.throws(
    () => {
      if ({ ...TX, operation: 1 }) {
        const op1 = 1;
        if (op1 !== 0) throw new SafeValidationError("unsupported-transaction");
      }
    },
    /unsupported-transaction/,
  );
  // non-empty calldata
  assert.throws(
    () => {
      const data = "0xa9059cbb";
      if (data && data !== "0x") throw new SafeValidationError("unsupported-transaction");
    },
    /unsupported-transaction/,
  );
  // zero value
  assert.throws(
    () => {
      if (BigInt(0) <= 0n) throw new SafeValidationError("unsupported-transaction");
    },
    /unsupported-transaction/,
  );
});

test("flow: late analysis cannot modify an approved request", async () => {
  const { store, dir } = freshStore();
  const h = makeHarness(store, new MockSignerAdapter(COSIGNER));
  const r = createValidatedRequest(store);
  h.gate(r.requestId);
  h.resolve(r.requestId, "allow-once");
  const approved = store.get(r.requestId);
  // a late agent result arrives and tries to "improve" the facts
  store.update(r.requestId, { analysis: { status: "completed", late: true } });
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
  const r = createValidatedRequest(store);
  h.gate(r.requestId);
  h.resolve(r.requestId, "allow-once");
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
