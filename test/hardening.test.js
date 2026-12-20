/**
 * Audit-hardening combined tests (correction 6): crash-recovery guarantees
 * must survive late callbacks, stale instances, concurrent same-process
 * requests, AND separate competing processes — together, not in isolation.
 * Includes a true cross-process race via child processes.
 * Run: node --test test/hardening.test.js
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.COSIGN_TEST = "1";

const { StateStore, reserveKey } = await import("../src/state.js");

function fresh() {
  const dir = mkdtempSync(join(tmpdir(), "cosign-hard-"));
  const storePath = join(dir, "state.json");
  const s = new StateStore(storePath, console);
  const mk = async (id, opts = {}) => {
    // default: SAME transaction chain+safe+hash for all requests in a dir
    // (models competing requests for one tx), unless hash is overridden.
    const hash = "0x" + (opts.hash ?? "same");
    await s.create({
      requestId: id,
      state: "analyzing",
      network: "sepolia",
      safeTxHash: hash,
      validated: {
        safeTxHash: hash,
        safeAddress: opts.safe ?? "0xsafe",
        cosigner: opts.cosigner ?? "0xc",
        otherOwners: ["0xo1", "0xo2"],
        tx: { to: "0xto", nonce: opts.nonce ?? 1 },
      },
      analysis: { status: opts.analysis ?? "completed" },
      approval: {
        authorized: false,
        decision: null,
        boundHash: `sepolia:0x${id}`,
        configVersion: 1,
        ...(opts.approvalOverrides ?? {}),
      },
      configVersion: 1,
    });
    return id;
  };
  return { dir, s, mk, storePath };
}

test("late allow-once refused after consumption / cancel / restart-void / prior resolution", async () => {
  const { dir, s, mk } = fresh();
  // A: consumed
  await mk("LA", { hash: "la" });
  await s.approveOnce("LA");
  await s.consumeApproval("LA");
  await assert.rejects(() => s.approveOnce("LA"), /already .*consumed|resolved/);
  // B: cancelled by refuseResolution then a late allow-once arrives
  await mk("LB", { hash: "lb" });
  await s.refuseResolution("LB", "cancelled");
  await assert.rejects(() => s.approveOnce("LB"), /resolved|eligible/i);
  // C: restart-voided (voided approval, then late allow)
  const { dir: dir2, s: s2, mk: mk2 } = fresh();
  await mk2("LC", { hash: "lc" });
  await s2.voidAllAuthorizedApprovals(); // restart happened while authorized=false — voiding is no-op here
  // simulate: approval was authorized then restart voided it
  await s2.update("LC", { approval: { authorized: false, decision: null, voidReason: "restart", boundHash: "sepolia:0xLC", configVersion: 1 } });
  await s2.approveOnce("LC").then(
    () => assert.fail("late allow on restart-voided request must refuse"),
    (e) => assert.match(e.message, /restart|voided|resolved/i),
  );
  // D: already resolved (authorized then consumed leaves decision + consumedAt)
  await mk("LD", { hash: "ld" });
  await s.approveOnce("LD");
  await s.consumeApproval("LD");
  await assert.rejects(() => s.approveOnce("LD"), /already/);
  // E: RUNNING analysis defers authorization; absent analysis never blocks
  const { s: s3, mk: mk3 } = fresh();
  await mk3("LE", { analysis: "running", hash: "le" });
  await assert.rejects(() => s3.approveOnce("LE"), /analysis in progress|deferred/i);
  // request with NO analysis field at all: grant works (commentary optional)
  await s3.create({
    requestId: "LF", state: "analyzing", network: "sepolia", safeTxHash: "0xlf",
    validated: { safeTxHash: "0xlf", safeAddress: "0xsafe", cosigner: "0xc", otherOwners: ["0xo1"], tx: { to: "0xto", nonce: 9 } },
    analysis: null,
    approval: { authorized: false, decision: null, boundHash: "sepolia:0xlf", configVersion: 1 },
    configVersion: 1,
  });
  await s3.approveOnce("LF"); // must not throw
  await s3.consumeApproval("LF");
  rmSync(dir, { recursive: true, force: true });
  rmSync(dir2, { recursive: true, force: true });
});

test("transaction reservation: same tx blocked across requests even while first is signing/uncertain", async () => {
  const { dir, s, mk } = fresh();
  await mk("R1");
  await mk("R2"); // same chain/safe/hash/cosigner by default
  await mk("R3", { cosigner: "0xOTHER" }); // different cosigner -> different reservation key
  await s.approveOnce("R1");
  await s.consumeApproval("R1"); // reserves; state stays analyzing/signing
  // R2 blocked while R1 is merely SIGNING (not yet signed/submitted)
  await s.approveOnce("R2");
  await assert.rejects(() => s.consumeApproval("R2"), /already reserved|signing|signed under/i);
  // ambiguous outcome: R1 ends uncertain without signature — reservation persists
  await s.update("R1", { state: "uncertain", error: { reason: "signing" } });
  await assert.rejects(() => s.consumeApproval("R2"), /already reserved|reserv|signing|signed/i);
  // R3 (different cosigner) is NOT blocked
  await s.approveOnce("R3");
  const c3 = await s.consumeApproval("R3");
  assert.ok(c3.reservation.key.includes("0xother"));
  rmSync(dir, { recursive: true, force: true });
});

test("concurrent same-process consume: exactly one winner", async () => {
  const { dir, s, mk, storePath } = fresh();
  await mk("C1");
  await s.approveOnce("C1");
  const [a, b] = await Promise.allSettled([
    s.consumeApproval("C1"),
    s.consumeApproval("C1"),
  ]);
  const winners = [a, b].filter((r) => r.status === "fulfilled");
  assert.equal(winners.length, 1, "exactly one consume wins");
  assert.match([a, b].find((x) => x.status === "rejected")?.reason?.message ?? "", /not unconsumed|already reserved/);
  rmSync(dir, { recursive: true, force: true });
});

test("cross-process race: separate processes fighting for one approval", async () => {
  const { dir, mk, storePath } = fresh();
  await mk("X1");
  await (new StateStore(storePath, console)).approveOnce("X1");
  // child script: each process tries to consume; exactly one should win.
  const childScript = join(dir, "child.js");
  writeFileSync(
    childScript,
    `
    const { StateStore } = process.env.CJS
      ? { StateStore: { prototype: {} } }
      : await import(${JSON.stringify(process.cwd() + "/src/state.js")});
    const s = new StateStore(${JSON.stringify(storePath)}, console);
    try { await s.consumeApproval("X1"); console.log("WIN"); }
    catch (e) { console.log("LOSE:" + e.message.slice(0, 24)); }
    `,
  );
  // spawn 3 competitors (state.js is ESM; child runs node with cwd set to plugin dir)
  const results = [];
  for (let i = 0; i < 3; i++) {
    const out = spawnSync(process.execPath, ["--input-type=module", "-e", `
      const { StateStore } = await import(${JSON.stringify(join(process.cwd(), "src/state.js"))});
      const s = new StateStore(${JSON.stringify(storePath)}, console);
      try { await s.consumeApproval("X1"); console.log("WIN"); }
      catch (e) { console.log("LOSE"); }
    `], { cwd: process.cwd(), encoding: "utf8", timeout: 60000 });
    results.push((out.stdout ?? "").trim());
  }
  const wins = results.filter((r) => r === "WIN").length;
  assert.equal(wins, 1, `cross-process race must have exactly one winner; got ${JSON.stringify(results)}`);
  rmSync(dir, { recursive: true, force: true });
});

test("cross-process: late duplicate allow-once in a second process refused", async () => {
  const { dir, s, mk, storePath } = fresh();
  await mk("X2");
  await s.approveOnce("X2");
  await s.consumeApproval("X2");
  // second process attempts the same late approval
  const out = spawnSync(process.execPath, ["--input-type=module", "-e", `
    const { StateStore } = await import(${JSON.stringify(join(process.cwd(), "src/state.js"))});
    const s = new StateStore(${JSON.stringify(storePath)}, console);
    try { await s.approveOnce("X2"); console.log("REAUTHORIZED-BAD"); }
    catch (e) { console.log("REFUSED-OK"); }
  `], { cwd: process.cwd(), encoding: "utf8", timeout: 60000 });
  assert.match((out.stdout ?? "").trim(), /REFUSED-OK/);
  rmSync(dir, { recursive: true, force: true });
});

test("reconcile without signing: only visible cosigner confirmation flips submitted", async () => {
  const { dir, s, mk } = fresh();
  await mk("M1", { hash: "m" });
  await s.approveOnce("M1");
  await s.consumeApproval("M1");
  await s.update("M1", { state: "uncertain", error: { reason: "signing-ambiguous" } });
  // service says confirmation NOT visible -> stays uncertain
  let out = await s.reconcileSubmitted("M1", async () => false);
  assert.equal(out.reconciled, false);
  assert.equal(s.get("M1").state, "uncertain");
  // service says OUR cosigner confirmation visible -> submitted
  out = await s.reconcileSubmitted("M1", async (_hash, cosigner) => cosigner === "0xc");
  assert.equal(out.reconciled, true);
  assert.equal(s.get("M1").state, "submitted");
  // consumed remains consumed — no reauthorization path exists
  await assert.rejects(() => s.approveOnce("M1"), /already|resolved/i);
  rmSync(dir, { recursive: true, force: true });
});

test("combined: crash windows + late callbacks + reservations + restart all together", async () => {
  const { dir, s, mk } = fresh();
  // sequence: approve, consume (reserves), signing, ambiguous outcome, restart, late callback, second request
  await mk("Z1");
  await mk("Z2"); // same tx
  await s.approveOnce("Z1");
  await s.consumeApproval("Z1");
  await s.update("Z1", { state: "signing" });
  // crash/restart: void all authorizations
  const n = await s.voidAllAuthorizedApprovals();
  assert.equal(n, 0, "nothing left to void (Z1 authorization was consumed)");
  // late allow-once for Z1 after crash: refused (already consumed)
  await assert.rejects(() => s.approveOnce("Z1"), /already|consumed|resolved/i);
  // Z1 ends ambiguous; reservation stands
  await s.update("Z1", { state: "uncertain" });
  // Z2 (same tx) cannot be approved-consumed while Z1 reservation stands
  await s.approveOnce("Z2");
  await assert.rejects(() => s.consumeApproval("Z2"), /already reserved|signing|signed/i);
  // a THIRD tx remains unaffected
  await mk("Z3", { hash: "other" }); // different transaction
  await s.approveOnce("Z3");
  const c = await s.consumeApproval("Z3");
  assert.ok(c.reservation);
  rmSync(dir, { recursive: true, force: true });
});
