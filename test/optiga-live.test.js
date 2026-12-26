/**
 * OPTIGA live chip-in-loop test. SKIPPED unless OPTIGA_LIVE=1.
 * Requires the venv + chip on i2c-1 and a provisioned slot (see bridge/provision).
 * Still never touches KEY2; only signs with --slot's key.
 * Run: OPTIGA_LIVE=1 node --test test/optiga-live.test.js
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, sign as cryptoSign, createPrivateKey } from "node:crypto";
import { ethers } from "ethers";

const LIVE = process.env.OPTIGA_LIVE === "1";
const { execFileSync } = await import("node:child_process");
const { writeFileSync, chmodSync, mkdtempSync } = await import("node:fs");
const { tmpdir } = await import("node:os");
const { join } = await import("node:path");

const PY = "/home/openpi/cosign/optiga-venv/bin/python";
const BRIDGE = "/home/openpi/cosign/bridge/optiga_bridge.py";

test("live counter read", { skip: !LIVE }, () => {
  const out = JSON.parse(execFileSync(PY, [BRIDGE, "counter", "--counter", "0xE120"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
  assert.equal(out.ok, true);
  assert.equal(typeof out.value, "number");
  assert.equal(typeof out.threshold, "number");
});

test("live sign with configured slot + local verify", { skip: !LIVE }, async () => {
  const pubkeyFile = process.env.OPTIGA_PUBKEY_FILE;
  assert.ok(pubkeyFile, "OPTIGA_PUBKEY_FILE must point at the 65-byte uncompressed pubkey hex of the slot's key");
  const { OptigaTrustMAdapter } = await import("../src/signers-optiga.js");
  const { computeSafeTxHash } = await import("../src/validate.js");
  const { signerProxyAddress } = await import("/home/openpi/cosign/bridge/webauthn-signer.mjs");

  // 1. chip sign raw digest through the real bridge
  const digest = createHash("sha256").update("cosign live probe " + Date.now()).digest();
  const raw = JSON.parse(execFileSync(PY, [BRIDGE, "sign", "--slot", process.env.OPTIGA_SLOT ?? "0xE0F2", "--digest", digest.toString("hex")], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
  assert.equal(raw.ok, true);

  // 2. verify locally against the recorded pubkey
  const pub65 = Buffer.from(await (await import("node:fs/promises")).readFile(pubkeyFile, "utf8").then((s) => s.trim().replace(/^0x/, "")), "hex");
  assert.equal(pub65.length, 65, "pubkey file must be 65-byte hex");
  const { p256VerifyRaw } = await import("../src/signers-optiga.js");
  const r = Buffer.from(raw.r.slice(2), "hex"), s = Buffer.from(raw.s.slice(2), "hex");
  // NOTE: the chip signs the RAW digest here; wrapper digest differs (webauthnSigningDigest).
  // This probe verifies raw-digest signing works; the adapter path re-wraps.
  assert.equal(p256VerifyRaw(digest, r, s, { x: pub65.subarray(1, 33), y: pub65.subarray(33, 65) }), true);

  // 3. wrapper module: build a full contract sig with this chip's key
  const { buildContractSignature, webauthnSigningDigest } = await import("/home/openpi/cosign/bridge/webauthn-signer.mjs");
  const sa = signerProxyAddress(pub65.subarray(1, 33), pub65.subarray(33, 65));
  const challenge = Buffer.from(computeSafeTxHash(ethers.Wallet.createRandom().address, 8453, { to: ethers.Wallet.createRandom().address, value: "1", data: "0x", operation: 0, nonce: 1 }).slice(2), "hex");
  const signBytes = webauthnSigningDigest({ challenge });
  const raw2 = JSON.parse(execFileSync(PY, [BRIDGE, "sign", "--slot", process.env.OPTIGA_SLOT ?? "0xE0F2", "--digest", signBytes.toString("hex")], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
  const sig = buildContractSignature({
    r: Buffer.from(raw2.r.slice(2), "hex"),
    s: Buffer.from(raw2.s.slice(2), "hex"),
    challenge,
    signerContract: sa,
  });
  const b = Buffer.from(sig.slice(2), "hex");
  assert.equal(b.readUInt32BE(32 + 28), 65);
  assert.equal(b[64], 0);
});
