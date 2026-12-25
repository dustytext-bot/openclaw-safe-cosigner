/**
 * OPTIGA Trust M signer adapter (phase-c) for cosign-gate — CONTRACT-SIGNATURE output.
 *
 * Same four-call contract as SoftwareSignerAdapter (src/signers.js):
 *   getIdentity / getCapabilities / requestSignature / cancel.
 *
 * Why contract signature (not EOA 65-byte):
 *   Trust M key slots do NIST P-256 (never secp256k1), so no address-recovering
 *   (v=27/28) signature is possible. Instead the adapter emits the Safe
 *   contract-signature format for a WebAuthn/passkey owner: Safe's audited
 *   SafeWebAuthnSignerProxy verifies the P-256 signature on-chain via the
 *   precompile at 0x100 (ERC-1271 `isValidSignature`). The chip key must be
 *   registered as an owner via that proxy contract (one-time addOwner by the
 *   owner — never this plugin).
 *
 * Design invariants:
 *  - Sign-only. NEVER provisions, never writes metadata, never touches KEY2.
 *  - Digest recompute before ANY chip call; mismatch fails CLOSED.
 *  - Local verification of the chip's P-256 signature against the recorded
 *    pubkey BEFORE returning; failure fails CLOSED (never falls back).
 *  - Transport is a one-shot python bridge process per operation
 *    (optiga_bridge.py in a venv); bridge errors propagate as SignerError.
 *  - No silent fallback to the software signer, ever.
 */
import { createHash, verify as cryptoVerify, createPublicKey } from "node:crypto";
import { spawn } from "node:child_process";
import { readFileSync, existsSync, statSync } from "node:fs";
import { ethers } from "ethers";
import { computeSafeTxHash } from "./validate.js";
import { SignerError } from "./signers.js";

const DEFAULT_BRIDGE = "/home/openpi/cosign/bridge/optiga_bridge.py";
const DEFAULT_PYTHON = "/home/openpi/cosign/optiga-venv/bin/python";
const VALID_SLOTS = [0xe0f2, 0xe0f3, 0xe0f4]; // KEY3/KEY4; KEY2 (0xE0F1) is wedgie-safe's, factory (0xE0F0) off-limits

function assertAuthorization(authorization, requestRef) {
  if (!authorization || authorization.kind !== "cosign-gate-approved-execution" || !authorization.requestId) {
    throw new SignerError("invalid-authorization");
  }
  if (requestRef && authorization.requestRef !== requestRef) {
    throw new SignerError(`authorization-mismatch: bound to ${authorization.requestRef}, asked to sign ${requestRef}`);
  }
}

function runBridge(python, bridge, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    const child = spawn(python, [bridge, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new SignerError("bridge-timeout", `optiga bridge timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("error", (e) => { clearTimeout(timer); reject(new SignerError("bridge-spawn-failed", e.message)); });
    child.on("close", (code) => {
      clearTimeout(timer);
      let json = null;
      // The bridge's optigatrust driver emits noise (GPIO/i2c probe lines, libgpiod
      // WARNING, interface probing) BEFORE the JSON on stdout. Parse the LAST
      // {...} line instead of the whole stream.
      const lines = out.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("{") && l.endsWith("}"));
      for (let i = lines.length - 1; i >= 0; i--) {
        try { json = JSON.parse(lines[i]); break; } catch { /* keep scanning */ }
      }
      if (json && json.error) return reject(new SignerError("chip-error", String(json.error)));
      if (code !== 0 || !json || json.ok !== true) {
        return reject(new SignerError("chip-error", `bridge exit ${code}: ${(err || out).slice(0, 300)}`));
      }
      resolve(json);
    });
  });
}

export class OptigaTrustMAdapter {
  #cfg = null;
  #pubkey = null;       // { x: Uint8Array(32), y: Uint8Array(32) } — the on-chain key
  #signerAddress = null; // SafeWebAuthnSignerProxy address owning the Safe (config, NOT derived here)
  constructor(logger) {
    this.logger = logger;
    this.adapterType = "optiga";
  }

  /**
   * cfg: {
   *   python?, bridge?, timeoutMs?,
   *   slot: 0xE0F2|0xE0F3|0xE0F4,      chip key slot (default KEY3)
   *   pubkeyFile,                       65-byte uncompressed 04||X||Y hex, 0600
   *   signerAddress,                    deployed SafeWebAuthnSignerProxy address (the Safe owner)
   *   rpId?, origin?,                   WebAuthn clientData fields if not wedgie defaults
   * }
   */
  configure(cfg) {
    if (!cfg || typeof cfg !== "object") throw new SignerError("bad-config");
    const slot = Number(cfg.slot ?? 0xe0f2);
    if (!VALID_SLOTS.includes(slot)) {
      throw new SignerError("bad-slot", "slot must be KEY3 (0xE0F2) or KEY4 (0xE0F3/0xE0F4); KEY2 is owned by wedgie-safe and never accepted");
    }
    if (!cfg.signerAddress || !/^0x[0-9a-fA-F]{40}$/.test(cfg.signerAddress)) {
      throw new SignerError("bad-signer-address", "optiga adapter requires signerAddress (deployed SafeWebAuthnSignerProxy owner contract)");
    }
    this.#signerAddress = ethers.getAddress(cfg.signerAddress);
    if (!cfg.pubkeyFile || !existsSync(cfg.pubkeyFile)) throw new SignerError("no-pubkey", "optiga adapter requires pubkeyFile");
    const st = statSync(cfg.pubkeyFile);
    if ((st.mode & 0o077) !== 0) throw new SignerError("pubkey-file-perms", `pubkey file permissions too open (${(st.mode & 0o777).toString(8)}); require 0600`);
    const hex = readFileSync(cfg.pubkeyFile, "utf8").trim().toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]{130}$/.test(hex) || !hex.startsWith("04")) {
      throw new SignerError("bad-pubkey", "pubkeyFile must be 130 hex chars starting 04 (uncompressed P-256 pubkey)");
    }
    const raw = Buffer.from(hex, "hex");
    this.#pubkey = { x: raw.subarray(1, 33), y: raw.subarray(33, 65) };
    this.#cfg = { ...cfg, slot };
    this.logger?.info?.(`cosign-gate: optiga signer configured (slot 0x${slot.toString(16)}, signer ${this.#signerAddress})`);
  }

  getIdentity() {
    return {
      adapterType: this.adapterType,
      address: this.#signerAddress, // contract-owner address, not the chip key's non-EVM identity
      algorithm: "ecdsa-p256-on-chip",
      signatureFormat: "safe-contract-sig-webauthn",
      keyExportable: false,
      physicalApproval: false,
      independentDeviceDisplay: false,
      sync: false, // async: bridge process per sign
      authorizationEnforcedBy: "plugin-hook",
      chipSlot: this.#cfg ? "0x" + this.#cfg.slot.toString(16) : null,
      signerProxy: this.#signerAddress,
      hardwareAttestation: true,
    };
  }

  getCapabilities() {
    return this.getIdentity();
  }

  async requestSignature(signingRequest, authorization) {
    if (!this.#cfg) throw new SignerError("not-configured", "optiga adapter not configured");
    assertAuthorization(authorization, signingRequest?.safeTxHash);

    // 1. Recompute the digest ourselves; never trust a caller-supplied digest.
    const digest = computeSafeTxHash(
      signingRequest.safeAddress,
      signingRequest.chainId,
      signingRequest.message,
    );
    if (digest !== String(signingRequest.safeTxHash).toLowerCase()) {
      throw new SignerError("digest-mismatch", "recomputed SafeTx digest differs from validated reference");
    }
    const digestBytes = Buffer.from(digest.slice(2), "hex");

    // 2. WebAuthn digest: the chip must sign sha256(auth ‖ sha256(clientDataJSON))
    //    built from the SafeTx hash as challenge (wedgie's wedgieSign wrapping) —
    //    NOT the raw SafeTx hash. The proxy on-chain verifies exactly this message:
    //    it hashes (auth ‖ sha256(clientDataJSON)) with keccak? No — WebAuthn signatures
    //    are ECDSA over the SHA-256 of auth ‖ clientDataHash, same 32-byte digest the
    //    chip signs. (clientDataHash = sha256(clientDataJSON).)
    const { webauthnSigningDigest } = loadSpecModule();
    const { createHash } = await import("node:crypto");
    const chipDigest = createHash("sha256").update(webauthnSigningDigest({ challenge: digestBytes, rpId: this.#cfg.rpId ?? "wedgie.dev", origin: this.#cfg.origin ?? "https://wedgie.dev" })).digest();

    // 3. Chip signs the WebAuthn digest (bridge bypasses lib's hash-then-sign).
    const slotHex = "0x" + this.#cfg.slot.toString(16);
    const res = await runBridge(
      this.#cfg.python ?? DEFAULT_PYTHON,
      this.#cfg.bridge ?? DEFAULT_BRIDGE,
      ["sign", "--slot", slotHex, "--digest", chipDigest.toString("hex")],
      this.#cfg.timeoutMs ?? 15000,
    );
    if (!/^0x[0-9a-f]{64}$/.test(res.r ?? "") || !/^0x[0-9a-f]{64}$/.test(res.s ?? "")) {
      throw new SignerError("chip-bad-output", "bridge returned malformed r/s");
    }
    const r = Buffer.from(res.r.slice(2), "hex");
    const s = Buffer.from(res.s.slice(2), "hex");

    // 3. LOCAL verification against the recorded pubkey, BEFORE returning.
    //    A chip that signs wrong bytes must never emit a signature.
    // Verify with the bridge (pyca Prehashed over the raw digest) — node:crypto's
    // one-shot verify() hashes its input and cannot check a pre-hashed digest.
    // Wedgie pattern: chip signs, host verifies with pyca Prehashed(SHA256).
    const ver = await runBridge(
      this.#cfg.python ?? DEFAULT_PYTHON,
      this.#cfg.bridge ?? DEFAULT_BRIDGE,
      ["verify", "--pubkey", "0x" + Buffer.concat([Buffer.from([4]), Buffer.from(this.#pubkey.x), Buffer.from(this.#pubkey.y)]).toString("hex"), "--digest", chipDigest.toString("hex"), "--r", res.r, "--s", res.s],
      this.#cfg.timeoutMs ?? 15000,
    );
    if (ver.verified !== true) {
      throw new SignerError("chip-signature-invalid", "chip signature failed local verification against recorded pubkey; failing closed");
    }

    // 4. Safe contract-signature bytes: 65-byte static part + WebAuthn dynamic part.
    const signature = buildWebAuthnContractSignature({
      r,
      s,
      challenge: digestBytes,
      signerContract: this.#signerAddress,
      rpId: this.#cfg.rpId ?? "wedgie.dev",
      origin: this.#cfg.origin ?? "https://wedgie.dev",
    });

    return {
      signature,
      signedBy: this.#signerAddress,
      digest,
      adapter: "optiga",
      slot: slotHex,
    };
  }

  cancel() {
    /* one-shot bridge process per operation: nothing in flight */
  }
}

/**
 * Raw-digest P-256 verification: NOT done in node (node:crypto one-shot verify()
 * hashes its input; a pre-hashed SafeTx digest would be double-hashed and wrongly
 * rejected). Verification runs through the python bridge's `verify` subcommand
 * (pyca Prehashed(SHA256)) — wedgie's reviewed recipe (test_safekey.py).
 * p256VerifyRaw is kept exported for tests with known-good non-interop vectors only.
 */

/**
 * Build the Safe contract signature for a WebAuthn owner.
 * Byte layout per /home/openpi/cosign/bridge/webauthn-sig-spec.md (subagent spec;
 * cross-checked against wedgie-dev tools/safefork.mjs).
 */
export function buildWebAuthnContractSignature(args) {
  return loadSpec().buildContractSignature(args);
}

function loadSpecModule() {
  return loadSpec();
}

function loadSpec() {
  // Lazily imported so unit tests of the sign path can run without the spec module
  // (only requestSignature's step 4 needs it).
  try {
    const mod = require("/home/openpi/cosign/bridge/webauthn-signer.mjs");
    return mod;
  } catch (e) {
    throw new SignerError("spec-module-missing", "webauthn-signer module missing: " + e.message);
  }
}

import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
