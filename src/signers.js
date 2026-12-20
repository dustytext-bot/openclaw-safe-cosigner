/**
 * Signer adapter interface (hardware extension point) + software and mock adapters.
 *
 * Interface:
 *   getIdentity()       -> { adapterType, address, algorithm, ... capabilities }
 *   getCapabilities()   -> identity/capability facts
 *   requestSignature(signingRequest, authorization)
 *                       -> { signature }  (Safe-compatible 65b rsv hex, v in 27/28)
 *   cancel(request_id)  -> best-effort cancel where meaningful
 *
 * signingRequest: { safeAddress, chainId, safeTxHash, domainValues, message }
 *   (EIP-711-style Safe domain + SafeTx message; the digest recomputed here by
 *    the adapter MUST equal safeTxHash before any key touches bytes.)
 * authorization: plugin-internal token bound to the approved request — never
 *   accepted from agent-supplied params. Bound check: authorization.id must
 *   equal the request being signed.
 * Mismatched identity or response => reject. No silent key switching.
 */
import { ethers } from "ethers";
import { computeSafeTxHash } from "./validate.js";

export class SignerError extends Error {}

function assertAuthorization(authorization, requestRef) {
  if (!authorization || authorization.kind !== "cosign-gate-approved-execution" || !authorization.requestId) {
    throw new SignerError("invalid-authorization");
  }
  if (requestRef && authorization.requestRef !== requestRef) {
    throw new SignerError(`authorization-mismatch: bound to ${authorization.requestRef}, asked to sign ${requestRef}`);
  }
}

export class SoftwareSignerAdapter {
  #wallet = null;
  constructor(logger) {
    this.logger = logger;
    this.adapterType = "software";
  }

  /** Called once at plugin load with the resolved private key (never persisted or logged). */
  setKey(privateKey) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) throw new SignerError("bad-key");
    this.#wallet = new ethers.Wallet(privateKey);
    this.logger?.info?.("cosign-gate: software signer loaded");
  }

  getIdentity() {
    return {
      adapterType: this.adapterType,
      address: this.#wallet ? this.#wallet.address : null,
      algorithm: "secp256k1",
      signatureFormat: "eip712-safe-65b",
      keyExportable: true,
      physicalApproval: false,
      independentDeviceDisplay: false,
      sync: true,
      authorizationEnforcedBy: "plugin-hook",
    };
  }

  getCapabilities() {
    return this.getIdentity();
  }

  async requestSignature(signingRequest, authorization) {
    assertAuthorization(authorization, signingRequest?.safeTxHash);
    if (!this.#wallet) throw new SignerError("not-configured", "software signer key not loaded");

    // Recompute the digest ourselves; never trust a caller-supplied digest.
    const digest = computeSafeTxHash(
      signingRequest.safeAddress,
      signingRequest.chainId,
      signingRequest.message,
    );
    if (digest !== String(signingRequest.safeTxHash).toLowerCase()) {
      throw new SignerError("digest-mismatch", "recomputed SafeTx digest differs from validated reference");
    }

    // ethers signMessage on 32-byte arrays prefixes "\x19Ethereum Signed Message:\n32"
    // — NOT what Safe expects. Safe EOA signatures sign the raw digest:
    //   signature = ECDSA(signkey, safeTxHash), v in {27,28}.
    const { r, s, yParityAndS: _unused, v } = this.#wallet.signingKey.sign(digest);
    void _unused;
    const signature = ethers.concat([r, s, ethers.toBeHex(27 + Number(v) - 27)]).slice(0, 66 + 64 + 2);
    return { signature, signedBy: this.#wallet.address, digest };
  }

  cancel() {
    /* synchronous adapter: nothing in flight */
  }
}

/** Mock adapter for tests: deterministic, records requests, no real crypto. */
export class MockSignerAdapter {
  constructor(address, logger) {
    this.mockAddress = address ?? ethers.Wallet.createRandom().address;
    this.adapterType = "mock";
    this.requests = [];
    this.logger = logger;
  }

  getIdentity() {
    return {
      adapterType: this.adapterType,
      address: this.mockAddress,
      algorithm: "mock",
      signatureFormat: "mock-65b",
      keyExportable: false,
      physicalApproval: false,
      independentDeviceDisplay: false,
      sync: true,
      authorizationEnforcedBy: "plugin-hook",
      mock: true,
    };
  }

  getCapabilities() {
    return this.getIdentity();
  }

  async requestSignature(signingRequest, authorization) {
    assertAuthorization(authorization, signingRequest?.safeTxHash);
    this.requests.push({ signingRequest, authorization, at: new Date().toISOString() });
    // clearly-marked mock signature; never passes real on-chain verification
    return {
      signature: "0x" + "ab".repeat(32) + "cd".repeat(32) + "1b",
      signedBy: this.mockAddress,
      mock: true,
    };
  }

  cancel() {}
}
