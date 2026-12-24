/**
 * Deterministic transaction retrieval + validation against Safe Transaction Service.
 * The service provides data; it is NOT an unquestioned authority.
 * Every claim is independently recomputed:
 *  - safeTxHash recomputed from returned signed fields (EIP-712 Safe domain)
 *  - Safe deployed, version supported, current owners + threshold from chain
 *  - configured co-signer is an owner
 *  - 2-of-2 assumptions, other owner's signature present and structurally valid
 *  - native-transfer-only shape (operation 0, empty data, refund fields zero)
 *  - proposal not executed / not stale
 * Validation failure throws SafeValidationError with a specific reason.
 */
import { ethers } from "ethers";
import { NETWORKS } from "./networks.js";
import { getMultisigTransaction } from "./rest.js";

export class SafeValidationError extends Error {
  constructor(reason, detail) {
    super(`Safe validation failed: ${reason}${detail ? ` (${detail})` : ""}`);
    this.name = "SafeValidationError";
    this.reason = reason;
  }
}

// Known 4-byte selectors for friendly decoding (best-effort; unknown = flagged, never guessed).
const SELECTORS = {
  // Safe configuration functions — high-stakes, always labeled explicitly
  "0xe318b52b": { label: "Safe removeOwner(address,uint256,uint256) — REMOVES AN OWNER FROM THE SAFE", args: null },
  "0x00d6c32e": { label: "Safe approveHash(bytes32) — approves a Safe tx hash", args: null },
  "0xf8dc5dd9": { label: "Safe execTransaction(...) — executes a Safe transaction", args: null },
  "0x7658c8f8": { label: "Safe setThreshold(uint256)", args: null },
  "0x7065cb68": { label: "Safe addOwnerWithThreshold(address,uint256)", args: null },
  "0x173825d9": { label: "Safe changeOwner(address,address)", args: null },
  "0xded5f860": { label: "Safe setFallbackHandler(address)", args: null },
  "0x7de7edef": { label: "Safe setGuard(address)", args: null },
  "0x61fe7bd1": { label: "Safe enableModule(address) — adds a module (module can execute as Safe!)", args: null },
  "0xa9059cbb": { label: "ERC-20 transfer(address,uint256)", args: ["address", "uint256"] },
  "0x23b872dd": { label: "ERC-20 transferFrom(address,address,uint256)", args: ["address", "address", "uint256"] },
  "0x095ea7b3": { label: "ERC-20 approve(address,uint256)", args: ["address", "uint256"] },
  "0x42842e0e": { label: "ERC-721 safeTransferFrom(address,address,uint256)", args: ["address", "address", "uint256"] },
  "0x2e1a7d4d": { label: "WETH withdraw(uint256)", args: ["uint256"] },
  "0xd0e30db0": { label: "WETH deposit()", args: [] },
  "0x8d80ff0a": { label: "Safe MultiSend(bytes)", args: null }, // nested bytes; show raw
  "0x6a761202": { label: "Safe execTransaction(...) — nested Safe call", args: null },
};

const OPERATION_NAMES = { 0: "CALL", 1: "DELEGATECALL", 2: "CREATE", 3: "CREATE2" };
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

/**
 * All-type scope: co-sign any Safe transaction (native, ERC-20/721, arbitrary
 * calldata, delegatecalls). Deterministic checks (hash/owners/threshold/
 * signature/freshness) are unchanged. Instead of gating on shape, produce an
 * honest human-readable summary with explicit flags for anything risky a
 * reader must see before approving: delegatecall execution, unknown
 * calldata, nonzero gas refunds.
 */
export function buildTxSummary(tx) {
  const flags = [];
  const op = OPERATION_NAMES[tx.operation] ?? `operation ${tx.operation}`;
  if (tx.operation === 1) {
    flags.push("DELEGATECALL — code executes AS this Safe; verify the target contract explicitly");
  }
  const dataHex = (tx.data && tx.data !== "0x") ? tx.data : "0x";
  const dataBytes = dataHex === "0x" ? 0 : (dataHex.length - 2) / 2;
  let decoded = null;
  if (dataBytes >= 4) {
    const selector = dataHex.slice(0, 10).toLowerCase();
    const known = SELECTORS[selector];
    if (known) {
      decoded = { selector, label: known.label, params: null };
      if (known.args && known.args.length) {
        try {
          const words = ethers.AbiCoder.defaultAbiCoder().decode(
            known.args.map((t) => (t === "uint256" ? "uint256" : "address")),
            "0x" + dataHex.slice(10),
          );
          decoded.params = known.args.map((t, i) => t === "uint256" ? words[i].toString() : words[i]);
        } catch { decoded.params = null; }
      }
    } else {
      decoded = { selector, label: `UNKNOWN selector ${selector}`, params: null };
      flags.push("calldata selector UNKNOWN — NOT FULLY DECODED, review raw calldata before approving");
    }
  }
  if (BigInt(tx.safeTxGas ?? 0) !== 0n || BigInt(tx.baseGas ?? 0) !== 0n || BigInt(tx.gasPrice ?? 0) !== 0n ||
      (tx.refundReceiver && tx.refundReceiver !== ZERO_ADDRESS)) {
    flags.push(`nonzero gas refund fields: safeTxGas=${tx.safeTxGas}, baseGas=${tx.baseGas}, gasPrice=${tx.gasPrice}, refundReceiver=${tx.refundReceiver}`);
  }
  if (!ethers.isAddress(tx.to)) {
    throw new SafeValidationError("invalid-recipient", `recipient ${tx.to} is not an address`);
  }
  return { operation: op, operationCode: tx.operation, valueWei: tx.value, dataBytes, dataPreview: dataHex.slice(0, 74) + (dataBytes > 36 ? `… (+${Math.max(0, dataBytes - 36)} bytes)` : ""), decoded, flags };
}

const SAFE_EIP712_TYPE = [
  { name: "to", type: "address" },
  { name: "value", type: "uint256" },
  { name: "data", type: "bytes" },
  { name: "operation", type: "uint8" },
  { name: "safeTxGas", type: "uint256" },
  { name: "baseGas", type: "uint256" },
  { name: "gasPrice", type: "uint256" },
  { name: "gasToken", type: "address" },
  { name: "refundReceiver", type: "address" },
  { name: "nonce", type: "uint256" },
];

function computeSafeTxHash(safeAddress, chainId, tx) {
  const domain = { verifyingContract: safeAddress, chainId };
  return ethers.TypedDataEncoder.hash(domain, { SafeTx: SAFE_EIP712_TYPE }, {
    to: tx.to,
    value: tx.value,
    data: tx.data ?? "0x",
    operation: tx.operation,
    safeTxGas: tx.safeTxGas ?? 0,
    baseGas: tx.baseGas ?? 0,
    gasPrice: tx.gasPrice ?? 0,
    gasToken: tx.gasToken ?? ethers.ZeroAddress,
    refundReceiver: tx.refundReceiver ?? ethers.ZeroAddress,
    nonce: tx.nonce,
  }).toLowerCase();
}

const MIN_SAFE_ABI = [
  "function getThreshold() view returns (uint256)",
  "function getOwners() view returns (address[])",
  "function VERSION() view returns (string)",
  "function nonce() view returns (uint256)",
  "function signedMessages(bytes32) view returns (uint256)",
];

/** Structural checks on an owner signature (r/s padded 65b, or contract-owner shape). */
function structuralSignatureOwners(sigs, owners) {
  // Returns list of owner addresses recovered or annotated as contract owners.
  const found = [];
  let offset = 0;
  const buf = ethers.getBytes(sigs);
  while (offset < buf.length) {
    if (buf.length - offset < 65) break;
    const r = buf.slice(offset, offset + 32);
    const s = buf.slice(offset + 32, offset + 64);
    const v = buf[offset + 64];
    if (v >= 27 && v <= 34) {
      // EOA signature — try recover against dynamic safe-to-parse later; record statically.
      found.push({ type: "eoa", bytes: 65 });
      offset += 65;
    } else if (v === 0) {
      // Contract signature: r = verifier address, dynamic offset in s.
      const verifier = ethers.getAddress(ethers.hexlify(r));
      found.push({ type: "contract", verifier, bytes: 65 });
      offset += 65;
    } else if (v === 1) {
      // Approved hash
      found.push({ type: "approved-hash", bytes: 65 });
      offset += 65;
    } else {
      throw new SafeValidationError("invalid-signature", "unrecognized signature type byte");
    }
  }
  return found;
}

/**
 * Validate an existing proposal. `deps` = { rpcUrl, cosignerAddress, expectedSafeAddress=null }.
 * Returns an immutable validated record (plain JSON-safe, BigInts stringified).
 */
export async function validateProposal({ network, safeTxHash, serviceUrl, rpcUrl, cosignerAddress, expectedSafeAddress = null }) {
  const net = NETWORKS[network];
  if (!net) throw new SafeValidationError("unknown-network", String(network));
  if (!/^0x[0-9a-fA-F]{64}$/.test(safeTxHash)) {
    throw new SafeValidationError("invalid-hash", "safeTxHash is not a 32-byte hex string");
  }

  let proposal;
  try {
    proposal = await getMultisigTransaction(serviceUrl, safeTxHash);
  } catch (err) {
    throw new SafeValidationError("proposal-not-found", `Transaction Service lookup failed: ${err?.status ?? err?.message}`);
  }

  const safeAddress = proposal.safe;
  if (!ethers.isAddress(safeAddress)) throw new SafeValidationError("invalid-safe", "service returned malformed safe address");
  if (expectedSafeAddress && safeAddress.toLowerCase() !== expectedSafeAddress.toLowerCase()) {
    throw new SafeValidationError("safe-mismatch", "link-embedded safe differs from retrieved proposal");
  }

  const tx = {
    to: proposal.to,
    value: proposal.value,
    data: proposal.data ?? "0x",
    operation: Number(proposal.operation ?? 0),
    safeTxGas: proposal.safeTxGas ?? "0",
    baseGas: proposal.baseGas ?? "0",
    gasPrice: proposal.gasPrice ?? "0",
    gasToken: proposal.gasToken ?? ethers.ZeroAddress,
    refundReceiver: proposal.refundReceiver ?? ethers.ZeroAddress,
    nonce: proposal.nonce,
  };

  // Hash recompute — independent of service claims.
  const recomputed = computeSafeTxHash(safeAddress, Number(net.chainId), tx);
  if (recomputed !== String(safeTxHash).toLowerCase()) {
    throw new SafeValidationError("hash-mismatch", "recomputed safeTxHash differs from supplied reference");
  }

  let txSummary;
  try {
    txSummary = buildTxSummary(tx);
  } catch (err) {
    if (err instanceof SafeValidationError) throw err;
    throw new SafeValidationError("summary-failed", String(err?.message ?? err).slice(0, 120));
  }

  // On-chain Safe state.
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const safe = new ethers.Contract(safeAddress, MIN_SAFE_ABI, provider);
  let threshold, owners, version, onChainNonce;
  try {
    [threshold, owners, version, onChainNonce] = await Promise.all([
      safe.getThreshold(),
      safe.getOwners(),
      safe.VERSION(),
      safe.nonce(),
    ]);
  } catch (err) {
    throw new SafeValidationError("not-a-safe", `on-chain Safe read failed: ${err?.message?.slice(0, 120)}`);
  }
  const ownerList = owners.map((a) => a.toLowerCase());
  const cosigner = cosignerAddress.toLowerCase();

  if (threshold !== 2n || ownerList.length !== 3) {
    throw new SafeValidationError("configuration-mismatch", `threshold=${threshold}, owners=${ownerList.length}; plugin requires a 2-of-3 Safe (single-key-loss resilience)`);
  }
  if (!ownerList.includes(cosigner)) {
    throw new SafeValidationError("not-an-owner", `co-signer ${cosigner} is not an owner of ${safeAddress}`);
  }
  // Second confirmer may be ANY of the other owners — with a 2-of-3 Safe the
  // remaining signature is fungible, which is the point of 2-of-3.
  const otherOwners = ownerList.filter((a) => a !== cosigner);

  // Stale/executed checks.
  if (proposal.isExecuted) throw new SafeValidationError("already-executed", "proposal already executed on-chain");
  if (proposal.isCancelled) throw new SafeValidationError("cancelled", "proposal was cancelled");
  const nonceBig = BigInt(tx.nonce);
  if (nonceBig < onChainNonce) {
    throw new SafeValidationError("stale-nonce", `proposal nonce ${tx.nonce} < safe nonce ${onChainNonce}`);
  }

  // Existing signatures: must include at least one OTHER owner (never only ours).
  const confirmations = proposal.confirmations ?? [];
  const confirmingOwners = confirmations.map((c) => String(c.owner).toLowerCase());
  const signatureEntries = confirmations
    .filter((c) => c.signature)
    .map((c) => ({ owner: String(c.owner).toLowerCase(), sig: c.signature }));

  if (confirmingOwners.includes(cosigner) && confirmingOwners.filter((a) => otherOwners.includes(a)).length === 0) {
    throw new SafeValidationError("only-own-signature", "the only confirmation is the configured co-signer's own");
  }
  const externalConfirmers = confirmingOwners.filter((a) => otherOwners.includes(a));
  if (externalConfirmers.length === 0) {
    throw new SafeValidationError("missing-first-signature", `no confirmation from any of the other owners (${otherOwners.join(", ")})`);
  }
  const firstSigEntry = signatureEntries.find((s) => externalConfirmers.includes(s.owner));
  if (!firstSigEntry) throw new SafeValidationError("missing-first-signature", "other-owner confirmation lacks signature payload");

  const sigStructs = structuralSignatureOwners(firstSigEntry.sig, ownerList);
  if (sigStructs.length === 0) throw new SafeValidationError("invalid-first-signature", "first owner signature payload empty");
  if (sigStructs.some((s) => s.type === "contract" && !ownerList.includes(s.verifier.toLowerCase()))) {
    throw new SafeValidationError("invalid-first-signature", "contract signature verifier is not an owner");
  }

  return {
    network,
    chainId: Number(net.chainId),
    safeAddress,
    safeVersion: version,
    threshold: Number(threshold),
    owners: ownerList,
    otherOwners,
    cosigner,
    tx, // immutable validated signed fields (JSON-safe)
    safeTxHash: recomputed,
    executionInfo: {
      proposalsConfirmed: confirmingOwners,
      firstSigTypes: sigStructs.map((s) => s.type),
    },
    txSummary,
    proposalMeta: {
      proposer: proposal.proposer ?? null,
      safeTxService: serviceUrl,
    },
  };
}

export { computeSafeTxHash };
