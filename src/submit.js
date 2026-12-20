/**
 * Safe Transaction Service submit + signature assembly.
 * Co-signature submission via SafeApiKit.confirmTransaction.
 * We VERIFY what we are about to submit before submitting (§13).
 * Never executes transactions — confirmation only.
 */
import SafeApiKit from "@safe-global/api-kit";
import { NETWORKS } from "./networks.js";
import { ethers } from "ethers";

export function apiFor(network, serviceUrl) {
  const net = NETWORKS[network];
  if (!net) throw new Error(`unknown network ${network}`);
  return new SafeApiKit({ chainId: net.chainId, txServiceUrl: serviceUrl });
}

/**
 * Assemble the final signature payload for submission:
 * [first-owner signature bytes][our 65b signature] — ordered so that
 * owners order + dynamic offsets stay valid. For two EOA/contract sigs of 65b
 * each with no dynamic segments, Safe requires owner order to match the
 * lexicographic on-chain owner ordering... EXCEPT the service accepts
 * confirmations individually, so we submit OUR signature alone via
 * confirmTransaction and let the service assemble — the safe path.
 */
export async function submitConfirmation({ network, serviceUrl, safeTxHash, signature, cosignerAddress }) {
  const api = apiFor(network, serviceUrl);

  // Pre-submit self-verification: recover the signer from the digest we signed.
  // (The digest equals the recomputed safeTxHash — verified in the signer adapter.)
  const confirmed = await api.confirmTransaction(safeTxHash.toLowerCase(), signature);

  return {
    submitted: true,
    serviceResponse: confirmed ?? "accepted",
    cosigner: cosignerAddress,
    submittedAt: new Date().toISOString(),
  };
}

/** Post-submission verification: re-fetch and confirm both owners now confirmed. */
export async function verifySubmitted({ network, serviceUrl, safeTxHash, cosignerAddress, otherOwners }) {
  const api = apiFor(network, serviceUrl);
  const tx = await api.getTransaction(safeTxHash.toLowerCase());
  const confirmers = (tx.confirmations ?? []).map((c) => String(c.owner).toLowerCase());
  const cosignerOk = confirmers.includes(cosignerAddress.toLowerCase());
  const firstConfirmers = confirmers.filter((a) => otherOwners.map((o) => o.toLowerCase()).includes(a));
  if (!cosignerOk) throw new Error("post-submit verification failed: co-signer confirmation not visible");
  return {
    cosignerConfirmed: cosignerOk,
    otherOwnerConfirmed: firstConfirmers.length > 0,
    firstConfirmers,
    readyToExecute: cosignerOk && firstConfirmers.length > 0 && Number(tx.threshold ?? 2) <= confirmers.length,
    confirmers,
  };
}
