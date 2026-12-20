#!/usr/bin/env node
/**
 * Local demo harness — OUTSIDE the plugin. Executes a FULLY co-signed Safe
 * transaction on a testnet to prove end-to-end compatibility. The production
 * plugin receives no execution tool; this file exists only for the demo (§15).
 *
 * Usage:
 *   node demo/harness-exec.js <safeTxHash> <network> <firstOwnerKeyFile> <executorKeyFile>
 * Requires the proposal to already have threshold-many confirmations.
 * Uses a disposable demo Safe + disposable keys. Never run with production keys.
 */
import SafeApiKit from "@safe-global/api-kit";
import Safe from "@safe-global/protocol-kit";
import { NETWORKS } from "../src/networks.js";
import { readFileSync } from "node:fs";

const [hash, network, firstOwnerKeyFile, executorKeyFile] = process.argv.slice(2);
if (!hash || !network || !firstOwnerKeyFile || !executorKeyFile) {
  console.error("usage: harness-exec.js <safeTxHash> <network> <firstOwnerKeyFile> <executorKeyFile>");
  process.exit(1);
}
const net = NETWORKS[network];
if (!net) {
  console.error(`unsupported network: ${network} (supported: ${Object.keys(NETWORKS).join(", ")})`);
  process.exit(1);
}

const api = new SafeApiKit({ chainId: net.chainId, txServiceUrl: net.txService });
const tx = await api.getTransaction(hash.toLowerCase());
console.log(`demo: executing Safe ${tx.safe} tx ${hash} (${net.label}), confirmations: ${tx.confirmations?.length}/${tx.threshold}`);

if ((tx.confirmations?.length ?? 0) < Number(tx.threshold)) {
  console.error("demo: not enough confirmations to execute");
  process.exit(1);
}

const safeSdk = await Safe.init({
  provider: rpcProviderUrl(net),
  signerOrSafeAccount: readFileSync(executorKeyFile, "utf8").trim(),
});
const safeTx = await safeSdk.createTransaction({ safeTransactionData: { to: tx.to, value: tx.value, data: tx.data ?? "0x", nonce: Number(tx.nonce) } });
// The actual execution must replay the EXACT approved tx; a raw `eth_sendTransaction`
// of the fully-signed payload is the honest path. protocol-kit executeTransaction
// requires the executor to be the relayer of the final signature set.
const execResult = await safeSdk.executeTransaction(safeTx);
console.log("demo: execution hash:", typeof execResult === "object" ? execResult.hash : execResult);

function rpcProviderUrl(n) {
  return process.env.COSIGN_RPC_DEMO || { base: "https://mainnet.base.org", sepolia: "https://rpc.sepolia.org", mainnet: "https://eth.llamarpc.com" }[n.chainId.toString() === "8453" ? "base" : n.chainId.toString() === "11155111" ? "sepolia" : "mainnet"];
}
