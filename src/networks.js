/**
 * Network registry + Safe Transaction Service endpoints.
 * Documented public service endpoints (per-chain subdomains of safe.global).
 * Administrator-overridable via plugins.entries["cosign-gate"].config.serviceOverrides.
 * We NEVER probe arbitrary endpoints from transaction metadata (untrusted).
 */
export const NETWORKS = {
  base: {
    chainId: 8453n,
    label: "Base",
    txService: "https://safe-transaction-base.safe.global",
  },
  sepolia: {
    chainId: 11155111n,
    label: "Sepolia",
    txService: "https://safe-transaction-sepolia.safe.global",
  },
  mainnet: {
    chainId: 1n,
    label: "Ethereum",
    txService: "https://safe-transaction-mainnet.safe.global",
  },
};

/** Parse a supported Safe web app transaction link: .../safes/<addr>/transactions/tx?<id=safeTxHash> */
export function parseSafeTxLink(url) {
  try {
    const u = new URL(url);
    if (!/(^|\.)app\.safe\.global$/.test(u.hostname)) return null;
    const m = u.pathname.match(/\/safes\/(0x[0-9a-fA-F]{40})\/transactions\/tx/);
    if (!m) return null;
    const hash = u.searchParams.get("id");
    if (!hash) return null;
    const host = u.hostname.split(".")[0];
    // hosts like app.safe.global (no network), base.app.safe.global, sepolia.app...
    const network = NETWORKS[host] ? host : null;
    return { safeAddress: m[1], safeTxHash: hash, network };
  } catch {
    return null;
  }
}

/** Resolve a network name/chain reference from a human-supplied hint. */
export function resolveNetworkHint(hint) {
  if (!hint) return null;
  const key = String(hint).trim().toLowerCase();
  if (NETWORKS[key]) return key;
  try {
    const id = BigInt(key);
    for (const [name, net] of Object.entries(NETWORKS)) {
      if (net.chainId === id) return name;
    }
  } catch {
    /* not numeric */
  }
  return null;
}

export const SUPPORTED_NETWORK_LABELS = Object.entries(NETWORKS)
  .map(([k, v]) => `${v.label} (chainId ${v.chainId})`)
  .join(", ");
