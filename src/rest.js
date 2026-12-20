/**
 * Safe Transaction Service REST client (direct, documented endpoints).
 * Replaces api-kit usage for getTransaction + confirmTransaction: api-kit v5
 * requires a developer API key for its default endpoint and mishandles
 * custom txServiceUrl paths; plain REST is stable and keyless.
 */
const BASE_FALLBACK = { base: 8453, sepolia: 11155111, mainnet: 1 };

export function serviceBase(serviceUrl) {
  return serviceUrl.replace(/\/+$/, "");
}

export async function getServiceConfig(serviceUrl) {
  const r = await fetch(`${serviceBase(serviceUrl)}/api/v1/about/`, { signal: AbortSignal.timeout(20_000) });
  if (!r.ok) throw new Error(`service config ${r.status}`);
  return r.json();
}

export async function getMultisigTransaction(serviceUrl, safeTxHash) {
  const url = `${serviceBase(serviceUrl)}/api/v1/multisig-transactions/${String(safeTxHash).toLowerCase()}/`;
  const r = await fetch(url, { signal: AbortSignal.timeout(30_000), headers: { accept: "application/json" } });
  if (r.status === 404) throw Object.assign(new Error("proposal not found"), { status: 404 });
  if (!r.ok) throw Object.assign(new Error(`service ${r.status}`), { status: r.status });
  return r.json();
}

/**
 * Post our co-signature confirmation for an existing multisig proposal.
 * signature: 65b rsv hex (v 27/28 — EIP-712 Safe digest, EOA convention).
 * Returns the service's response JSON.
 */
export async function postConfirmation(serviceUrl, safeTxHash, signature) {
  const url = `${serviceBase(serviceUrl)}/api/v1/multisig-transactions/${String(safeTxHash).toLowerCase()}/confirmations/`;
  const r = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ signature: String(signature) }),
    signal: AbortSignal.timeout(45_000),
  });
  if (!r.ok && r.status !== 201 && r.status !== 200) {
    const body = await r.text().catch(() => "");
    throw new Error(`confirmation post failed ${r.status}: ${body.slice(0, 300)}`);
  }
  return r.status === 204 ? { accepted: true } : r.json().catch(() => ({ accepted: true }));
}

export { BASE_FALLBACK };
