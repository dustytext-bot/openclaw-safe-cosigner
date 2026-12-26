# cosign-gate: OPTIGA Trust M (TrustM) signer backend — change summary + lessons

_for the Telegram/other agent — 2026-12-24, authored by the main build session_

## What changed in the plugin (development branch, 4ede10f → 9f8e210)

New optional hardware backend. Software signer and mock remain untouched and are still the defaults.

| File | Change |
|---|---|
| `src/signers-optiga.js` | **NEW.** `OptigaTrustMAdapter` — same 4-call contract as `SoftwareSignerAdapter` (getIdentity / getCapabilities / requestSignature / cancel). Sign-only: never provisions, never touches KEY2/factory key. |
| `index.js` | `loadSigner()` gained a backend switch: `cfg.signerBackend: "software" (default) \| "optiga"`. Optiga branch reads `cfg.optiga { slot, pubkeyFile, signerAddress, python?, bridge?, rpId?, origin? }`. **Fail-closed:** if optiga is configured but init fails → signer goes to mock (disabled), never silently falls back to the software key. `signerMode()`/`securityMode` in `cosign_signer_info` are now adapter-aware. |
| `src/signers-optiga.js` (helper) | Local verify moved OUT of node:crypto — `node:crypto`'s one-shot `verify()` hashes its input, so it cannot verify a pre-hashed digest. Verification runs through the bridge (`verify` subcommand, pyca `ECDSA(Prehashed(SHA256))`) — wedgie's reviewed recipe. |
| `openclaw.plugin.json` | configSchema extended with `signerBackend` enum + the `optiga` block (slot enum excludes KEY2 `0xE0F1` and factory `0xE0F0`). Required: this schema gate was what blocked the first reload — see lessons. |
| `test/signers-optiga.test.js` | **NEW.** 9 tests: digest-mismatch fail-closed before any chip call, auth-mismatch, bridge-error propagation (no fallback), contract-sig byte layout, fake-chip happy path. |
| `test/optiga-live.test.js` | **NEW.** Chip-in-loop suite, gated by `OPTIGA_LIVE=1` + `OPTIGA_PUBKEY_FILE`. Skipped by default/CI. |

Outside the repo (not shipped with plugin): `~/cosign/bridge/optiga_bridge.py` (CLI the adapter spawns per operation), `webauthn-signer.mjs` (contract-sig builder + `signerProxyAddress`), `provision.py` + `PROVISIONING.md` (owner-run genkey/selftest/lock ceremony), `webauthn-sig-spec.md` (byte-format spec).

## Runtime shape after the change

- `cosign_signer_info` reports: `adapterType: optiga`, `mode: optiga`, real chip-backed fields (`hardwareAttestation: true`, `keyExportable: false`, `chipSlot`, `signerProxy`).
- Signature emitted: Safe **contract signature** (65B static owner‖65‖v=0 + WebAuthn ABI payload, 385B total) for Safe's audited `SafeWebAuthnSignerProxy` (safe-modules passkey, Cyfrin-audited). The chip holds a P-256 key (NOT secp256k1) — it signs only through this contract-owner path; it is not an EOA.
- Signing flow per request: recompute SafeTx digest → **wrap** into WebAuthn digest `sha256(authenticatorData ‖ sha256(clientDataJSON))` (safeTxHash as challenge, rpId `wedgie.dev`, flags `0x05`, signCount 0) → chip signs (bridge, ~200ms) → local pyca-Prehashed verify against recorded pubkey → assemble contract-signature bytes → submit to Safe Transaction Service.
- Proven end-to-end on Sepolia: service accepted the 385-byte contract sig (HTTP 201), both confirmations visible, tx marked ready-to-execute.

## Config (current live values)

```json
"signerBackend": "optiga",
"optiga": {
  "slot": "0xE0F2",
  "pubkeyFile": "/home/openpi/cosign/cosigner-pubkey.hex",
  "signerAddress": "0x14Dd899173B4599cBC586b342a37F2220F609ffC",
  "python": "/home/openpi/cosign/optiga-venv/bin/python",
  "bridge": "/home/openpi/cosign/bridge/optiga_bridge.py"
}
```

## ⚠️ How to change the signer address (the thing that tripped US up)

1. `openclaw.json` → `plugins.entries.cosign-gate.config.optiga.signerAddress` — write the new address. Validate with `openclaw config validate`.
2. `openclaw plugins reload cosign-gate` is **NOT enough for config changes.** Plugin hot reload picks up code changes but NOT `pluginConfig` updates — the reload even reports `restartRequired: false` for config-only changes, which is misleading. We burned two reloads plus a forced-source-change reload before discovering this.
3. The config only reaches the running tool instance after a **gateway restart** (`/restart`). After restart, `cosign_signer_info` shows the new address.
4. Address truth rule: **never derive the proxy address yourself** — ask the factory: `eth_call` to factory `0x1d31F259eE307358a26dFb23EB365939E8641195` selector `0x0d2f0489` with args `(x, y, verifiers=0x100<<160)` → returns the proxy address. Identical on Base and Ethereum Sepolia. Same address on every chain where that factory + RIP-7212 precompile exist.
5. The address must ALSO have code: deploy once via `createSigner` (selector `0x26a53db8`? no — the deployed factory's create is `0x0d2f0489` too; it's both view-if-exists and create-if-missing), then `addOwner`/`swapOwner` it into the Safe. A seat pointing at an address with no code will be rejected by the Safe service as "signature not valid".

## Lessons learned (all bitten, all recorded)

1. **The factory is the single source of truth for proxy addresses.** Hand-ported CREATE2 math (from wedgie `eth.ts`) produced `0x908C…1657` — wrong. Factory `getSigner` says the chip key's proxy is `0x14Dd…9ffc`. We seated the phantom as owner first and burned a Safe-tx cycle. Rule: query `getSigner` on-chain, never compute locally.
2. **The chip signs the WebAuthn-wrapped digest, not the raw SafeTx hash.** The proxy verifies `sha256(auth ‖ sha256(clientDataJSON))`. Local pubkey-verify passes either way (it only proves *the chip signed what we sent*), so the mismatch only showed up on-chain. Wedgie's `wedgieSign` is the reference.
3. **`node:crypto` cannot verify pre-hashed ECDSA digests.** Its one-shot `verify()` always hashes. Use the python bridge's verify (pyca `Prehashed`) — also wedgie's documented host-verify recipe.
4. **Chip pubkey visibility:** a Trust M hands out the pubkey ONLY at genkey. `cosigner-pubkey.hex` is the sole record — it's NOT secret (public key), but it IS irreplaceable; back it up. Everything derives from it (proxy address, local verification).
5. **Chip key ≠ EVM key.** P-256/WebAuthn key, no EOA address, no direct funds receive/spend. It owns Safes only through the proxy contract. Don't send funds to the proxy expecting sweep functionality — the Safe signer proxy is ERC-1271 verify-only.
6. **The bridge's stdout contains driver noise** (GPIO/libgpiod/i2c probe lines) before the JSON — parse the LAST `{...}` line, not the whole stream.
7. **`api.pluginConfig` staleness:** see ⚠️ above — code changes reload fine; config changes need restart.
8. **The factory's dispatch selectors differ from both wedgie's doc names and repo-main** (`0x0d2f0489` = getSigner/createSigner hybrid, `0xa541d91a` = pure getSigner view, `0x5a28a1db` = singleton view). Resolve by gas estimation on an eth_call/estimateGas pair (deploy ≈ 587k gas, view ≈ 21k) rather than trusting names.
9. **P-256 precompile (RIP-7212) is live and functional on Base, Base Sepolia, Ethereum Sepolia** (verified: valid sig → `1`, tampered → `0`). Ethereum mainnet viable post-Pectra.
10. **Restart voids grants** — the plugin voids all authorized approvals on boot by design; never reload/restart with a live approval card pending.

## Chip state (for reference)

- OPTIGA Trust M on i2c-1 @ 0x33, fresh chip: KEY3 = our cosigner key, **locked** (LcsO=0x07, non-replaceable, non-exportable, ever). KEY2 empty (wedgie's slot, untouched). Audit counter 0xE121 reserved (value 0, threshold max).
- Pubkey: `0489c5452eb436d44fc5ba9fbcc37a6379738ec9ee5a69b69e0f45debca30b53d84db3056d11b3e4ddd376e523c389765f9c2278143c4947287edc8988970bac75` — backed up at `~/cosign/cosigner-pubkey.hex` (0600). Owner should also keep an out-of-band copy.
- Testnet artifacts (Sepolia): new 2-of-3 Safe `0xeF06BBa359D28CDed98fADcC2d1C86e5fd6C4F19` (owners: chip proxy, `0xB3b1A119…7D5`, `0x2DBbdfbb…3F47`, threshold 2). Old Safe `0x8170…84f0B` still lists the phantom `0x908C…1657` as a dead owner (harmless; threshold 2 unaffected; cleanup optional).
- Demo EOA `0x2DBbdfbb…3F47` (~0.0001 ETH Sepolia) is the sender of record for deploys; used by both main and tg agents.
