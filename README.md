# cosign-gate — Remote Safe Co-Signer

Code-enforced remote co-signature for existing Safe multisig proposals, approved
once per transaction from Telegram. Standalone OpenClaw plugin. **Never creates,
executes, or proposes transactions.** Signing-key adapter interface ready for
later hardware backends (Trust M — not yet wired).

## Quickstart (minimal install)

1. **Load the plugin** — add to `~/.openclaw/openclaw.json`:

   ```json5
   plugins: { load: { paths: ["~/.openclaw/plugins/cosign-gate"] } }
   ```

2. **Set the signing key** (the ONLY unavoidable setup). Preferred: expose the
   dedicated key via the gateway environment from the secret system as
   `COSIGN_SIGNING_KEY`. Alternative: admin-only config
   `plugins.entries["cosign-gate"].config.signingKeyFile` pointing at a `0600`
   file. Without one, the plugin runs a **mock signer** (demo only).

3. **Approvals out of the box** — the plugin binds to the `main` agent and the
   existing Telegram account/owner defaults. The only live-config change is the
   additive routing entry (see `INSTALL-CONFIG.md`). The `snarling/display`
   in-person target is untouched.

4. Use it from Telegram:

   > Co-sign this Safe transaction: 0x<safeTxHash> on Base

   You get agent analysis/discussion, then the **official approval card** built
   in code from independently validated fields. **Approve once** co-signs and
   submits a confirmation (a confirmation is NOT execution). **Deny** blocks.

## What it validates (deterministic, before any approval)

- safeTxHash recomputed from returned signed fields (EIP-712, exact domain)
- Safe deployed on-chain, **2-of-3** (threshold 2, three owners — no single-key lockout), supported version
- configured co-signer is a current owner; at least one OTHER owner's signature present;
  a proposal whose only signature is our own is rejected
- native-transfer shape only (CALL, empty data, zero gas/refund fields)
- proposal not executed/cancelled; nonce not stale

Validation failure **blocks signing and cannot be overridden by anyone**,
including the approval card.

## Security modes

- **Simple mode (default, software key on this machine):** convenient. An agent
  able to read the key and run arbitrary code could bypass the plugin. This is
  **workflow enforcement, not isolated key enforcement.**
- **Isolated mode (future):** separate service identity owns the key/hardware;
  agent lacks access to keys, service code, device files, authorization
  credentials. A separate process alone is NOT isolation.
- **Hardware extension:** `src/signers.js` defines the adapter interface
  (`getIdentity/getCapabilities/requestSignature/cancel`, authorization bound to
  the exact request, mock adapter for tests). Trust M note from design phase:
  P-256 signatures need compatible contract-owner verification — not an
  ordinary secp256k1 EOA key.

## Agent tools

- `cosign_request(reference, network?)` — validate + open a request
- `cosign_status(requestId)` — real state
- `cosign_cancel(requestId)` — cancel before signing (a produced signature
  cannot be revoked by cancelling)
- `cosign_signer_info()` — public identity/capabilities, no secrets
- `cosign_execute(requestId)` — internal/gated: requires the official
  allowed-once approval card before it can run. Not exposed as an approval
  override; agent assertions are irrelevant to it.

Analysis is commentary: its failure/timeout never blocks the factual approval
card, and it can never rewrite validated facts.

## Decisions & guarantees

- `allowedDecisions: ["allow-once","deny"]` — no allow-always, ever; every
  co-sign needs a fresh human tap.
- Approval is consumed **atomically** exactly once; duplicate/concurrent
  callbacks cannot sign twice (tested).
- Restart **voids** any unconsumed authorization (tested).
- No automatic retries of uncertain signing; a produced signature stays usable
  for manual verified resubmission.
- The card description is generated **in code from validated fields** — never
  from agent text or transaction metadata.
- Logs carry public identifiers only; keys/tokens are never logged or stored in
  the state file.

## Tests

`node --test test/` — 16 tests: unit (state/links/hash/signers) + flow
(approved-once, deny/timeout/cancel, override-block, late-analysis immutability,
concurrent-once, fail-closed). No real funds; mock adapters and local fixtures.

## Troubleshooting (gotchas hit during live bring-up, 2026-12-19)

These were real failures observed installing this plugin on OpenClaw 2026.10.5.

1. **`TypeError: Invalid URL` at register; plugin shows "enabled" but zero tools.**
   Gateway's tool surface comes from the plugin's `register()` call — if that
   crashes, the plugin still lists as enabled (load succeeded) but exposes
   nothing. Symptom: agent sees no `cosign_*` tools; `openclaw plugins doctor --json`
   shows `failurePhase: "register"`. Cause: resolving paths via
   `fileURLToPath(new URL(import.meta.url))` — the gateway loader shapes module
   URLs differently. Fix: derive paths from `api.source` (the gateway's own
   authoritative source path), never from `import.meta.url` gymnastics.

2. **`Error: hook registration missing name`; warning "api.registerHook
   registrations for it are not invoked".**
   `before_tool_call` is dispatched by the typed hook runner:
   `api.registerHook(...)` for that event is BOTH ignored and malformed in a
   way that crashes register. Fix: use `api.on("before_tool_call", handler,
   { matcher: [...], priority })` — the typed hook API (matcher honored).

3. **Tools visible but approval card never appears; execute hangs.**
   If tool names were added to an agent's policy (`tools.alsoAllow` in the
   agent settings) *before* the plugin's typed hook was live in the registry,
   the assembled surface keeps tool definitions without hook wiring. Fix:
   apply config/tool grant, load plugin, then **restart the gateway** so tools
   are assembled from the plugin record with the hook attached. Failure mode:
   run freezes after `cosign_execute`; plugin `state.json` shows
   `approval: null` (hook never fired) and no card is delivered.

4. **SafeApiKit v5 `getTransaction` fails against the public TX service.**
   api-kit v5 requires a developer API key for its default endpoint and does
   not handle custom `txServiceUrl` paths as expected (Not Found). Fix: this
   plugin ships a direct REST client (`src/rest.js`) against the documented
   TX-service endpoints; the api-kit dependency is no longer used for lookups
   or confirmations.

5. **Default Sepolia RPC silently hangs on Safe reads.** Configure a responsive
   endpoint per network via `rpcOverrides` (e.g.
   `{"sepolia":"https://ethereum-sepolia-rpc.publicnode.com"}`).

Diagnostic levers:
- `openclaw plugins doctor --json` — shows `register` failures verbatim
- `~/.openclaw/plugins/cosign-gate/state.json` — per-request state machine
  (state, approval object, signature, submission)

## Not included (deliberately)

- No proposal creation, execution, UserOperations, owner changes, arbitrary
  hash signing, trading/behavior services, wallet apps.
- No hardware provisioning or chip locking (Trust M backend is a later phase).
- No audit claims from Safe or Wedgie reuse (wedgie: explicitly not audited).
