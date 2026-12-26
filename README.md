# OpenClaw Safe Co-Signer

**ClawHub package:** `openclaw-safe-cosigner` (publisher `snarflakes`) · **plugin id:** `cosign-gate` · install: `openclaw plugins install clawhub:openclaw-safe-cosigner`

Code-enforced remote co-signature for existing Safe multisig proposals, approved
once per transaction from Telegram. Standalone OpenClaw plugin. **Never creates,
executes, or proposes transactions.** Signing-key adapter interface ready for
later hardware backends (Trust M — not yet wired).

## First install: what you get by default (read this first)

Out of the box — loaded but unconfigured — the plugin does this:

| Behavior | Default state on first boot |
|---|---|
| Signing | **MOCK signer active** (demo markers, not on-chain valid). It will NOT produce real signatures and will NOT touch your Safes. |
| Real co-signing | Refuses: `cosign_request` detects no configured key and blocks with instructions |
| Approval cards | Not offered; nothing to authorize yet |
| Hardware (Trust M) | **Off.** `signerBackend` defaults to `"software"`; opt-in only |
| Agent gating | Binds to agent `main`; calls from other agents rejected |
| Networks | Sepolia/Base/mainnet TX-service endpoints built in (no keys needed for reads) |
| Telegram | Inert until `approvals.plugin.targets` gains a Telegram entry |
| Transactions | NEVER creates, executes, or broadcasts anything — confirmations only |

So first boot = inert mock. The onboarding sequence to reach real co-signing:

1. **Pick a network + Safe**: an existing 2-of-3 Safe (threshold 2, three owners) with the co-signer listed as an owner.
2. **Add the co-signer key** — via your secret system (`COSIGN_SIGNING_KEY`) or a 0600 key file (`signingKeyFile`). This is the only mandatory setup step.
3. **Add approval routing** — a Telegram target in `approvals.plugin.targets` (+ your numeric TG user ID as resolver) so the card reaches you.
4. **Restart/reload per scope** — code changes reload; **config changes need a gateway restart** (a trap documented repeatedly below).
5. **Verify identity**: `cosign_signer_info` should show your co-signer address, `software`/`optiga` adapter, and the security-mode label — check it before the first real card.

6. **Optional — upgrade custody to the OPTIGA Trust M (hardware signer):**
   after software mode works end-to-end, switch `signerBackend` to `"optiga"`
   and fill the `optiga` block (chip slot, pubkey file, signer proxy address
   queried on-chain from the SafeWebAuthnSignerFactory, venv + bridge paths).
   Provision the chip first (owner-run genkey/lock ceremony outside the
   plugin — see the provisioning notes; the pubkey file it produces is the
   sole identity record: back it up). Then **restart** the gateway (config
   changes need a restart, not just a reload), and confirm with
   `cosign_signer_info`: `adapterType: optiga`, `hardwareAttestation: true`,
   `keyExportable: false`. From here on the co-signer key physically cannot
   leave the chip — isolated-key custody. Fail-closed throughout: chip or
   bridge errors refuse the request; the plugin never silently falls back to
   software signing. Details in Security modes (next section).

## Switching key sources (software ↔ optiga)

Both backends can stay configured; one plugin setting chooses which is active.
Each backend signs only Safes where **its** address is an owner — so a switch
chooses which Safe the plugin serves (chip proxy seat vs. software EOA seat),
not just which key material signs.

**Switch to the secret-store / software key** (`COSIGN_SIGNING_KEY`, the
pre-hardware path):

1. `plugins.entries.cosign-gate.config.signerBackend` → `"software"`
2. Remove the `optiga` config sub-block (save a copy first if you want it
   preserved — config files don't take comments)
3. Ensure `COSIGN_SIGNING_KEY` is wired: secret system → gateway env. If it
   was added after the last gateway boot, the restart in the next step wires it
4. **Restart the gateway** (reload does not apply config changes — documented
   below). No pending approval card at that moment; a restart voids live grants
   and pending cards by design
5. Verify: `cosign_signer_info` must show `adapterType: "software"`, the exact
   co-signer address you expect, and the security-mode label, before the first
   real request
6. Dry-run: feed a safeTxHash from a Safe where that key is an owner; expect
   the full card → tap → service-verified flow as before

**Switch to the chip (optiga)**: same six steps in reverse — flip
`signerBackend` to `"optiga"`, restore the `optiga` block, restart, and verify
`cosign_signer_info` shows `adapterType: "optiga"` + `hardwareAttestation:
true` before the first real request. Both Safe seats can remain owners
indefinitely; the unused one is simply dormant.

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
- **all transaction types co-signable** (native ETH, ERC-20/721, arbitrary
  calldata, delegatecalls): risky shapes are not blocked, they are **flagged
  on the approval card** (DELEGATECALL executes as the Safe; unknown calldata
  selectors marked NOT FULLY DECODED; nonzero gas refunds listed)
- proposal not executed/cancelled; nonce not stale

Validation failure **blocks signing and cannot be overridden by anyone**,
including the approval card.

## Security modes

- **Simple mode (default, software key on this machine):** convenient. An agent
  able to read the key and run arbitrary code could bypass the plugin. This is
  **workflow enforcement, not isolated key enforcement.**
- **Isolated mode — SHIPPED as the OPTIGA Trust M backend** (`signerBackend:
  "optiga"`): the P-256 key lives inside the chip (non-exportable, slot-locked),
  the agent never touches key material, and authorization is bound to the exact
  validated request. A separate process alone is NOT isolation — the chip is.
- **Hardware details (`src/signers-optiga.js`):** same adapter contract as the
  software/mock signers (**getIdentity / getCapabilities / requestSignature /
  cancel**). Sign-only — never provisions, never touches other slots. The chip
  signs through Safe's **WebAuthn signer proxy contract** (RIP-7212
  precompile): the plugin recomputes the SafeTx digest, wraps it into a WebAuthn
  digest (`sha256(authenticatorData ‖ sha256(clientDataJSON))`), the chip signs
  the wrapper (~200 ms via a Python bridge), the payload is locally
  pre-hashed-verified against the recorded pubkey (pyca `Prehashed` —
  `node:crypto` can't verify pre-hashed digests), and the 385-byte contract
  signature is submitted. Proven end-to-end on Sepolia; 9 unit tests +
  chip-in-loop suite gated behind `OPTIGA_LIVE=1`.
- **Fail-closed, no silent fallback:** chip/bridge errors surface as request
  errors — the plugin never degrades to software signing.
- **Config + trap:** `signerBackend: "optiga"` + an `optiga` block (slot,
  pubkey file, proxy address, venv/bridge paths) in the plugin config; the
  proxy address is queried from the SafeWebAuthnSignerFactory on-chain, never
  computed. **`openclaw plugins reload` applies code but NOT config changes —
  config edits need a gateway restart.**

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

## Tool exposure & approval — what installers need to know (important)

OpenClaw gates plugin tool surfaces per agent, and **plugin tools are not
guaranteed to be model-visible for your agent out of the box** — visibility
depends on your gateway's tool policy for that agent (`tools.allow` /
`tools.alsoAllow` / deny lists, default-deny setups, etc.).

Practical checklist after registration:

1. Check what your agent can see. In a session with your agent, ask it which
   tools it has (or query your gateway's tool list). If `cosign_request`,
   `cosign_status`, `cosign_cancel`, `cosign_signer_info`, and `cosign_execute`
   are NOT visible, add their names to the agent's tool allow-list.

2. On the reference installation we validated (OpenClaw 2026.10.5), the
   `main` agent ran with a default-deny tool posture, so the tools were made
   visible by adding to `agents.entries.main.tools.alsoAllow`:

   ```json5
   {
     // per-agent tool policy
     tools: {
       alsoAllow: [
         "cosign_request", "cosign_status", "cosign_cancel",
         "cosign_signer_info", "cosign_execute"
       ]
     }
   }
   ```

   Then restart the gateway so the agent's tool surface is re-assembled with
   the plugin's approval hook attached (see Troubleshooting #3 — a config
   change alone is not enough if the plugin's hook registered after the
   surface was built).

3. If you use a different agent for Telegram, apply the same tool policy for
   its agent id, or confirm your gateway's default already admits
   plugin-provided tools.

4. **Approval actions from Telegram**: being able to CALL the tools is separate
   from being able to RESOLVE the approval card. The official approve/deny card
   routes to configured `approvals.plugin.targets` and requires the Telegram
   approver list (numeric Telegram user IDs) — see INSTALL-CONFIG.md section 2.
   If nothing can resolve the card, plugin approvals fail closed (blocked).

Net effect: with a default-deny agent, yes — you'll likely need to explicitly
allow the five tool names, then restart. With a permissive posture the tools
may already be visible; check before assuming.

## Binding to a different agent, account, or approver

Defaults: the plugin binds to the **`main` agent**, the **default Telegram
account**, and the **gateway owner** as the approver (via the Telegram
approver resolution: `execApprovals.approvers` or its numeric owner-ID
fallback). None of these are hard-wired — each is one config field.

- **Different agent** (e.g. a dedicated `signer` agent):
  `plugins.entries["cosign-gate"].config.allowedAgentId = "<agentId>"`.
  Only that agent's cosign tool calls are gated and served; calls from other
  agents are rejected by the gate. Restart the gateway after the change so
  the tool surface re-assembles (same restart rule as any policy edit).
  Its tool policy also needs the five `cosign_*` names allowed (see Tool
  exposure below) if that agent uses a default-deny posture.
- **Different Telegram account**: approvals route through
  `approvals.plugin.targets` — add/point an entry
  `{channel: "telegram", to: "<numericTgUserId>"}` for the account that
  should receive the cards. To *resolve* (tap approve) from a different
  person/bot, their numeric Telegram user ID must be in the Telegram
  approver list (`channels.telegram.execApprovals.approvers`, or reachable
  via the owner-ID fallback for that account).
- **Multiple approvers / co-owner taps**: not in v1 — allowedDecisions are
  `["allow-once", "deny"]` from a single approved resolution; a second human
  signature layer would be a Safe-level change (add owners/threshold), not a
  plugin setting.
- The in-person `snarling/display` routing target is independent and
  untouched by any of these changes.

Full field reference: `INSTALL-CONFIG.md` (sections 2 and 3).

## How it works (grant-driven pipeline)

The approval tap drives everything. The `before_tool_call` gate attaches an
official approval card to `cosign_execute`; when the trusted owner resolves it
(Telegram button tap or typed `/approve <id> allow-once`), the plugin's
`onResolution` runs the **entire remaining pipeline itself**:

1. atomically consumes the authorization and reserves the transaction
   (`network:safe:hash:cosigner` — one signature per tx, per co-signer)
2. pre-sign revalidation against live state (proposal not executed/cancelled,
   2-of-3 intact, co-signer still an owner, nonce current, a valid prior
   confirmation from another owner present)
3. signs with the configured signer (digest recomputed from validated fields)
4. posts the confirmation to the Safe Transaction Service and verifies it is
   service-visible

**This is independent of the agent session** — a retried, dead, or jammed agent
run cannot orphan an approval. The agent's later `cosign_execute`/status calls
receive the truthful terminal outcome ("already co-signed and submitted
successfully — verified") rather than an error.

Companion behavior rules for agents (analysis is commentary, no background
stage exists, truthful reporting) live in
`skills/safe-cosign-review/SKILL.md`, shipped with the plugin.

## Runtime requirements — what the underlying stack needs

Everything runs on standard EVM/Ethereum infrastructure; nothing exotic or
device-specific is required for the software path.

### Runtime
- **Node.js ≥ 20** (built and tested on Node v24); ESM (`"type": "module"`).
- An OpenClaw gateway (verified on **2026.10.5**) with the plugin system
  (`plugins.load.paths`) and the `before_tool_call` typed hook API.
- Outbound HTTPS to (all plain reads/posts of JSON, no API keys):
  - Safe Transaction Service for your chain —
    `https://safe-transaction-<network>.safe.global` (proposal lookup + signature confirmation)
  - An EVM JSON-RPC endpoint for on-chain reads (Safe owners/threshold/version/nonce).
    Defaults per network are built in; override any of them via
    `rpcOverrides` (`sepolia`, `base`, `mainnet`) or `COSIGN_RPC_<NETWORK>` env.
- No database: state is a JSON file with atomic rename semantics
  (`state.json` next to the entry).

### Signing
- **Any Ethereum private key** (secp256k1) that is an owner of the target Safe.
  The plugin consumes it as `COSIGN_SIGNING_KEY` (gateway env, typically from
  the secret system) or a `0600` restricted key file (`signingKeyFile`).
- Signature scheme: EIP-712 `SafeTx` digest signed directly (Safe's EOA
  convention, 65-byte r/s/v). The digest is always recomputed locally from
  validated fields; nothing external dictates the bytes to sign.
- The key's ledger address must be registered as an owner (2-of-3 shape:
  threshold 2, three owners) before any proposal will validate.

### Executing fully-signed transactions (optional, demo harness only)
Executing is NOT part of the plugin. If you want the finished proof —
broadcasting the fully-signed Safe transaction — the demo harness
(`demo/harness-exec.js`) additionally uses:
- `@safe-global/protocol-kit` (Safe SDK for execution simulation/submission)
- `@safe-global/api-kit` (signature fetching)
- An RPC endpoint with sufficient gas funding in the **executor** key (the
  executor does not need to be an owner; it pays gas only).

The plugin itself depends only on:
- **`ethers` v6** (key handling, EIP-712 hashing, address/recovery math)
- OpenClaw's `openclaw/plugin-sdk/*` (provided by the host runtime; aliased
  automatically by the gateway loader)
- Safe Transaction Service + an EVM RPC over plain HTTPS (no SDK, no API key)

`@safe-global/api-kit` and `@safe-global/protocol-kit` are declared for the
demo harness; the co-sign flow runs without them.

### Chain coverage
Ships with Base, Sepolia, and Ethereum mainnet TX-service endpoints. Add a
network by extending `src/networks.js` with its chainId + service URL —
no other code changes needed.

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

- **Grant recorded (allow-once) but nothing signs; card re-presents.**
  Lifecycle causes we hit, in check order: (1) an analysis-running marker
  blocks authorization (only RUNNING analysis should defer; absent/failed
  analysis must not), (2) pre-sign revalidation throwing (missing import,
  stale-reservation conflict) — check `pipelineError`/`error` in
  `state.json`; journal lines for "grant-driven pipeline" show what actually
  ran, (3) the agent-session run died before consuming its grant — fixed by
  the grant-driven pipeline; on an older build, restart the flow (fresh
  request + fresh approval).
- **Silent success / reported failure.** An execute call racing the ~1-2s
  pipeline can return "not unconsumed" while the signature lands a second
  later. The plugin returns truthful terminal outcomes
  (`alreadySubmitted: true`, signature-produced reports) in the current
  build; agent narration rules ship in the companion skill.
- **A live granted approval disappears after reload/restart.** Restart
  semantics void unconsumed grants by design (`voidReason: "restart"`). Do
  not reload between tap and pipeline completion; diagnostics that boot the
  plugin void grants unless run with `COSIGN_NO_VOID=1`.
- **"Transaction already reserved ... under request <id>".** Another request
  holds the tx reservation. If it is terminal with NO signature
  (service-verified), release it; a produced signature is retained and its
  receipt stands.
5. **Default Sepolia RPC silently hangs on Safe reads.** Configure a responsive
   endpoint per network via `rpcOverrides` (e.g.
   `{"sepolia":"https://ethereum-sepolia-rpc.publicnode.com"}`).

Diagnostic levers:
- `openclaw plugins doctor --json` — shows `register` failures verbatim
- `~/.openclaw/plugins/cosign-gate/state.json` — per-request state machine
  (state, approval object, signature, submission)

## Acknowledgments

**[wedgie-dev](https://github.com/clawdbotatg/wedgie-dev)** — gave us all the
details on doing OPTIGA Trust M key signing. The wedge device ran the chip
daily before we wrote a line, and its MicroPython integration is where every
practical piece came from: wake-up/packet framing on i2c, the hash→sign flow,
timeouts and error handling, the WebAuthn digest wrapper, the
pyca `Prehashed(SHA256)` host-verify recipe, measured chip timings
(sign ~140 ms / verify ~190 ms / genkey ~157 ms), and the
"device works out the hash itself" principle this plugin's adapter follows.
Its `wedgie-pqsafe` also mapped the post-quantum path (leanSPHINCS + Safe
contract-owner participation) recorded in our design notes. Not forked —
studied. Without wedgie, the Trust M backend would not exist in this form.

## Not included (deliberately)

- No proposal creation, execution, UserOperations, owner changes, arbitrary
  hash signing, trading/behavior services, wallet apps.
- No hardware provisioning or chip locking (Trust M backend is a later phase).
- No audit claims from Safe or Wedgie reuse (wedgie: explicitly not audited).
