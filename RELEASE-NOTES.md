# Changelog

## 0.1.0 — first ClawHub release
- Remote Safe co-signature with code-enforced Telegram approval (allow-once/deny only)
- Deterministic proposal validation: EIP-712 hash recompute, 2-of-3 check, signer ownership, native-transfer shape, freshness
- Grant-driven pipeline: owner tap consumes + revalidates + signs + submits; independent of agent-run lifetime
- Atomic once-only consumption + per-transaction reservation; restart voids grants
- Signer adapter interface (software/mock; hardware extension seam)
- Truthful terminal outcomes for duplicate/racing calls; pipeline failures persisted for diagnostics
- Pre-sign revalidation; fail-closed on all error paths

## 0.1.1 — registry scan fixes
- Manifest: moved unsupported top-level keys (`entry`, `hooks`, `category`) out of openclaw.plugin.json
  into documented fields (package.json openclaw.extensions/category); hook registration unchanged in code (api.on typed hook)
- No behavior changes
- Category slug migrated to the 2026.12.21 registry taxonomy: `tools` was a legacy
  slug (accepted by the local 2026.10.5 inspector but rejected at publish);
  `finance-payments` is the accurate current-taxonomy slug
- Human-facing name unified: "OpenClaw Safe Co-Signer" (registry package name
  remains openclaw-safe-cosigner; plugin id remains cosign-gate)

## 0.1.2 — scan findings round 2
- openclaw.plugin.json: removed unsupported contracts.hooks key (hook
  registration in code via api.on is authoritative) — clears registry
  manifest-unknown-contracts warning on 2026.12.21-beta.2
- Naming: local live manifest synced to OpenClaw Safe Co-Signer (display)
- INSTALL-CONFIG.md: numeric account placeholders + recipient-verification
  guidance (security docs fix)
- Cancellation lifecycle: locked conditional cancel + post-consume
  cancellation boundary in pipeline (no signing after cancel request)
- No behavior changes to the signing path itself

## 0.2.0 — all-transaction co-signing
- Removed the native-ETH-only validation gate: the plugin now co-signs ANY
  existing Safe proposal — ERC-20/721 calls, arbitrary calldata, delegatecalls —
  keeping every deterministic check (hash recompute, 2-of-3, signer ownership,
  first-owner signature presence, freshness) unchanged
- Honest card markers replace the hard gate: DELEGATECALL execution flagged,
  unknown calldata selectors flagged NOT FULLY DECODED, nonzero gas refunds
  flagged; known selectors (ERC-20 transfer/approve etc.) decoded with params
- Approval card reads: op, value, decoded calldata (or explicit raw-bytes
  notice), risk flags, then Safe/network/nonce/hash — same tap-to-sign flow
- Breaking vs 0.1.x: zero-value calls and calldata transactions are now
  co-signable; review the card carefully — the marker system is the safety
  surface, not a rejection system

## 0.2.1 — card rendering + Safe-config selectors
- Card-length bug (teleported Telegram output): compact ETH value formatter
  (exact for <=18 chars, 8dp trim for long tails, exponential for >1e12) and
  a hard ~900-char card cap that preserves the transaction hash and all risk
  flags
- Safe-config selectors decoded explicitly with warnings in plain words:
  removeOwner/addOwner/changeOwner/setThreshold/setGuard/enableModule/etc.
  (an owner-change card now says it removes an owner, not "unknown 0xe318b52b")

## 0.2.2 — registry scan remediations
- (A) Approval-card budget model: mandatory identity fields (Safe, network,
  FULL hash, action, recipient, value, request ID) are never truncated;
  only optional content may shorten; fail-closed if mandatory-only exceeds
  display capacity (no more "full hash above" truncation lies)
- (B) Full argument decode for authority-changing Safe ops (removeOwner,
  execTransaction, setThreshold, addOwnerWithThreshold, changeOwner,
  setFallbackHandler, setGuard, enableModule, approveHash) with arg names;
  explicit three-state decode status (complete / INCOMPLETE / UNKNOWN) on
  the card; AUTHORITY-CHANGING + do-not-approve-without-review flags
- Boundary regression tests: MaxUint256 args preserved, refund flags,
  delegatecall+unknown combos

## 0.2.3 — registry-scan remediation release (identical content to attempted 0.2.2)
- Version bump required because the earlier 0.2.2 attempt (pre-merge) was
  registered as pending-publication on the registry side; ClawHub releases are
  immutable, so this ships the remediation content as 0.2.3

## 0.2.5 — display-value exactness (2026.12.26 scan finding 1)
- formatValueCompact rewritten: integer/string arithmetic only; wei integer
  and whole ETH units always exact; fractional tail labeled approximate at the
  cut; scientific-notation branch removed per remediation suggestions 1-5;
  boundary tests for the scanner's 123456789012345678901234567890-wei case

## 0.2.4 — December 26 scan remediations (all five findings)
- Short-calldata (1-3 byte) distinction from empty calldata: fallback-execution
  flag instead of silently-complete; verbatim bytes shown
- Refund disclosure now includes refundToken (gasToken) so the repaid asset is visible
- All security-critical state writes awaited; approval-slot persistence failure blocks the gate (fail closed)
- Expected-state transitions: validation completion cannot resurrect a cancelled request
- Reconcile flow: network calls outside the state lock, conditional re-apply inside a fresh lock
- Outcome reporting integrity: preSign marker distinguishes pre-sign uncertainty from
  post-sign ambiguity; verification phrasing requires explicit confirmation-field reads
  (passed / not-yet-service-visible / unavailable); skill teaches the three-way phrasing

