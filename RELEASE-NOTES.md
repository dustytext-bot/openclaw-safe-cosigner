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
