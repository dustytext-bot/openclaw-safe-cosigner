# Changelog

## 0.1.0 — first ClawHub release
- Remote Safe co-signature with code-enforced Telegram approval (allow-once/deny only)
- Deterministic proposal validation: EIP-712 hash recompute, 2-of-3 check, signer ownership, native-transfer shape, freshness
- Grant-driven pipeline: owner tap consumes + revalidates + signs + submits; independent of agent-run lifetime
- Atomic once-only consumption + per-transaction reservation; restart voids grants
- Signer adapter interface (software/mock; hardware extension seam)
- Truthful terminal outcomes for duplicate/racing calls; pipeline failures persisted for diagnostics
- Pre-sign revalidation; fail-closed on all error paths
