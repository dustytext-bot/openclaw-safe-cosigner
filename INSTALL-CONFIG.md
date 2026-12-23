# INSTALL-CONFIG.md — exact config changes + effects

Live config: `~/.openclaw/openclaw.json`. All changes below are ADDITIVE and
preserve the in-person approval stack (`approvals.plugin.targets` entry
`{channel:"snarling", to:"display"}` must remain untouched).

## 1. Plugin load (required)

```json5
plugins: {
  load: { paths: [ "~/.openclaw/plugins/cosign-gate" ] }  // += this path
}
```

Effect: plugin loads on gateway start; tools + gate hook register. Unload =
remove the path. No other registration step.

## 2. Approval routing (additive)

```json5
approvals: {
  plugin: {
    enabled: true,               // already true
    mode: "targets",
    targets: [
      { channel: "snarling", to: "display" },   // EXISTING — PRESERVE
      { channel: "telegram", to: "YOUR_VERIFIED_TELEGRAM_USER_ID" } // ADD — your numeric TG user id (VERIFY the recipient before enabling)
    ]
  }
}
```

Effect: plugin approval cards are additionally deliverable to the owner's
Telegram DM. Telegram resolution authorization (who can press the buttons /
`/approve`) is governed by the Telegram exec-approvals approver list — numeric
IDs only. If `commands.ownerAllowFrom` already holds the owner's numeric ID,
Telegram's fallback covers it; otherwise add:

```json5
channels: {
  telegram: {
    execApprovals: { approvers: ["YOUR_VERIFIED_TELEGRAM_USER_ID"] }   // only if no owner fallback; VERIFY recipient identity
    // inlineButtons omitted by owner decision: typed /approve works without it
  }
}
```

Prepared diff: `config-diff.json` next to this file. Apply = merge those keys;
do NOT touch unrelated settings. Gateway reload: `openclaw plugins reload cosign-gate`
after the load path exists (or an ordinary config reload at restart).

## Effects summary (what changes for unrelated approvals)

- In-person snarling display approvals: unchanged behavior.
- Other plugin approvals: no new resolver is created for them; the Telegram
  approver change only affects surfaces that already route to Telegram,
  and inlineButtons(dm) applies to Telegram-surface cards only.
- `denied by default`: Telegram targets not matching numeric approver IDs
  fail closed for plugin approvals.

## 3. Optional admin-only overrides (NOT agent-writable)

```json5
plugins: {
  entries: {
    "cosign-gate": {
      config: {
        allowedAgentId: "main",        // default
        defaultNetwork: "base",        // optional; hash w/o network resolves to this
        signingKeyFile: "/root/.cosign/key",  // must be 0600; prefer env/secret system
        serviceOverrides: { sepolia: "https://..." },  // per-network TX service URL
        rpcOverrides: { base: "https://..." }          // per-network RPC URL
      }
    }
  }
}
```

- Key material is NEVER in config, prompts, logs, or this repo. Use
  `COSIGN_SIGNING_KEY` populated from the secret system at gateway env.
- No spend caps / allowlists by design (owner decision 2026-12-19); optional
  additive settings if wanted later.

## 4. Secret setup step (one time)

```bash
openclaw secret set COSIGN_SIGNING_KEY   # or the equivalent secret-system flow
```
Then reload the gateway so the env reaches the plugin. The plugin logs
"software signer active" on success; with no key it logs "MOCK signer active
(demo only)" and refuses real signing via identity checks only produced for demo.
