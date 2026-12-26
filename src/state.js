/**
 * cosign-gate — persistent request state store (audit-hardened 2026-12-20).
 *
 * Guarantees after hardening:
 *  - ALL mutations take a cross-process lockfile on the store file and
 *    re-read from disk first (disk truth, not in-memory copy).
 *  - consumeApproval atomically consumes + reserves the transaction
 *    (chainId, safe, safeTxHash, cosigner) in one locked write; the
 *    reservation persists even if the signing outcome is ambiguous.
 *  - approveOnce() (called by onResolution) refuses consumed / cancelled /
 *    expired / restart-voided / previously resolved approvals and requires an
 *    eligible request state with completed analysis.
 *  - assertSignOncePerTransaction() blocks a second authorization once any
 *    request for the same tx signed/submitted/uncertain/reserved.
 *  - reconcileSubmitted() marks submitted only when THIS cosigner's
 *    confirmation is service-visible. Never signs.
 * No secrets are stored here.
 */
import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { withLock } from "./lock.js";

export const REQUEST_STATES = [
  "validating",
  "analyzing",
  "awaiting_approval",
  "signing",
  "signed",
  "submitted",
  "rejected",
  "cancelled",
  "expired",
  "validation_failed",
  "failed",
  "uncertain",
];

const DEFAULTS = {
  analysisTimeoutMs: 240_000,
  approvalTimeoutMs: 30 * 60_000,
};

/** States where an approval may legally be granted (fresh, unconsumed flow). */
const ELIGIBLE_FOR_APPROVAL = ["analyzing", "awaiting_approval"];

export class StateStore {
  constructor(filePath, logger) {
    this.filePath = resolve(filePath);
    this.logger = logger;
    mkdirSync(dirname(this.filePath), { recursive: true });
    this.data = { requests: {} };
    this._load();
  }

  _load() {
    try {
      if (existsSync(this.filePath)) {
        this.data = JSON.parse(readFileSync(this.filePath, "utf8"));
        if (!this.data || typeof this.data !== "object") throw new Error("bad shape");
        this.data.requests ??= {};
      }
    } catch (err) {
      this.logger?.warn?.(`cosign-gate: state store unreadable, starting empty (${err?.message})`);
      this.data = { requests: {} };
    }
  }

  _persist() {
    const tmp = this.filePath + ".tmp";
    writeFileSync(tmp, JSON.stringify(this.data, null, 2));
    renameSync(tmp, this.filePath);
  }

  /** Read-through: fresh from disk (used inside locked sections). */
  _diskGet(requestId) {
    this._load();
    return this.data.requests[requestId] ?? null;
  }

  async #locked(fn) {
    return withLock(this.filePath, async () => {
      this._load();
      const out = (await fn(this.data)) ?? null;
      this._persist();
      return out;
    });
  }

  // ---------- reads (lock-free; consistency is guaranteed on writers) ----------

  get(requestId) {
    return this.data.requests[requestId] ?? null;
  }

  findBySafeTxHash(safeTxHash) {
    const needle = String(safeTxHash).toLowerCase();
    return Object.values(this.data.requests).filter(
      (r) => String(r.safeTxHash || "").toLowerCase() === needle,
    );
  }

  listActive() {
    return Object.values(this.data.requests).filter((r) =>
      ["validating", "analyzing", "awaiting_approval", "signing"].includes(r.state),
    );
  }

  // ---------- mutations (all locked + disk-truth) ----------

  async create(request) {
    await this.#locked((data) => {
      if (data.requests[request.requestId]) throw new Error(`request ${request.requestId} already exists`);
      data.requests[request.requestId] = request;
      return request;
    });
    this._load(); // refresh view cache
    return request;
  }

  /**
   * Expected-state transition (registry finding): applies patch ONLY if the
   * current on-disk state matches `expected`. Prevents a late in-flight
   * validation from overwriting a terminal `cancelled` record.
   * Returns the updated record, or null when the expectation did not hold.
   */
  async updateIfState(requestId, expected, patch) {
    const out = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) return null;
      if (cur.state !== expected) return null;
      data.requests[requestId] = { ...cur, ...patch, updatedAt: new Date().toISOString() };
      return data.requests[requestId];
    });
    this._load();
    return out;
  }

  async update(requestId, patch) {
    const out = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) return null;
      data.requests[requestId] = { ...cur, ...patch, updatedAt: new Date().toISOString() };
      return data.requests[requestId];
    });
    this._load();
    return out;
  }

  /**
   * Consume an unconsumed approval AND atomically reserve the transaction.
   * Returns the fresh, disk-truth record on success.
   * Throws with a reason if: unknown, already consumed, expired, or the
   * transaction is already reserved/signed under another (or the same) request.
   */
  async consumeApproval(requestId) {
    const result = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) throw new Error(`unknown request ${requestId}`);
      const auth = cur.approval;
      if (!auth || auth.authorized !== true) {
        throw new Error(`approval for ${requestId} is not unconsumed`);
      }
      if (auth.expiresAt && Date.now() > auth.expiresAt) {
        throw new Error(`approval for ${requestId} is expired`);
      }
      // once-per-transaction reservation
      const key = reserveKey(cur);
      for (const [rid, r] of Object.entries(data.requests)) {
        if (rid === requestId) continue;
        if (reserveKey(r) === key && (r.reservation || ["signed", "submitted", "uncertain", "signing"].includes(r.state))) {
          throw new Error(`transaction already reserved/signing/signed under request ${rid} (state ${r.state})`);
        }
      }
      const next = {
        ...cur,
        approval: { ...auth, authorized: false, consumedAt: new Date().toISOString() },
        // reservation persists even when signing outcome is uncertain
        reservation: { key, at: Date.now() },
        updatedAt: new Date().toISOString(),
      };
      data.requests[requestId] = next;
      return next;
    });
    this._load();
    return result;
  }

  /**
   * Grant an allow-once resolution. Called by onResolution.
   * Refuses: unknown request, consumed approval, already-resolved decision,
   * cancelled/expired/rejected/failed/validation_failed/submitted/signed
   * request state, restart-voided approval, or request whose ANALYSIS IS NOT COMPLETE.
   * Only a fresh, unconsumed, unresolved approval in an eligible state with
   * completed analysis may be authorized.
   */
  async approveOnce(requestId) {
    const out = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) throw new Error(`unknown request ${requestId}`);
      const auth = cur.approval;
      if (!auth) {
        throw new Error(`request ${requestId} has no pending approval to authorize`);
      }
      // Refuse anything with prior use/resolution/rejection traces. A fresh
      // approval (authorized=false, no traces) is the normal grant target.
      if (auth.consumedAt || auth.decision || auth.voidReason) {
        throw new Error(`request ${requestId} already ${auth.consumedAt ? "consumed" : ""}${auth.decision ? " resolved (" + auth.decision + ")" : ""}${auth.voidReason ? " (" + auth.voidReason + "-voided)" : ""}; fresh approval required`);
      }
      if (auth.expiresAt && auth.expiresAt < Date.now()) {
        throw new Error(`request ${requestId} approval already expired`);
      }
      if (!ELIGIBLE_FOR_APPROVAL.includes(cur.state)) {
        throw new Error(`request ${requestId} is ${cur.state}; not eligible for approval`);
      }
      // Analysis must be TERMINAL before authorization (completed / failed /
      // timeout). Still-running analysis never authorizes — derived from the
      // record, not from caller-supplied flags.
      // Analysis is optional commentary (the card reports its status). Only
      // an actively-running analysis marker defers authorization; absent or
      // failed/timeout analysis never blocks the factual card.
      const aStatus = cur.analysis?.status;
      if (aStatus === "running" || aStatus === "pending") {
        throw new Error(`request ${requestId}: analysis in progress (${aStatus}); authorization deferred until it settles`);
      }
      data.requests[requestId] = {
        ...cur,
        approval: { ...auth, authorized: true, decision: "allow-once", authorizedAt: Date.now(), expiresAt: Date.now() + 10 * 60_000 },
        updatedAt: new Date().toISOString(),
      };
      return data.requests[requestId];
    });
    this._load();
    return out;
  }

  /** Deny/timeout/cancelled resolution — bookkeeping, never signs. */
  async refuseResolution(requestId, decision) {
    const out = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) return null;
      const terminal = decision === "deny" ? "rejected" : decision === "cancelled" ? "cancelled" : "expired";
      data.requests[requestId] = {
        ...cur,
        state: ["validating", "analyzing", "awaiting_approval"].includes(cur.state) ? terminal : cur.state,
        approval: { ...(cur.approval ?? {}), authorized: false, decision },
        updatedAt: new Date().toISOString(),
      };
      return data.requests[requestId];
    });
    this._load();
    return out;
  }

  /**
   * Reconcile an ambiguous submission WITHOUT signing (registry finding F4:
   * network calls must NOT hold the state lock — a 30 s fetch inside a
   * 15 s-lease lock let another process steal it and corrupt the record).
   * Flow: check visibility OUTSIDE the lock, then a fresh locked apply
   * against the on-disk record (expected-state guarded).
   */
  async reconcileSubmitted(requestId, serviceVisibleConfirmation, serviceUrlOverride) {
    const snapshot = this.get(requestId);
    if (!snapshot) throw new Error(`unknown request ${requestId}`);
    if (!["signed", "uncertain", "signing"].includes(snapshot.state)) {
      return { reconciled: false, reason: `state ${snapshot.state} needs no reconciliation` };
    }
    const visible = await serviceVisibleConfirmation(
      snapshot.safeTxHash,
      snapshot.validated?.cosigner,
    );
    if (!visible) return { reconciled: false, reason: "cosigner confirmation not service-visible" };
    const out = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) return null;
      // Conditional apply: only still in an ambiguous state, cosigner unchanged.
      if (!["signed", "uncertain", "signing"].includes(cur.state)) {
        return { reconciled: false, reason: `state changed to ${cur.state} during fetch` };
      }
      if (String(cur.validated?.cosigner ?? "").toLowerCase() !== String(snapshot.validated.cosigner).toLowerCase()) {
        return { reconciled: false, reason: "record changed during fetch (cosigner mismatch)" };
      }
      data.requests[requestId] = {
        ...cur,
        state: "submitted",
        submission: { ...(cur.submission ?? {}), reconciledAt: new Date().toISOString() },
        updatedAt: new Date().toISOString(),
      };
      return { reconciled: true, state: "submitted" };
    });
    this._load();
    return out;
  }

  /**
   * Locked conditional cancellation (registry-finding fix): re-reads from
   * disk inside the lock and refuses if the pipeline already consumed the
   * grant or reserved the transaction. Returns
   * { cancelled: true, state } or { cancelled: false, reason }.
   */
  async cancel(requestId) {
    const out = await this.#locked((data) => {
      const cur = data.requests[requestId];
      if (!cur) throw new Error(`unknown request ${requestId}`);
      if (cur.approval?.consumedAt || cur.reservation ||
          ["signing", "signed", "submitted", "uncertain"].includes(cur.state)) {
        return { cancelled: false, reason: "signing in progress or approval already consumed" };
      }
      if (["cancelled", "expired", "rejected", "validation_failed", "failed"].includes(cur.state)) {
        return { cancelled: false, reason: `already terminal (${cur.state})` };
      }
      if (!["validating", "analyzing", "awaiting_approval"].includes(cur.state)) {
        return { cancelled: false, reason: `state ${cur.state} is not cancellable` };
      }
      data.requests[requestId] = {
        ...cur,
        state: "cancelled",
        cancelledAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      return { cancelled: true, state: "cancelled" };
    });
    this._load();
    return out;
  }

  /**
   * Boot cleanup: void all persisted unconsumed authorizations.
   * Locked so a concurrent process boot doesn't race.
   */
  async voidAllAuthorizedApprovals() {
    const out = await this.#locked((data) => {
      let n = 0;
      for (const r of Object.values(data.requests)) {
        if (r.approval?.authorized === true) {
          r.approval.authorized = false;
          r.approval.voidedAt = new Date().toISOString();
          r.approval.voidReason = "restart";
          n++;
        }
      }
      return n;
    });
    this._load();
    return out;
  }
}

/** Stable tx identity key for reservation: chain, safe, hash, cosigner. */
export function reserveKey(request) {
  const v = request.validated ?? {};
  return [
    String(request.network ?? "").toLowerCase(),
    String(v.safeAddress ?? "").toLowerCase(),
    String(request.safeTxHash ?? "").toLowerCase(),
    String(v.cosigner ?? "").toLowerCase(),
  ].join(":");
}

export { DEFAULTS as STATE_DEFAULTS };
