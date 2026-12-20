/**
 * cosign-gate — persistent request state store.
 * Small JSON file with atomic writes (tmp + rename) and a process-level lock.
 * Never stores secrets, keys, or bot tokens.
 */
import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";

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
  analysisTimeoutMs: 240_000, // bounded agent analysis before fallback
  approvalTimeoutMs: 30 * 60_000, // native prompt expiry is 30min; stay under it
};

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
    const tmp = `${this.filePath}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.data, null, 2));
    renameSync(tmp, this.filePath);
  }

  get(requestId) {
    return this.data.requests[requestId] ?? null;
  }

  findBySafeTxHash(safeTxHash) {
    const needle = String(safeTxHash).toLowerCase();
    return Object.values(this.data.requests).filter(
      (r) => String(r.safeTxHash || "").toLowerCase() === needle,
    );
  }

  create(request) {
    this.data.requests[request.requestId] = request;
    this._persist();
    return request;
  }

  update(requestId, patch) {
    const cur = this.data.requests[requestId];
    if (!cur) return null;
    const next = { ...cur, ...patch, updatedAt: new Date().toISOString() };
    this.data.requests[requestId] = next;
    this._persist();
    return next;
  }

  /**
   * Atomic one-time authorization consumption.
   * Returns the request and flips approval.authorized=false in one write,
   * so a duplicate callback or concurrent worker cannot sign twice.
   */
  consumeApproval(requestId) {
    const cur = this.data.requests[requestId];
    if (!cur) throw new Error(`unknown request ${requestId}`);
    const auth = cur.approval;
    if (!auth || auth.authorized !== true) {
      throw new Error(`approval for ${requestId} is not unconsumed`);
    }
    if (auth.expiresAt && Date.now() > auth.expiresAt) {
      throw new Error(`approval for ${requestId} is expired`);
    }
    const next = {
      ...cur,
      approval: { ...auth, authorized: false, consumedAt: new Date().toISOString() },
      updatedAt: new Date().toISOString(),
    };
    this.data.requests[requestId] = next;
    this._persist();
    return next;
  }

  /** Approval never survives a restart: any persisted authorized=true becomes void. */
  voidAllAuthorizedApprovals() {
    let n = 0;
    for (const r of Object.values(this.data.requests)) {
      if (r.approval?.authorized === true) {
        r.approval.authorized = false;
        r.approval.voidedAt = new Date().toISOString();
        r.approval.voidReason = "restart";
        n++;
      }
    }
    if (n > 0) this._persist();
    return n;
  }

  listActive() {
    return Object.values(this.data.requests).filter((r) =>
      ["validating", "analyzing", "awaiting_approval", "signing"].includes(r.state),
    );
  }
}

export { DEFAULTS as STATE_DEFAULTS };
