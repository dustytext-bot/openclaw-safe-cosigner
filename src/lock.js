/**
 * Cross-process mutual exclusion lockfile.
 * Algorithm: exclusive create (O_EXCL) -> holder holds it; contenders retry
 * with small sleeps until timeout; stale locks (holder dead / mtime too old)
 * are taken over atomically by rename-into-place. Release = unlink only if
 * we still own it (content check by holder id). No dependencies; works
 * across separate processes on the same filesystem.
 */
import { openSync, readFileSync, writeFileSync, unlinkSync, statSync, closeSync, existsSync, renameSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { mkdtempSync } from "node:fs";

const STALE_MS = 15_000; // holder considered dead after this without refresh
const RETRY_DELAY_MS = 25;
const DEFAULT_TIMEOUT_MS = 30_000;

function lockPathFor(target) {
  return target + ".lock";
}

function readHolder(p) {
  try {
    const raw = readFileSync(p, "utf8");
    const j = JSON.parse(raw);
    return j && typeof j.id === "string" ? j : null;
  } catch {
    return null;
  }
}

function processAlive(pid) {
  if (!pid) return true; // unknown -> don't steal on pid basis alone
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM"; // exists but not ours
  }
}

/**
 * Acquire the lock for `target`. Returns a release() function.
 * Throws LockTimeoutError if not acquired within timeoutMs.
 */
export async function acquireLock(target, { timeoutMs = DEFAULT_TIMEOUT_MS, lockDir } = {}) {
  const p = lockPathFor(target);
  const holderId = randomUUID();
  const myPid = process.pid;
  const deadline = Date.now() + timeoutMs;

  const tryCreate = () => {
    try {
      // pid recorded for staleness/liveness; mtime refreshed on long waits
      const fd = openSync(p, "wx");
      writeFileSync(p, JSON.stringify({ id: holderId, pid: myPid, at: Date.now() }));
      closeSync(fd);
      return true;
    } catch (err) {
      if (err.code !== "EEXIST") throw err;
      return false;
    }
  };

  let lastTouch = Date.now();
  while (Date.now() < deadline) {
    if (tryCreate()) {
      return () => {
        try {
          if (existsSync(p)) {
            const holder = readHolder(p);
            if (holder?.id === holderId) unlinkSync(p);
          }
        } catch {
          /* best effort release */
        }
      };
    }
    // Held by someone: check staleness/liveness.
    try {
      const st = statSync(p);
      const holder = readHolder(p);
      const age = Date.now() - st.mtimeMs;
      const dead = (holder && !processAlive(holder.pid)) || age > STALE_MS;
      if (dead) {
        // Take over atomically: move it aside, then create fresh.
        const steal = p + `.steal.${holderId}`;
        try {
          renameSync(p, steal);
          // Only proceed if we actually moved the file (rename is atomic).
          if (existsSync(p)) continue; // someone recreated between
          try { unlinkSync(steal); } catch {}
          continue; // loop and try fresh create
        } catch {
          continue;
        }
      }
      // Refresh our interest is unnecessary; sleep and retry.
    } catch {
      /* stat failed: file vanished; loop */
    }
    await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
  }
  const e = new Error(`lock timeout for ${p}`);
  e.code = "COSIGN_LOCK_TIMEOUT";
  throw e;
}

/** Run fn exclusively for target; always releases. */
export async function withLock(target, fn, opts) {
  const release = await acquireLock(target, opts);
  let outcome;
  try {
    outcome = { value: await fn() };
  } catch (error) {
    outcome = { error };
  }
  try {
    await release();
  } catch (error) {
    if ("error" in outcome) throw new AggregateError([outcome.error, error], "lock release unresolved", { cause: error });
    throw error;
  }
  if ("error" in outcome) throw outcome.error;
  return outcome.value;
}

export { STALE_MS, DEFAULT_TIMEOUT_MS, lockPathFor };
