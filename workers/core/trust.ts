import { VerifierError } from "../shared/log.ts";
import {
  hasExactFields, isIssuerOrigin, parseSnapshot, isGeneration, type IssuerSnapshot,
} from "../shared/v1.ts";

/** Only a stopped Core can bootstrap without a pinned generation. */
export type CoreControls = { iss: string; stop: boolean; generation: string | null };
export type IssuerTrust = {
  iss: string;
  now(): number;
  read(): Promise<IssuerSnapshot>;
};

export function parseCoreControls(input: unknown): CoreControls {
  if (!hasExactFields(input, ["iss", "stop", "generation"]) || !isIssuerOrigin(input.iss) ||
      typeof input.stop !== "boolean" || (!isGeneration(input.generation) && !(input.stop && input.generation === null))) {
    throw new Error("Invalid issuer controls");
  }
  return { iss: input.iss, stop: input.stop, generation: input.generation };
}

/** Bound one caller's wait. Timing out leaves the underlying operation free to finish. */
export async function withTimeout<T>(
  promise: Promise<T>, timeoutMs: number, stage: "snapshot" | "deadline" = "snapshot",
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new VerifierError(stage, "Deadline exceeded", "timeout")), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

const READ_TIMEOUT_MS = 8_000;
const FAILURE_COOLDOWN_MS = 250;
const SNAPSHOT_MAX_AGE_MS = 60_000;

function isFresh(startedAtMs: number, nowMs: number, maxAgeMs: number): boolean {
  return startedAtMs <= nowMs && nowMs - startedAtMs < maxAgeMs;
}

/**
 * Share public issuer state across requests using the same bindings in one isolate.
 * Freshness starts when the read begins. Only a successful refresh can extend trust.
 */
export class SnapshotCache {
  #last?: { startedAtMs: number; state: IssuerSnapshot };
  #pending?: { startedAtMs: number; promise: Promise<void> };
  #retryAtMs = -Infinity;

  #publish(state: IssuerSnapshot, startedAtMs: number) {
    const previous = this.#last?.state;
    // A sequence identifies one publication. parseSnapshot rebuilds all
    // records in a fixed field order, so equality ignores RPC field order.
    if (previous && (state.seq < previous.seq || state.generation !== previous.generation ||
        (state.seq === previous.seq && JSON.stringify(state) !== JSON.stringify(previous)))) {
      throw new Error("Issuer state rollback");
    }
    // parseSnapshot owns these copies. Share the immutable publication across
    // warm reads without cloning it for every grant or signing recheck.
    for (const key of state.keys) Object.freeze(key);
    Object.freeze(state.keys);
    this.#last = { state: Object.freeze(state), startedAtMs };
  }

  #startRead(controls: CoreControls, fetchSnapshot: () => Promise<unknown>, startedAtMs: number, now: () => number,
             ctx: Pick<ExecutionContext, "waitUntil">) {
    // Only the owner can publish or clear this read. An abandoned RPC can
    // settle after another caller has already started its replacement.
    const promise: Promise<void> = withTimeout(fetchSnapshot(), READ_TIMEOUT_MS).then(value => {
      const state = parseSnapshot(value, controls.iss);
      if (state.generation !== controls.generation) throw new Error("Unexpected issuer generation");
      if (this.#pending?.promise !== promise || !isFresh(startedAtMs, now(), READ_TIMEOUT_MS)) {
        throw new Error("Late snapshot");
      }
      this.#publish(state, startedAtMs);
    });
    this.#pending = { startedAtMs, promise };
    const finish = (failed: boolean) => {
      if (this.#pending?.promise !== promise) return;
      this.#pending = undefined;
      if (failed) this.#retryAtMs = now() + FAILURE_COOLDOWN_MS;
    };
    ctx.waitUntil(promise.then(() => finish(false), () => finish(true)));
    return promise;
  }

  /**
   * Return only fresh state from the locally pinned generation.
   * Either stop or a failed required read makes the issuer unavailable.
   * The caller's key ID never triggers a read. Concurrent misses share one RPC.
   */
  async read(controls: CoreControls, fetchSnapshot: () => Promise<unknown>, ctx: Pick<ExecutionContext, "waitUntil">,
             now = Date.now): Promise<IssuerSnapshot> {
    const startedAtMs = now();
    if (controls.stop || (this.#last && this.#last.state.iss !== controls.iss)) {
      throw new VerifierError(controls.stop ? "stopped" : "snapshot", "Issuer unavailable");
    }

    if (!this.#last || !isFresh(this.#last.startedAtMs, startedAtMs, SNAPSHOT_MAX_AGE_MS)) {
      const pending = this.#pending;
      if (pending && startedAtMs - pending.startedAtMs < READ_TIMEOUT_MS) {
        // Each joiner enforces the owner's original deadline even if the owner disappears.
        const elapsedMs = startedAtMs - pending.startedAtMs;
        if (elapsedMs < 0) throw new Error("Invalid snapshot time");
        await withTimeout(pending.promise, READ_TIMEOUT_MS - elapsedMs);
        if (!isFresh(pending.startedAtMs, now(), READ_TIMEOUT_MS)) throw new Error("Late snapshot");
      } else {
        if (startedAtMs < this.#retryAtMs) {
          throw new VerifierError("snapshot", "Snapshot refresh limited");
        }
        await this.#startRead(controls, fetchSnapshot, startedAtMs, now, ctx);
      }
    }

    if (!this.#last) throw new Error("Missing snapshot");
    const { state, startedAtMs: readStartedAtMs } = this.#last;
    if (controls.stop || state.stop || state.iss !== controls.iss || state.generation !== controls.generation ||
        !isFresh(readStartedAtMs, now(), SNAPSHOT_MAX_AGE_MS)) {
      throw new VerifierError(controls.stop || state.stop ? "stopped" : "snapshot", "No usable snapshot");
    }
    return state;
  }
}
