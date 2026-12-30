import { WorkerEntrypoint } from "cloudflare:workers";
import type { Snapshot } from "../rotation/index.ts";
import { apiFailureStages, logFailure, VerifierError, type ApiFailureStage } from "../shared/log.ts";
import type { ReadinessCandidate } from "../shared/v1.ts";
import { checkGrantStatus, verifyAdmission } from "./admission.ts";
import { createKmsSigner, createPlayClient, type CoreGoogleEnv } from "./google.ts";
import { issueToken, checkKeyReadiness, type IssueResult } from "./issue.ts";
import { parsePolicy } from "./policy.ts";
import { parseCoreControls, SnapshotCache, type CoreControls, type IssuerTrust } from "./trust.ts";

type Env = CoreGoogleEnv & {
  LOG_EVENTS: boolean;
  CORE_CONTROLS: CoreControls;
  POLICY?: Record<string, unknown>;
  SNAPSHOT?: Service<Snapshot>;
};

// A bindings-only deployment can reuse an isolate. Never keep a service
// binding or Google credentials in the cache, or reuse another issuer's keys.
const snapshotCaches = new WeakMap<Env, SnapshotCache>();

function loadPolicy(env: Env, iss: string) {
  try {
    return parsePolicy(env.POLICY, iss);
  } catch {
    throw new VerifierError("policy", "Invalid issuer policy");
  }
}

function loadIssuerTrust(env: Env, ctx: ExecutionContext): IssuerTrust {
  const controls = parseCoreControls(env.CORE_CONTROLS);
  if (controls.stop) throw new VerifierError("stopped", "Issuer stopped");
  // Stopped releases omit the binding. Check it when a running issuer needs a read.
  async function fetchSnapshot() {
    if (!env.SNAPSHOT) throw new VerifierError("snapshot", "Missing snapshot binding");
    return env.SNAPSHOT.snapshot();
  }

  let cache = snapshotCaches.get(env);
  if (!cache) {
    cache = new SnapshotCache();
    snapshotCaches.set(env, cache);
  }
  return {
    iss: controls.iss,
    now: Date.now,
    read: () => cache.read(controls, fetchSnapshot, ctx),
  };
}

async function withIssuer<T>(
  env: Env, ctx: ExecutionContext, event: "issue_failed" | "admission_unavailable" | "status_unavailable",
  run: (trust: IssuerTrust) => Promise<T>,
) {
  try {
    return await run(loadIssuerTrust(env, ctx));
  } catch (error) {
    logFailure(env.LOG_EVENTS, event, "config", error);
    return { code: "unavailable" } as const;
  }
}

/** The API forwards the original POST bytes so Core can check their exact encoding. */
export class Issue extends WorkerEntrypoint<Env> {
  /** Independent of issuance and issuer state. Validate the RPC argument before logging. */
  reportApiFailure(stage: ApiFailureStage) {
    if (apiFailureStages.includes(stage)) logFailure(this.env.LOG_EVENTS, "api_failed", stage);
  }

  issue(body: Uint8Array): Promise<IssueResult> {
    const startedAtMs = Date.now();
    return withIssuer(this.env, this.ctx, "issue_failed", trust => {
      const policy = loadPolicy(this.env, trust.iss);
      const play = createPlayClient(this.env, policy.packageName);
      return issueToken(body, policy, trust, play, createKmsSigner(this.env), startedAtMs, this.env.LOG_EVENTS);
    });
  }
}

/**
 * Services use this binding to verify proofs and check existing grants without calling Google.
 * The service owns challenge consumption, authorization and the grant itself.
 */
export class Admission extends WorkerEntrypoint<Env> {
  verify(request: unknown) {
    return withIssuer(this.env, this.ctx, "admission_unavailable", trust =>
      verifyAdmission(request, trust, this.env.LOG_EVENTS));
  }

  status(request: unknown) {
    return withIssuer(this.env, this.ctx, "status_unavailable", trust =>
      checkGrantStatus(request, trust, this.env.LOG_EVENTS));
  }
}

/** Rotation needs this binding during recovery, before either issuer stop can be cleared. */
export class Readiness extends WorkerEntrypoint<Env> {
  async readiness(candidate: ReadinessCandidate): Promise<"pass" | "fail"> {
    try {
      const { iss } = parseCoreControls(this.env.CORE_CONTROLS);
      return await checkKeyReadiness(candidate, iss, createKmsSigner(this.env), Date.now, this.env.LOG_EVENTS);
    } catch (error) {
      logFailure(this.env.LOG_EVENTS, "readiness_failed", "config", error);
      return "fail";
    }
  }
}

// No default HTTP handler. Only named RPC entrypoints are accessible.
export default {} satisfies ExportedHandler;
