import {
  DurableObject, WorkerEntrypoint, WorkflowEntrypoint,
  type WorkflowEvent, type WorkflowStep,
} from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";
import type { Readiness } from "../core/index.ts";
import { logFailure } from "../shared/log.ts";
import { isIssuerOrigin, isPositiveInteger, type IssuerSnapshot } from "../shared/v1.ts";
import { createRotationGoogleClient, type RotationGoogleEnv } from "./google.ts";
import { runRotationStep, type RotationJournal } from "./workflow-step.ts";
import {
  parseLedger, createStoppedLedger, applyRotationEvent, InvalidRotation,
  type RotationCommand, type RotationDecision, type RotationEvent,
  type RotationOutcome, type CallTicket,
} from "./journal.ts";

type Env = RotationGoogleEnv & {
  ISSUER: string;
  LOG_EVENTS: boolean;
  STATE: DurableObjectNamespace<RotationState>;
  READINESS: Service<Readiness>;
};

function rotationStub(env: Env) {
  if (!isIssuerOrigin(env.ISSUER)) throw new Error("No issuer snapshot available");
  return env.STATE.getByName(`signing-keys:${env.ISSUER}`);
}

/** Core's only rotation binding. Reads the complete published snapshot without contacting Google. */
export class Snapshot extends WorkerEntrypoint<Env> {
  async snapshot(): Promise<IssuerSnapshot> {
    return rotationStub(this.env).snapshot();
  }
}

/**
 * Serializes changes for one configured issuer. Each transaction reads the
 * latest journal and commits the decision with the snapshot. The Workflow
 * performs external calls between transactions so a stop can take effect
 * without waiting for an in-flight request to finish.
 */
export class RotationState extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS issuer (id INTEGER PRIMARY KEY, journal TEXT NOT NULL)");
    ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS stop_receipts (
      instance_id TEXT NOT NULL, requested_at INTEGER NOT NULL, seq INTEGER NOT NULL,
      PRIMARY KEY (instance_id, requested_at)
    )`);
  }

  #read(archiveInvalid = false) {
    const sql = this.ctx.storage.sql;
    const [row] = sql.exec<{ journal: string }>("SELECT journal FROM issuer WHERE id = 1");
    if (!row) return;
    try {
      return { text: row.journal, state: parseLedger(JSON.parse(row.journal), this.env.ISSUER) };
    } catch {
      if (!archiveInvalid) throw new InvalidRotation("Invalid rotation journal");
      // Only a valid stop may replace unreadable state. Preserve the original bytes in this transaction.
      sql.exec("CREATE TABLE IF NOT EXISTS invalid_journals (journal TEXT NOT NULL)");
      sql.exec("INSERT INTO invalid_journals SELECT journal FROM issuer WHERE id = 1");
    }
  }

  snapshot(): IssuerSnapshot {
    const state = this.#read()?.state;
    if (!state || (!state.snapshot.stop && state.keyRing !== this.env.GOOGLE?.keyRing)) {
      throw new Error("No issuer snapshot available");
    }
    return state.snapshot;
  }

  update(event: RotationEvent, workflowRing: string | undefined, instanceId: string): RotationDecision | { invalid: true } {
    try {
      return this.#commit(event, workflowRing, instanceId);
    } catch (error) {
      // Class identity is lost across RPC. Report validation failures only
      // after rollback and let storage or transport errors reach Workflow retries.
      if (error instanceof InvalidRotation) return { invalid: true };
      throw error;
    }
  }

  #commit(event: RotationEvent, workflowRing: string | undefined, instanceId: string): RotationDecision {
    // During a rollout a Workflow can still carry a previous binding. Never
    // authorize KMS work against a different ring. A stop needs neither ring.
    const ring = workflowRing === this.env.GOOGLE?.keyRing ? workflowRing : undefined;
    const storage = this.ctx.storage;
    return storage.transactionSync(() => {
      let receipt: [string, number] | undefined;
      if ("command" in event && event.command.kind === "stop") {
        if (event.command.iss !== this.env.ISSUER || typeof instanceId !== "string" || !instanceId ||
            !isPositiveInteger(event.requestedAt)) throw new InvalidRotation("Invalid stop event");
        receipt = [instanceId, event.requestedAt];
      }
      const saved = this.#read(!!receipt);
      // Missing or corrupt state needs a fresh stop, even if the original receipt survived.
      if (receipt && saved) {
        const [previous] = storage.sql.exec<{ seq: number }>(
          "SELECT seq FROM stop_receipts WHERE instance_id = ? AND requested_at = ?", ...receipt);
        if (previous) return { status: "stopped" as const, seq: previous.seq };
      }
      const state = saved?.state ?? createStoppedLedger(this.env.ISSUER);
      const result = applyRotationEvent(state, event, ring, Date.now());
      if (state.snapshot.seq) {
        // Leases and reservations can change without advancing the snapshot sequence.
        const next = JSON.stringify(state);
        if (next !== saved?.text) storage.sql.exec("INSERT OR REPLACE INTO issuer VALUES (1, ?)", next);
        if (receipt) storage.sql.exec("INSERT OR REPLACE INTO stop_receipts VALUES (?, ?, ?)", ...receipt, state.snapshot.seq);
      }
      return result;
    });
  }
}

/**
 * Runs hourly checks and privileged operator commands. Restrict access to
 * Workflow triggers because a manual invocation can change issuer trust.
 * After any sleep, the Durable Object decides what is still safe to do.
 */
export class RotationWorkflow extends WorkflowEntrypoint<Env, RotationCommand> {
  async run(event: WorkflowEvent<RotationCommand>, step: WorkflowStep): Promise<RotationOutcome> {
    // Reject a command sent to the wrong Workflow before entering a retryable step.
    if (!event.schedule && event.payload?.kind !== "inspect" && event.payload?.iss !== this.env.ISSUER) {
      throw new NonRetryableError("Invalid rotation state or command");
    }
    const journal: RotationJournal = {
      update: async journalEvent => {
        const result = await rotationStub(this.env).update(journalEvent, this.env.GOOGLE?.keyRing, event.instanceId);
        if ("invalid" in result) throw new NonRetryableError("Invalid rotation state or command");
        return result;
      },
    };
    const command: RotationCommand = event.schedule ? { kind: "scheduled", iss: this.env.ISSUER } : event.payload;
    const trigger = event.schedule ? "scheduled" : "manual";
    const runStep = (ticket?: CallTicket) => runRotationStep(command, journal,
      createRotationGoogleClient(this.env), candidate => this.env.READINESS.readiness(candidate),
      event.timestamp.getTime(), ticket, this.env.LOG_EVENTS === true ? trigger : undefined,
    ).catch(error => {
      logFailure(this.env.LOG_EVENTS, "rotation_failed", "journal");
      throw error;
    });
    let outcome = await step.do("Check issuer", () => runStep());
    for (let i = 1; outcome.poll; i++) {
      const { delay, ticket } = outcome.poll;
      await step.sleep(`Check issuer wait ${i}`, delay);
      outcome = await step.do(`Check issuer poll ${i}`, () => runStep(ticket));
    }
    return outcome;
  }
}

export default {} satisfies ExportedHandler;
