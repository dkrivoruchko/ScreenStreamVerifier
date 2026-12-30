import { logFailure } from "../shared/log.ts";
import { keyId, type ReadinessCandidate } from "../shared/v1.ts";
import { isKmsStatus, KmsKeyConflict, type RotationGoogleClient } from "./google.ts";
import {
  rotationStatuses, type RotationCommand, type RotationDecision, type RotationEvent,
  type RotationOutcome, type CallTicket, type ExternalTicket,
} from "./journal.ts";

const triggers = ["scheduled", "manual"] as const;
type RotationTrigger = typeof triggers[number];

export type RotationJournal = {
  update(event: RotationEvent): Promise<RotationDecision>;
};

type CheckReadiness = (candidate: ReadinessCandidate) => Promise<"pass" | "fail">;

async function performCall(
  ticket: ExternalTicket, kms: RotationGoogleClient, checkReadiness: CheckReadiness,
) {
  const call = ticket.call;
  if (call.kind === "readiness") return checkReadiness(call.candidate);
  const kid = keyId("generation" in call ? call.generation : ticket.generation, call.version);
  switch (call.kind) {
    case "ensure":
      return kms.ensure(kid, call.reservationId);
    case "get":
    case "retired":
    case "confirm":
      return kms.get(kid);
    case "disable":
      return kms.disable(kid, call.reservationId);
    case "publicKey":
      return kms.publicKey(kid);
  }
}

/**
 * Drives one Workflow step until the issuer needs a delay or has an outcome.
 * A replay consults the Durable Object before any external call. A resumed
 * poll must present its original ticket so a stop can invalidate it mid-sleep.
 * Omit `logTrigger` to disable rotation logging.
 */
export async function runRotationStep(
  command: RotationCommand, journal: RotationJournal, kms: RotationGoogleClient,
  checkReadiness: CheckReadiness, requestedAt?: number, resumeTicket?: CallTicket, logTrigger?: RotationTrigger,
): Promise<RotationOutcome> {
  const logging = logTrigger !== undefined && triggers.includes(logTrigger);
  let decision = await journal.update(resumeTicket ? { ticket: resumeTicket, result: null } : { command, requestedAt });
  while ("call" in decision) {
    const ticket = decision.call;
    let result: unknown = null;
    try {
      result = await performCall(ticket, kms, checkReadiness);
    } catch (error) {
      // Never persist transport errors (they may carry sensitive payloads).
      // Null allows another attempt. A confirmed mismatch must instead reach
      // the journal as a rejected observation and block this reservation.
      const { call } = ticket;
      if (call.kind === "retired" && call.unpublished && isKmsStatus(error, 404)) {
        result = "absent";
      } else {
        if (call.kind === "ensure" && error instanceof KmsKeyConflict) result = "keyConflict";
        logFailure(logging, "rotation_failed", call.kind === "readiness" ? "readiness" : "kms", error, call.kind);
      }
    }
    decision = await journal.update({ ticket, result });
  }
  const { rechecks = [], ...outcome } = decision;
  for (const candidate of rechecks) {
    try {
      if (await checkReadiness(candidate) !== "pass") outcome.status = "operator";
    } catch (error) {
      logFailure(logging, "rotation_failed", "readiness", error, "readiness");
      outcome.status = "operator";
    }
  }
  if (logging && !outcome.poll) {
    try {
      // An inspect result can contain the complete private ledger. Only report the status.
      if (rotationStatuses.includes(outcome.status)) {
        console.info({ event: "rotation_check", trigger: logTrigger, outcome: outcome.status });
      }
    } catch {
      // A completed Workflow step must not be repeated due to a logging failure.
    }
  }
  return outcome;
}
