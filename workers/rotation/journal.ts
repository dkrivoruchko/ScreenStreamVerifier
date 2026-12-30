import { isKeyRingPath } from "../shared/google/federation.ts";
import {
  isReadinessCandidate, isIssuerOrigin, isUuidV4, isKeyId, keyId, parseSnapshot, isPositiveInteger,
  MAX_SNAPSHOT_KEYS, MAX_TOKEN_TTL_SECONDS, SIGNING_WINDOW_SECONDS, type ReadinessCandidate, type IssuerKey, type IssuerSnapshot,
} from "../shared/v1.ts";
import type { KmsVersion } from "./google.ts";

const DAY_SECONDS = 86_400;
const PREPARE_AFTER_SECONDS = 87 * DAY_SECONDS;
const MIN_LEAD_SECONDS = 120;
// Keep the key for one extra minute without extending token validity.
const RETENTION_SECONDS = MAX_TOKEN_TTL_SECONDS + 60;
const CALL_LEASE_MS = 60_000;
const GENERATION_POLL_DELAYS_MS = [1_000, 2_000, 4_000];

/**
 * Every mutation names its intended issuer, including scheduled maintenance.
 * Recovery and clear attest Core's independent controls. Only the operator
 * can verify those controls and reconcile the dedicated ring with the journal.
 */
export type RotationCommand =
  | { kind: "inspect" }
  | { kind: "scheduled"; iss: string }
  | { kind: "manual"; iss: string; seq: number; kid: string; at: number }
  | { kind: "stop"; iss: string }
  | { kind: "recover"; iss: string; generation: string; seq: number; localStop: true; reconciled: true; keyRing: string }
  | { kind: "clear"; iss: string; generation: string; seq: number; coreRunning: true; keyRing: string };

type KeyPreparation = {
  kind: "rotate" | "recover";
  version: number;
  reservationId: string;
  pub?: string;
  blocked?: true;
  failedAt?: number;
};

type Reservation = { generation: string; version: number; reservationId: string; unpublished?: true };
type RetirementCall = Reservation & { kind: "retired" | "disable" | "confirm" };
type ReadinessCall = { kind: "readiness"; candidate: ReadinessCandidate; advanceTo?: number };
type ExternalCall =
  | RetirementCall
  | { kind: "ensure"; version: number; reservationId: string; attempt: 0 }
  | { kind: "get"; version: number; attempt: number }
  | { kind: "publicKey"; version: number }
  | ReadinessCall;
type PendingPoll = { kind: "pending"; version: number; attempt: number };
type RotationCall = ExternalCall | PendingPoll;

/** A lease for one call or poll. Expiry leaves the reserved ID intact. */
export type CallTicket<Call extends RotationCall = RotationCall> = {
  id: string; generation: string; seq: number; stop: boolean; until: number; call: Call;
};
export type ExternalTicket = CallTicket<ExternalCall>;
type PendingDisable = Reservation & { at: number; attempted?: true; keyRing: string };
/**
 * The private journal survives eviction. Core can read only its `snapshot`.
 * Keep KMS cleanup independent of public key retention so an unconfirmed
 * disable survives both key removal and a subsequent recovery.
 */
export type RotationLedger = {
  schema: 3;
  snapshot: IssuerSnapshot;
  keyRing?: string;
  // Includes every reservation in this generation, even if no KMS response ever arrives.
  highest: number;
  lastFailure?: number;
  recovered?: number;
  operation?: KeyPreparation;
  pendingDisable: PendingDisable[];
  ticket?: CallTicket;
};

export type RotationEvent = { command: RotationCommand; requestedAt?: number } | { ticket: CallTicket; result: unknown };

export const rotationStatuses = [
  "missing", "stopped", "idle", "busy", "conflict", "published", "retry", "operator", "inspect",
] as const;

/** Poll delays are durations in milliseconds. */
export type RotationOutcome = {
  status: typeof rotationStatuses[number];
  seq: number;
  ledger?: RotationLedger;
  poll?: { delay: number; ticket: CallTicket<PendingPoll> };
};
export type RotationDecision = { call: ExternalTicket } | (RotationOutcome & { rechecks?: ReadinessCandidate[] });

export class InvalidRotation extends Error {}

function requireValid(value: unknown): asserts value {
  if (!value) throw new InvalidRotation("Invalid rotation state or command");
}

function publish(state: RotationLedger) {
  const snapshot = state.snapshot;
  // Leave the last sequence available to stop the issuer without calling KMS.
  requireValid(snapshot.stop || snapshot.seq < Number.MAX_SAFE_INTEGER - 1);
  if (snapshot.seq < Number.MAX_SAFE_INTEGER) snapshot.seq++;
  state.snapshot = parseSnapshot(snapshot, snapshot.iss);
}

function outcome(state: RotationLedger, status: RotationOutcome["status"]): RotationOutcome {
  return { status, seq: state.snapshot.seq };
}

function issueTicket<Call extends RotationCall>(state: RotationLedger, call: Call, nowMs: number): CallTicket<Call> {
  const { generation, seq, stop } = state.snapshot;
  const ticket = { id: crypto.randomUUID(), generation, seq, stop, until: nowMs + CALL_LEASE_MS, call };
  state.ticket = ticket;
  return ticket;
}

function requestCall(state: RotationLedger, call: ExternalCall, nowMs: number) {
  return { call: issueTicket(state, call, nowMs) };
}

// Compare the exact millisecond clock with the whole-second switch time.
function hasEnoughLead(switchAtSeconds: number, nowMs: number) {
  return switchAtSeconds * 1000 >= nowMs + MIN_LEAD_SECONDS * 1000;
}

function retentionEnded(key: IssuerKey, nowMs: number) {
  return (key.end + RETENTION_SECONDS) * 1000 <= nowMs;
}

/** At commit, compute the routine start or reject a manual switch if its requested time is too soon. */
function settleReadiness(state: RotationLedger, call: ReadinessCall, result: unknown, nowMs: number): RotationOutcome {
  const { operation: op, snapshot, pendingDisable } = state;
  const { keys, stop, generation } = snapshot;
  const { kid, pub } = call.candidate;
  const version = state.highest;
  requireValid(kid === keyId(generation, version) && call.candidate.iss === snapshot.iss);
  let start: number;
  if (op) {
    requireValid(op.version === version && op.pub === pub && (op.kind === "recover") === stop);
    if (result !== "pass") return outcome(state, "retry");
    start = stop ? Math.floor(nowMs / 1000) : Math.max(keys.at(-1)!.end, Math.ceil(nowMs / 1000) + MIN_LEAD_SECONDS);
  } else {
    const next = keys.at(-1);
    requireValid(!stop && next?.version === version && next.pub === pub &&
      isPositiveInteger(call.advanceTo) && call.advanceTo < next.start);
    if (result !== "pass") return outcome(state, "operator");
    start = call.advanceTo;
    if (!hasEnoughLead(start, nowMs)) return outcome(state, "retry");
  }
  const key = { version, pub, start, end: start + SIGNING_WINDOW_SECONDS };
  if (stop) {
    snapshot.keys = [key];
    state.recovered = version;
    for (const previous of pendingDisable) {
      if (!previous.unpublished) previous.at = Math.min(previous.at, start);
    }
  } else {
    if (!op) keys.pop(); // Replace the future window only after readiness and lead checks.
    const current = keys.at(-1);
    requireValid(current && current.start < start && version > current.version && keys.length < MAX_SNAPSHOT_KEYS);
    // An overdue successor must never extend its predecessor's expired window.
    current.end = Math.min(current.end, start);
    const pending = pendingDisable.find(item => item.generation === generation && item.version === current.version);
    if (pending) pending.at = current.end;
    if (retentionEnded(current, nowMs)) keys.pop();
    keys.push(key);
  }
  if (op) {
    pendingDisable.push({
      generation, keyRing: state.keyRing!, version, reservationId: op.reservationId, at: key.end,
    });
    delete state.operation;
  } else {
    pendingDisable.find(item => item.generation === generation && item.version === version)!.at = key.end;
  }
  publish(state);
  return outcome(state, "published");
}

function stopIssuer(state: RotationLedger, nowMs: number): RotationOutcome {
  const { snapshot } = state;
  snapshot.stop = true;
  // An in-flight ensure can still create this exact key after the stop.
  // Never reuse that ID or infer retirement from a transient "not found".
  if (state.operation && !state.operation.failedAt) {
    const { version, reservationId } = state.operation;
    state.pendingDisable.unshift({
      generation: snapshot.generation, keyRing: state.keyRing!, version, reservationId,
      at: Math.floor(nowMs / 1000), unpublished: true,
    });
  }
  delete state.ticket;
  delete state.operation;
  delete state.recovered;
  publish(state);
  return outcome(state, "stopped");
}

// Keep the highest version even if its window has expired and no successor is ready.
function pruneExpiredKeys(state: RotationLedger, nowMs: number) {
  const { keys } = state.snapshot;
  const retained = keys.filter((key, index) => index === keys.length - 1 || !retentionEnded(key, nowMs));
  if (retained.length !== keys.length) {
    state.snapshot.keys = retained;
    publish(state);
  }
}

function startDueRetirement(state: RotationLedger, nowMs: number) {
  const nowSeconds = Math.floor(nowMs / 1000);
  // The most recent cutoff takes priority over backlogged cleanup. After
  // the first attempt, inconclusive checks rotate to the back of the queue.
  let due: PendingDisable | undefined;
  for (const item of state.pendingDisable) {
    // A replaced ring requires separate operator cleanup. Never address it through the new binding.
    if (item.keyRing !== state.keyRing || item.at > nowSeconds) continue;
    if (!due || (!item.attempted && (due.attempted || item.at > due.at))) due = item;
  }
  if (due) {
    due.attempted = true;
    const { generation, version, reservationId, unpublished } = due;
    return requestCall(state, { kind: "retired", generation, version, reservationId, unpublished }, nowMs);
  }
}

/**
 * The caller commits this reservation and the ticket before contacting KMS.
 * A fresh journal cannot claim a previous signing key. Each retry must match
 * both the name and this reservation's durable UUID on the KMS resource.
 */
function prepareCandidate(state: RotationLedger, nowMs: number): RotationDecision {
  let op = state.operation;
  if (op?.blocked) return outcome(state, "operator");
  if (op?.failedAt !== undefined) {
    // Only a terminal generation failure permits a new reservation. A failed
    // recovery still needs a new stop and explicit recovery authorization.
    if (op.kind === "recover" || nowMs - op.failedAt < DAY_SECONDS * 1000) return outcome(state, "operator");
    op = undefined;
  }
  if (!op) {
    const version = state.highest + 1;
    requireValid(isPositiveInteger(version));
    state.highest = version;
    const reservationId = crypto.randomUUID();
    state.operation = op = { kind: state.snapshot.stop ? "recover" : "rotate", version, reservationId };
  }
  return requestCall(state, { kind: "ensure", version: op.version, reservationId: op.reservationId, attempt: 0 }, nowMs);
}

function rotate(state: RotationLedger, nowMs: number,
                manual?: Extract<RotationCommand, { kind: "manual" }>): RotationDecision {
  const { keys, iss, generation } = state.snapshot;
  const now = Math.floor(nowMs / 1000);
  const latest = keys.at(-1)!;
  if (manual) {
    const previous = keys.at(-2);
    requireValid(previous && manual.kid === keyId(generation, previous.version) && isPositiveInteger(manual.at) &&
      manual.at <= latest.start && hasEnoughLead(manual.at, nowMs));
    if (manual.at === latest.start) return outcome(state, "idle");
    const candidate = { iss, kid: keyId(generation, latest.version), pub: latest.pub };
    return requestCall(state, { kind: "readiness", candidate, advanceTo: manual.at }, nowMs);
  }
  if (latest.start > now || keys.length >= MAX_SNAPSHOT_KEYS ||
      (!state.operation && now < latest.start + PREPARE_AFTER_SECONDS)) {
    return outcome(state, "idle");
  }
  return prepareCandidate(state, nowMs);
}

// Probes run outside the lease so they cannot delay retirement. A newly
// published successor has already passed readiness in this check.
function monitorSigningKeys(state: RotationLedger, decision: RotationDecision, nowMs: number): RotationDecision {
  if ("call" in decision || decision.poll) return decision;
  const { keys, iss, generation } = state.snapshot;
  const now = Math.floor(nowMs / 1000);
  const latestStart = decision.status === "published" ? now : now + DAY_SECONDS;
  const rechecks = keys
    .filter(key => key.start <= latestStart && now < key.end)
    .map(key => ({ iss, kid: keyId(generation, key.version), pub: key.pub }));
  return { ...decision, rechecks };
}

function handleCommand(
  state: RotationLedger, command: RotationCommand, configuredRing: string | undefined, nowMs: number, requestedAt?: number,
): RotationDecision {
  const { snapshot } = state;
  const { keys, seq, stop } = snapshot;
  if (command.kind === "inspect") return { status: "inspect", seq, ledger: state };
  if (command.kind === "stop") return stopIssuer(state, nowMs);
  if (command.kind === "recover" || command.kind === "clear") {
    if (command.generation !== snapshot.generation || command.seq !== seq) return outcome(state, "conflict");
    requireValid(stop);
  }
  if (command.kind === "recover") {
    requireValid(!state.recovered && command.localStop === true && command.reconciled === true && isKeyRingPath(configuredRing) &&
      configuredRing === command.keyRing);
    if (state.operation) {
      requireValid(state.keyRing === configuredRing);
      if (state.ticket && state.ticket.until > nowMs) return outcome(state, "busy");
      delete state.ticket;
    } else {
      // Move the fence and reserve the first key atomically, before any external call.
      snapshot.generation = crypto.randomUUID();
      snapshot.keys = [];
      snapshot.seq = 1;
      state.highest = 0;
      state.keyRing = configuredRing;
      delete state.lastFailure;
    }
    return prepareCandidate(state, nowMs);
  }
  if (state.keyRing && configuredRing !== state.keyRing) return outcome(state, "operator");
  if (command.kind === "clear") {
    requireValid(command.coreRunning === true && command.keyRing === state.keyRing);
    requireValid(keys.length === 1 && keys[0]!.version === state.recovered &&
      keys[0]!.start * 1000 <= nowMs && nowMs < keys[0]!.end * 1000);
    snapshot.stop = false;
    delete state.recovered;
    publish(state);
    return { status: "published", seq: snapshot.seq };
  }

  requireValid(command.kind === "scheduled" || command.kind === "manual");
  if (stop) return outcome(state, "stopped");
  if (command.kind === "manual") {
    // An earlier switch changes seq but keeps both key IDs. A failed reservation
    // leaves seq unchanged, so also reject commands queued before that failure.
    if (command.seq !== seq) return outcome(state, "conflict");
    if (state.lastFailure !== undefined &&
        (!isPositiveInteger(requestedAt) || requestedAt <= state.lastFailure)) return outcome(state, "operator");
  }
  if (state.ticket && state.ticket.until > nowMs) return outcome(state, "busy");
  delete state.ticket;
  pruneExpiredKeys(state, nowMs);
  if (command.kind === "manual") return rotate(state, nowMs, command);
  return startDueRetirement(state, nowMs) ?? monitorSigningKeys(state, rotate(state, nowMs), nowMs);
}

function isKmsVersion(value: unknown): value is KmsVersion {
  if (!value || typeof value !== "object") return false;
  const observed = value as KmsVersion;
  return isKeyId(observed.kid) && typeof observed.state === "string";
}

function settleRetirement(
  state: RotationLedger, call: RetirementCall, result: unknown, nowMs: number,
): RotationDecision {
  const { version, generation } = call;
  if (call.kind === "disable") return requestCall(state, { ...call, kind: "confirm" }, nowMs);
  const found = isKmsVersion(result) && result.kid === keyId(generation, version) ? result : undefined;
  if (call.kind === "retired" && found?.state === "ENABLED") {
    return requestCall(state, { ...call, kind: "disable" }, nowMs);
  }
  // A scheduled-for-destruction version can only be restored to DISABLED.
  const confirmed = found && ["DISABLED", "DESTROYED", "DESTROY_SCHEDULED", "GENERATION_FAILED"].includes(found.state);
  const index = state.pendingDisable.findIndex(item => item.generation === generation && item.version === version);
  requireValid(index >= 0);
  const pending = state.pendingDisable.splice(index, 1)[0]!;
  // An interrupted reservation can only reach scheduled cleanup after reconciled recovery.
  // A 404 is expected if creation never ran, but the original request may still complete.
  const absent = pending.unpublished && call.kind === "retired" && result === "absent";
  if (absent) pending.at = Math.ceil(nowMs / 1000) + DAY_SECONDS;
  if (!confirmed) state.pendingDisable.push(pending);

  // Try only one retirement per check so a backlog cannot delay a successor.
  pruneExpiredKeys(state, nowMs);
  const next = rotate(state, nowMs);
  if (!confirmed && !absent && "status" in next && next.status === "idle") next.status = "retry";
  return next;
}

function blockPreparation(state: RotationLedger, op: KeyPreparation) {
  op.blocked = true;
  return outcome(state, "operator");
}

function handleCallResult(
  state: RotationLedger, call: RotationCall, result: unknown, nowMs: number,
): RotationDecision {
  delete state.ticket;
  if (call.kind === "retired" || call.kind === "confirm" || call.kind === "disable") {
    return settleRetirement(state, call, result, nowMs);
  }
  if (call.kind === "readiness") return settleReadiness(state, call, result, nowMs);
  const op = state.operation;
  requireValid(op);
  const retry = () => outcome(state, "retry");
  switch (call.kind) {
    case "pending":
      return requestCall(state, { ...call, kind: "get" }, nowMs);

    case "ensure":
    case "get":
      if (result === null) return retry();
      if (!isKmsVersion(result) || result.kid !== keyId(state.snapshot.generation, op.version) ||
          (op.pub && result.state !== "ENABLED")) return blockPreparation(state, op);
      if (result.state === "PENDING_GENERATION") {
        const delay = GENERATION_POLL_DELAYS_MS[call.attempt];
        if (!delay) return retry();
        const ticket = issueTicket(state, { kind: "pending", version: call.version, attempt: call.attempt + 1 }, nowMs);
        return { ...retry(), poll: { delay, ticket } };
      }
      if (result.state === "GENERATION_FAILED") {
        state.lastFailure = op.failedAt = nowMs;
        return outcome(state, "operator");
      }
      if (result.state !== "ENABLED") return blockPreparation(state, op);
      return requestCall(state, { kind: "publicKey", version: op.version }, nowMs);

    case "publicKey": {
      if (result === null) return retry();
      const candidate = { iss: state.snapshot.iss, kid: keyId(state.snapshot.generation, op.version), pub: result };
      if (!isReadinessCandidate(candidate, state.snapshot.iss) || (op.pub && op.pub !== candidate.pub)) {
        return blockPreparation(state, op);
      }
      op.pub = candidate.pub;
      return requestCall(state, { kind: "readiness", candidate }, nowMs);
    }
  }
  throw new InvalidRotation("Invalid rotation step");
}

// A stop, another operation or a binding change can invalidate a result while
// the Workflow waits for an external service.
function isCurrentTicket(
  state: RotationLedger, ticket: CallTicket, configuredRing: string | undefined, nowMs: number,
): state is RotationLedger & { ticket: CallTicket } {
  return state.ticket?.id === ticket.id && ticket.seq === state.snapshot.seq &&
    ticket.stop === state.snapshot.stop && state.ticket.until > nowMs &&
    ticket.generation === state.snapshot.generation && state.keyRing === configuredRing;
}

/**
 * Applies a command or an external result to the journal in place. The caller
 * must commit the mutation before acting on the returned decision and roll
 * back on error. `nowMs` is the Durable Object's clock in Unix milliseconds.
 */
export function applyRotationEvent(
  state: RotationLedger, event: RotationEvent, configuredRing: string | undefined, nowMs: number,
): RotationDecision {
  if ("command" in event && event.command.kind !== "inspect") requireValid(event.command.iss === state.snapshot.iss);
  if (!state.snapshot.seq && (!("command" in event) || event.command.kind !== "stop")) {
    return { status: "missing", seq: 0 };
  }
  if ("command" in event) return handleCommand(state, event.command, configuredRing, nowMs, event.requestedAt);
  if (!isCurrentTicket(state, event.ticket, configuredRing, nowMs)) return outcome(state, "conflict");
  const { call } = state.ticket;
  const decision = handleCallResult(state, call, event.result, nowMs);
  if (state.snapshot.stop || (call.kind === "readiness" && call.advanceTo !== undefined)) return decision;
  return monitorSigningKeys(state, decision, nowMs);
}

export function createStoppedLedger(iss: string): RotationLedger {
  requireValid(isIssuerOrigin(iss));
  return {
    schema: 3,
    snapshot: { v: 1, iss, seq: 0, stop: true, generation: crypto.randomUUID(), keys: [] },
    highest: 0,
    pendingDisable: [],
  };
}

export function parseLedger(ledger: RotationLedger, iss: string): RotationLedger {
  requireValid(ledger.schema === 3);
  ledger.snapshot = parseSnapshot(ledger.snapshot, iss);
  const { keys, stop, generation } = ledger.snapshot;
  const { highest, operation, recovered, keyRing, pendingDisable } = ledger;
  const published = keys.at(-1)?.version ?? 0;
  requireValid(Array.isArray(pendingDisable) && Number.isSafeInteger(highest) && highest >= published &&
    (stop || (published > 0 && (operation || highest === published) && ledger.snapshot.seq < Number.MAX_SAFE_INTEGER)) &&
    (keyRing === undefined ? !published && !operation && !pendingDisable.length : isKeyRingPath(keyRing)) &&
    (recovered === undefined || (stop && !operation && recovered === highest && recovered === published &&
      recovered === 1 && keys.length === 1)));
  if (operation) {
    requireValid(isUuidV4(operation.reservationId) &&
      (operation.failedAt === undefined || isPositiveInteger(operation.failedAt)) &&
      operation.kind === (stop ? "recover" : "rotate") && operation.version === highest &&
      highest > published && (!stop || highest === 1));
  }
  requireValid(new Set(pendingDisable.map(item => keyId(item.generation, item.version))).size === pendingDisable.length &&
    pendingDisable.every(item => {
      const current = item.generation === generation;
      const key = current && keys.find(key => key.version === item.version);
      return isUuidV4(item.reservationId) &&
        isKeyRingPath(item.keyRing) && (!current || (item.keyRing === keyRing &&
          item.version <= highest && item.version !== operation?.version)) &&
        isPositiveInteger(item.at) && (!key || (!item.unpublished && key.end === item.at)) &&
        (item.unpublished === undefined || item.unpublished === true);
    }));
  return ledger;
}
