import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { checkKeyReadiness } from "../../workers/core/issue.ts";
import { KmsKeyConflict } from "../../workers/rotation/google.ts";
import { applyRotationEvent, createStoppedLedger, InvalidRotation, parseLedger } from "../../workers/rotation/journal.ts";
import { runRotationStep } from "../../workers/rotation/workflow-step.ts";
import { VerifierError } from "../../workers/shared/log.ts";

export const iss = "https://verifier.rotation.test";
export const epoch = 1_800_000_000;
export const daySeconds = 86_400;
export const day87 = epoch + 87 * daySeconds;
export const signingWindow = daySeconds * 90;
export const scheduled = { kind: "scheduled", iss };
export const stop = { kind: "stop", iss };

export function rotationFixture(logTrigger) {
  const settings = { keyRing: "projects/test/locations/global/keyRings/ring" };
  let nowMs = epoch * 1000;
  let stored = JSON.stringify(createStoppedLedger(iss));
  const read = () => parseLedger(JSON.parse(stored), iss);
  const journal = {
    async update(event) {
      // Reload before each event and commit only after a successful transition.
      const state = read();
      const decision = applyRotationEvent(state, event, settings.keyRing, nowMs);
      stored = JSON.stringify(state);
      return structuredClone(decision);
    },
  };

  const keys = new Map();
  const calls = [];
  const created = [];
  const disableFailures = new Set();
  const kidFor = (version, generation = read().snapshot.generation) => generation + "." + version;
  const key = (version, generation) => keys.get(kidFor(version, generation));
  const number = kid => Number(kid.split(".")[1]);
  function lookup(kid) {
    const record = keys.get(kid);
    if (!record) throw new VerifierError("kms", "KMS key not found", "http", 404);
    return record;
  }
  function versionState(kid) {
    return { kid, state: lookup(kid).state };
  }
  const kms = {
    async ensure(kid, reservationId) {
      calls.push("ensure " + number(kid));
      if (!keys.has(kid)) {
        keys.set(kid, { state: "ENABLED", reservationId, pair: generateKeyPairSync("ml-dsa-44") });
        created.push(number(kid));
      }
      if (lookup(kid).reservationId !== reservationId) throw new KmsKeyConflict();
      return versionState(kid);
    },
    async get(kid) {
      calls.push("get " + number(kid));
      return versionState(kid);
    },
    async publicKey(kid) {
      calls.push("publicKey " + number(kid));
      return lookup(kid).pair.publicKey.export({ format: "jwk" }).pub;
    },
    async disable(kid, reservationId) {
      calls.push("disable " + number(kid));
      if (lookup(kid).reservationId !== reservationId) throw new KmsKeyConflict();
      if (disableFailures.has(kid)) throw new Error("Disable unavailable");
      lookup(kid).state = "DISABLED";
    },
  };
  function interceptOnce(method, respond) {
    const original = kms[method];
    kms[method] = async (...args) => {
      kms[method] = original;
      return respond(original, ...args);
    };
  }
  function createInState(state) {
    interceptOnce("ensure", async (ensure, kid, reservationId) => {
      const result = await ensure(kid, reservationId);
      lookup(kid).state = state;
      return { ...result, state };
    });
  }

  const readiness = candidate => checkKeyReadiness(candidate, iss, {
    async sign(kid, bytes) {
      calls.push("sign " + number(kid));
      const key = lookup(kid);
      if (key.state !== "ENABLED") throw new Error("KMS key unavailable");
      return sign(null, bytes, key.pair.privateKey);
    },
  }, () => nowMs);
  const execute = (command, { check = readiness, requestedAt = nowMs, ticket } = {}) =>
    runRotationStep(command, journal, kms, check, requestedAt, ticket, logTrigger);

  async function expectStatus(command, expected, options) {
    const result = await execute(command, options);
    assert.equal(result.status, expected, command.kind);
    return result;
  }

  async function expectRejected(command) {
    const before = calls.length;
    await assert.rejects(execute(command), InvalidRotation);
    assert.deepEqual(calls.slice(before), []);
  }

  function authorization() {
    const { seq, generation } = read().snapshot;
    return { iss, seq, generation, keyRing: settings.keyRing };
  }
  const recovery = () => ({ kind: "recover", ...authorization(), localStop: true, reconciled: true });
  const clear = () => ({ kind: "clear", ...authorization(), coreRunning: true });
  const manual = (at, version = "1") => ({ kind: "manual", iss, seq: read().snapshot.seq, kid: kidFor(version), at });
  const time = seconds => { nowMs = seconds * 1000; };
  const resume = ticket => execute(scheduled, { ticket });
  async function stopRecoverClear() {
    await expectStatus(stop, "stopped");
    await expectStatus(recovery(), "published");
    await expectStatus(clear(), "published");
  }

  return {
    settings, read, journal, keys, key, kidFor, created, calls, kms, disableFailures, interceptOnce, createInState,
    readiness, execute, expectStatus, expectRejected, recovery, clear, manual, time, resume, stopRecoverClear,
  };
}

export async function initializedRotation(now = epoch) {
  const rotation = rotationFixture();
  await rotation.stopRecoverClear();
  rotation.time(now);
  rotation.calls.length = 0;
  rotation.created.length = 0;
  return rotation;
}
