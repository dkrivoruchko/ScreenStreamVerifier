import assert from "node:assert/strict";
import { test } from "node:test";
import { applyRotationEvent, parseLedger } from "../../workers/rotation/journal.ts";
import { VerifierError } from "../../workers/shared/log.ts";
import { day87, daySeconds, epoch, initializedRotation, iss, rotationFixture, scheduled, signingWindow, stop } from "./fixtures.mjs";

const otherIssuer = "https://another.rotation.test";

test("a reporting failure cannot interrupt a committed recovery", async t => {
  const rotation = rotationFixture("manual");
  t.mock.method(console, "info", () => { throw new Error("Console unavailable"); });
  await rotation.stopRecoverClear();
  assert.equal(rotation.read().snapshot.stop, false);
  assert.deepEqual(rotation.created, [1]);
});

test("operator mutations require the exact configured issuer", async () => {
  const rotation = await initializedRotation();
  const original = rotation.read();
  const restore = { kind: "restore", iss, lastSeq: original.snapshot.seq, highest: 1, minimum: 1, localStop: true };
  for (const command of [scheduled, stop, restore, rotation.manual(epoch + 120), rotation.recovery(), rotation.clear()]) {
    await rotation.expectRejected({ ...command, iss: otherIssuer });
    await rotation.expectRejected({ ...command, iss: undefined });
  }
  assert.deepEqual(rotation.read(), original);
  assert.deepEqual(rotation.calls, []);
});

test("initialization, recovery and clear require fresh separate authorization", async () => {
  const rotation = rotationFixture();
  await rotation.expectStatus(scheduled, "missing");
  await rotation.expectStatus(rotation.recovery(), "missing");
  const first = await rotation.expectStatus(stop, "stopped");
  const oldRecovery = rotation.recovery();
  rotation.time(epoch - 30);
  assert.equal((await rotation.expectStatus(stop, "stopped")).seq, first.seq + 1);
  await rotation.expectStatus(oldRecovery, "conflict");
  for (const invalid of [{ ...rotation.recovery(), localStop: false },
    { ...rotation.recovery(), reconciled: false }]) {
    await rotation.expectRejected(invalid);
  }
  assert.deepEqual(rotation.calls, []);

  rotation.time(epoch);
  await rotation.expectStatus(rotation.recovery(), "published");
  const recovered = rotation.read().snapshot;
  assert.equal(recovered.stop, true);
  assert.notEqual(recovered.generation, oldRecovery.generation);
  assert.equal(recovered.seq, 2);
  assert.deepEqual(recovered.keys.map(key => [key.version, key.start, key.end]), [[1, epoch, epoch + signingWindow]]);
  await rotation.expectStatus(scheduled, "stopped");
  const clear = rotation.clear();
  await rotation.expectStatus({ ...clear, generation: oldRecovery.generation }, "conflict");
  await rotation.expectStatus({ ...clear, seq: first.seq }, "conflict");
  for (const invalid of [{ ...clear, coreRunning: false }, { ...clear, coreRunning: undefined, localStop: true },
    { ...clear, keyRing: clear.keyRing + "-other" }]) {
    await rotation.expectRejected(invalid);
  }
  rotation.time(epoch + signingWindow);
  await rotation.expectRejected(clear);
  rotation.time(epoch);
  await rotation.expectStatus(clear, "published");
  await rotation.expectStatus(clear, "conflict");
  assert.equal(rotation.read().snapshot.stop, false);
  assert.deepEqual(rotation.created, [1]);
});

test("a fresh stop before clear invalidates the original command and a retry with the latest sequence", async () => {
  const rotation = rotationFixture();
  await rotation.expectStatus(stop, "stopped");
  await rotation.expectStatus(rotation.recovery(), "published");
  const clear = rotation.clear();
  await rotation.expectStatus(stop, "stopped");
  await rotation.expectStatus(clear, "conflict");
  await rotation.expectRejected(rotation.clear());
  assert.equal(rotation.read().snapshot.stop, true);
});

for (const stage of ["ensure", "publicKey", "readiness"]) {
  test("a stop during " + stage + " fences publication", async () => {
    const rotation = await initializedRotation(day87);
    const original = rotation.read().snapshot;
    const stopAfter = async (call, ...args) => {
      const result = await call(...args);
      await rotation.expectStatus(stop, "stopped");
      return result;
    };
    if (stage !== "readiness") rotation.interceptOnce(stage, stopAfter);
    const check = stage === "readiness" ? candidate => stopAfter(rotation.readiness, candidate) : undefined;
    await rotation.expectStatus(scheduled, "conflict", { check });
    assert.deepEqual(rotation.read().snapshot, { ...original, stop: true, seq: original.seq + 1 });
    await rotation.expectStatus(scheduled, "stopped");
    assert.equal(rotation.read().highest, 2);
    assert.ok(rotation.read().pendingDisable.some(item => item.version === 2));
    assert.deepEqual(rotation.created, [2]);
    assert.equal(rotation.calls.includes("sign 2"), stage === "readiness");
  });
}

test("recovery isolates an interrupted ID and rechecks a missing key daily for late creation", async () => {
  const rotation = await initializedRotation(day87);
  const old = rotation.read().snapshot.generation;
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  rotation.interceptOnce("ensure", async (ensure, kid, reservationId) => {
    started.resolve(kid);
    await release.promise;
    return ensure(kid, reservationId);
  });
  const result = rotation.execute(scheduled);
  try {
    assert.equal(await started.promise, rotation.kidFor(2));
    assert.equal(rotation.read().highest, 2);
    await rotation.expectStatus(stop, "stopped");
    await rotation.expectStatus(rotation.recovery(), "published");
    const { snapshot } = rotation.read();
    assert.equal(snapshot.stop, true);
    assert.notEqual(snapshot.generation, old);
    assert.deepEqual(snapshot.keys.map(key => key.version), [1]);
    assert.deepEqual(rotation.created, [1]);
    await rotation.expectStatus(rotation.clear(), "published");

    rotation.interceptOnce("get", () => { throw new VerifierError("kms", "KMS unavailable", "http", 503); });
    await rotation.expectStatus(scheduled, "retry");
    await rotation.expectStatus(scheduled, "idle");
    assert.equal(rotation.key(1, old).state, "DISABLED");
    rotation.calls.length = 0;
    await rotation.expectStatus(scheduled, "idle");
    assert.deepEqual(rotation.calls, ["get 2", "sign 1"]);
    assert.ok(rotation.read().pendingDisable.some(item => item.version === 2));
    assert.equal(rotation.keys.has(rotation.kidFor(2, old)), false);
  } finally {
    release.resolve();
  }
  assert.equal((await result).status, "conflict");
  rotation.calls.length = 0;
  rotation.time(day87 + daySeconds - 1);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls.splice(0), ["sign 1"]);
  assert.equal(rotation.key(2, old).state, "ENABLED");
  rotation.time(day87 + daySeconds);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls, ["get 2", "disable 2", "get 2", "sign 1"]);
  assert.equal(rotation.key(2, old).state, "DISABLED");
  assert.equal(rotation.key(1).state, "ENABLED");
  assert.deepEqual(rotation.created, [1, 2]);
  assert.deepEqual(rotation.read().pendingDisable, [
    {
      generation: rotation.read().snapshot.generation, keyRing: rotation.settings.keyRing,
      version: 1, reservationId: rotation.key(1).reservationId, at: day87 + signingWindow,
    },
  ]);
});

test("a missing journal and a backward clock never authorize old commands or manual restoration", async () => {
  const old = rotationFixture();
  await old.expectStatus(stop, "stopped");
  const recovery = old.recovery();
  await old.expectStatus(recovery, "published");
  const clear = old.clear();

  const fresh = rotationFixture();
  fresh.time(epoch - daySeconds);
  await fresh.expectStatus(stop, "stopped");
  assert.equal(fresh.read().snapshot.seq, recovery.seq);
  await fresh.expectStatus(recovery, "conflict");
  await fresh.expectRejected({ kind: "restore", iss, lastSeq: 9, minimum: 1, highest: 1, localStop: true });
  await fresh.expectRejected({ ...fresh.recovery(), keyRing: fresh.settings.keyRing + "-other" });
  await fresh.expectStatus(fresh.recovery(), "published");
  assert.equal(fresh.read().snapshot.seq, clear.seq);
  assert.notEqual(fresh.read().snapshot.generation, clear.generation);
  await fresh.expectStatus(clear, "conflict");
  await fresh.expectStatus(fresh.clear(), "published");
  assert.equal(fresh.read().snapshot.seq, 3);
});

test("reinspect after an interrupted recovery to reuse the exact generation and reservation", async () => {
  const rotation = rotationFixture();
  await rotation.expectStatus(stop, "stopped");
  const initial = rotation.recovery();
  rotation.interceptOnce("ensure", async (ensure, ...args) => {
    await ensure(...args);
    throw new Error("Lost creation response");
  });
  await rotation.expectStatus(initial, "retry");
  const { snapshot, operation, highest } = rotation.read();
  assert.notEqual(snapshot.generation, initial.generation);
  assert.equal(snapshot.seq, 1);
  assert.deepEqual(snapshot.keys, []);
  assert.equal(highest, 1);
  assert.equal(rotation.key(1).reservationId, operation.reservationId);
  await rotation.expectStatus(initial, "conflict");
  const retry = rotation.recovery();
  await rotation.expectStatus(retry, "published");
  assert.equal(rotation.read().snapshot.generation, snapshot.generation);
  assert.equal(rotation.read().recovered, 1);
  await rotation.expectStatus(retry, "conflict");
  assert.deepEqual(rotation.created, [1]);
});

test("an abandoned clear cannot release a subsequent cycle with matching local counters", async () => {
  const rotation = rotationFixture();
  await rotation.expectStatus(stop, "stopped");
  await rotation.expectStatus(rotation.recovery(), "published");
  const clear = rotation.clear();
  await rotation.expectStatus(clear, "published");
  await rotation.expectStatus(stop, "stopped");
  await rotation.expectStatus(rotation.recovery(), "published");
  assert.equal(clear.seq, rotation.clear().seq);
  await rotation.expectStatus(clear, "conflict");
  assert.equal(rotation.read().snapshot.stop, true);
  await rotation.expectStatus(rotation.clear(), "published");
  await rotation.expectStatus(scheduled, "idle");
  assert.equal(rotation.key(1, clear.generation).state, "DISABLED");
  assert.equal(rotation.key(1).state, "ENABLED");
});

test("a new ring cannot inherit KMS operations or disable targets from a lost ring", async () => {
  const rotation = await initializedRotation();
  const previous = rotation.read();
  rotation.settings.keyRing += "-replacement";
  await rotation.expectStatus(scheduled, "operator");
  await rotation.stopRecoverClear();
  const current = rotation.read();
  assert.notEqual(current.snapshot.generation, previous.snapshot.generation);
  assert.equal(current.keyRing, rotation.settings.keyRing);
  assert.equal(current.pendingDisable[0].keyRing, previous.keyRing);
  rotation.calls.length = 0;
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls, ["sign 1"]);
  assert.equal(rotation.key(1).state, "ENABLED");
});

test("the final sequence is reserved for an independent stop, then recovery resets the sequence", async () => {
  const rotation = await initializedRotation();
  const state = rotation.read();
  state.snapshot.seq = Number.MAX_SAFE_INTEGER - 1;
  const apply = command => applyRotationEvent(state, { command }, rotation.settings.keyRing, epoch * 1000);
  assert.equal(apply(stop).seq, Number.MAX_SAFE_INTEGER);
  assert.equal(apply(stop).status, "stopped");
  const { generation, seq } = state.snapshot;
  assert.equal(apply({ ...rotation.recovery(), generation, seq }).call.call.kind, "ensure");
  assert.equal(state.snapshot.seq, 1);
  assert.notEqual(state.snapshot.generation, generation);
});

test("a changed ring fences readiness and restoring it permits the same ID to finish", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  const keyRing = rotation.settings.keyRing;
  await rotation.expectStatus(scheduled, "conflict", {
    check: async candidate => {
      const result = await rotation.readiness(candidate);
      rotation.settings.keyRing += "-replacement";
      return result;
    },
  });
  await rotation.expectStatus(scheduled, "operator");
  assert.deepEqual(rotation.read().snapshot, original);
  rotation.settings.keyRing = keyRing;
  rotation.time(day87 + 60);
  await rotation.expectStatus(scheduled, "published");
  assert.deepEqual(rotation.created, [2]);
  assert.deepEqual(rotation.read().snapshot.keys.map(key => key.version), [1, 2]);
});

test("parseLedger rejects an old schema or retirement before the published cutoff", async () => {
  const rotation = await initializedRotation();
  const ledger = rotation.read();
  assert.throws(() => parseLedger({ ...ledger, schema: 1 }, iss), /Invalid rotation state or command/);
  ledger.pendingDisable[0].at = epoch;
  assert.throws(() => parseLedger(ledger, iss), /Invalid rotation state or command/);
});
