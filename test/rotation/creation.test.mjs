import assert from "node:assert/strict";
import { test } from "node:test";
import { KmsKeyConflict } from "../../workers/rotation/google.ts";
import { VerifierError } from "../../workers/shared/log.ts";
import { day87, daySeconds, epoch, initializedRotation, iss, rotationFixture, scheduled, stop } from "./fixtures.mjs";

test("the lease commits the new ID before KMS and its expiry permits only the same ID", async () => {
  const rotation = await initializedRotation(day87);
  const [{ call: abandoned }, competing] = await Promise.all([
    rotation.journal.update({ command: scheduled }),
    rotation.execute(scheduled),
  ]);
  assert.equal(competing.status, "busy");
  const { reservationId } = rotation.read().operation;
  assert.match(reservationId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.deepEqual(abandoned.call, { kind: "ensure", version: 2, reservationId, attempt: 0 });
  assert.equal(rotation.read().highest, 2);
  assert.equal(rotation.read().operation.version, 2);
  assert.deepEqual(rotation.calls, []);

  rotation.time(day87 + 60);
  rotation.interceptOnce("ensure", async (ensure, kid, id) => {
    assert.equal(id, reservationId);
    assert.equal(kid, rotation.kidFor(2));
    assert.equal(rotation.read().operation.version, 2);
    assert.equal((await rotation.journal.update({ ticket: abandoned, result: { kid, state: "ENABLED" } })).status,
      "conflict");
    return ensure(kid, id);
  });
  await rotation.expectStatus(scheduled, "published");
  assert.deepEqual(rotation.read().snapshot.keys.map(key => key.version), [1, 2]);
  assert.deepEqual(rotation.created, [2]);
});

test("an uncertain ensure resumes the named key after either transport outcome", async () => {
  for (const sent of [false, true]) {
    const rotation = await initializedRotation(day87);
    const original = rotation.read().snapshot;
    let initialId;
    rotation.interceptOnce("ensure", async (ensure, version, reservationId) => {
      initialId = reservationId;
      if (sent) await ensure(version, reservationId);
      throw new Error("private transport detail");
    });
    await rotation.expectStatus(scheduled, "retry");
    assert.deepEqual(rotation.read().snapshot, original);
    assert.equal(rotation.read().highest, 2);
    assert.equal(rotation.read().operation.version, 2);
    assert.equal(rotation.read().operation.reservationId, initialId);
    assert.doesNotMatch(JSON.stringify(rotation.read()), /private transport detail/);
    rotation.time(day87 + daySeconds);
    await rotation.expectStatus(scheduled, "published");
    assert.equal(rotation.read().snapshot.keys[1].version, 2);
    assert.equal(rotation.key(2).reservationId, initialId);
    assert.deepEqual(rotation.calls, [...(sent ? ["ensure 2"] : []), "sign 1", "ensure 2", "publicKey 2", "sign 2", "sign 1"]);
    assert.deepEqual(rotation.created, [2]);
  }
});

test("a timeout retries the reservation but a confirmed metadata conflict blocks it until a stop", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  rotation.interceptOnce("ensure", () => { throw new VerifierError("kms", "timed out", "timeout", 200); });
  await rotation.expectStatus(scheduled, "retry");
  assert.equal(rotation.read().operation.blocked, undefined);
  rotation.interceptOnce("ensure", () => { throw new KmsKeyConflict(); });
  await rotation.expectStatus(scheduled, "operator");
  assert.equal(rotation.read().operation.blocked, true);
  rotation.time(day87 + daySeconds);
  await rotation.expectStatus(scheduled, "operator");
  assert.deepEqual(rotation.read().snapshot, original);
  assert.deepEqual(rotation.calls, ["sign 1", "sign 1", "sign 1"]);
  await rotation.stopRecoverClear();
  assert.deepEqual(rotation.created, [1]);
  assert.notEqual(rotation.read().snapshot.generation, original.generation);
});

test("only confirmed routine generation failures reserve a fresh ID after each full day", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  for (const version of [2, 3]) {
    const failed = day87 + (version - 2) * daySeconds;
    rotation.createInState("GENERATION_FAILED");
    await rotation.expectStatus(scheduled, "operator");
    const { operation } = rotation.read();
    assert.equal(operation.failedAt, failed * 1000);
    assert.equal(operation.version, version);
    rotation.time(failed + 3600);
    await rotation.expectStatus(scheduled, "operator");
    rotation.time(failed + daySeconds - 0.001);
    await rotation.expectRejected(rotation.manual(original.keys[0].end));
    await rotation.expectStatus(scheduled, "operator");
    assert.deepEqual(rotation.read().snapshot, original);
    assert.deepEqual(rotation.read().operation, operation);
    rotation.time(failed + daySeconds);
  }
  await rotation.expectStatus(scheduled, "published");
  assert.deepEqual(rotation.read().snapshot.keys.map(key => key.version), [1, 4]);
  assert.equal(rotation.read().snapshot.keys[1].start, original.keys[0].end);
  assert.deepEqual(rotation.created, [2, 3, 4]);
  const early = rotation.manual(original.keys[0].end - 3600);
  await rotation.expectStatus(early, "operator", { requestedAt: day87 * 1000 });
  await rotation.expectStatus(early, "published");
  assert.deepEqual(rotation.created, [2, 3, 4]);
});

test("a failed recovery cannot replace its reservation after a day without a fresh stop", async () => {
  const rotation = rotationFixture();
  await rotation.expectStatus(stop, "stopped");
  rotation.createInState("GENERATION_FAILED");
  await rotation.expectStatus(rotation.recovery(), "operator");
  rotation.time(epoch + daySeconds);
  await rotation.expectStatus(scheduled, "stopped");
  await rotation.expectStatus(rotation.recovery(), "operator");
  assert.deepEqual(rotation.created, [1]);
  const original = rotation.read().snapshot.generation;
  await rotation.stopRecoverClear();
  assert.notEqual(rotation.read().snapshot.generation, original);
  assert.deepEqual(rotation.created, [1, 1]);
});

test("an unexpected KMS ID cannot advance readiness, publication, or the reservation", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  rotation.interceptOnce("ensure", async () => ({ kid: rotation.kidFor(99), state: "ENABLED" }));
  await rotation.expectStatus(scheduled, "operator");
  await rotation.expectStatus(scheduled, "operator");
  assert.deepEqual(rotation.read().snapshot, original);
  assert.equal(rotation.read().highest, 2);
  assert.deepEqual(rotation.calls, ["sign 1", "sign 1"]);
});

test("a changed public key for the same reserved ID cannot pass a readiness retry", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  let readinessCandidate;
  await rotation.expectStatus(scheduled, "retry", {
    check: candidate => {
      if (candidate.kid === rotation.kidFor(1)) return rotation.readiness(candidate);
      readinessCandidate = candidate;
      return rotation.readiness({ ...candidate, pub: original.keys[0].pub });
    },
  });
  const { pub } = rotation.key(2).pair.publicKey.export({ format: "jwk" });
  assert.deepEqual(readinessCandidate, { iss, kid: rotation.kidFor(2), pub });
  rotation.key(2).pair = rotation.key(1).pair;
  await rotation.expectStatus(scheduled, "operator");
  assert.deepEqual(rotation.read().snapshot, original);
  assert.deepEqual(rotation.created, [2]);
  assert.equal(rotation.calls.filter(call => call === "sign 2").length, 1);
});

test("generation polls are bounded and an hourly retry preserves the scheduled cutoff", async () => {
  const rotation = await initializedRotation(day87);
  rotation.createInState("PENDING_GENERATION");
  const at = rotation.read().snapshot.keys[0].end;
  let result = await rotation.execute(scheduled);
  let elapsedMs = 0;
  for (const delay of [1000, 2000, 4000]) {
    assert.equal(result.poll.delay, delay);
    elapsedMs += delay;
    rotation.time(day87 + elapsedMs / 1000);
    result = await rotation.resume(result.poll.ticket);
  }
  assert.equal(result.status, "retry");
  assert.equal(result.poll, undefined);
  assert.deepEqual(rotation.calls, ["ensure 2", "get 2", "get 2", "get 2", "sign 1"]);
  rotation.key(2).state = "ENABLED";
  rotation.time(day87 + 3600);
  await rotation.expectStatus(scheduled, "published");
  assert.equal(rotation.read().snapshot.keys[1].start, at);
  assert.deepEqual(rotation.created, [2]);
});

test("a delayed poll within its lease rounds the new start up at commit", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  rotation.createInState("PENDING_GENERATION");
  const cutoff = original.keys[0].end;
  rotation.time(cutoff - 121);
  const first = await rotation.execute(scheduled);
  assert.equal(first.poll.delay, 1000);
  rotation.time(cutoff - 119.999);
  rotation.key(2).state = "ENABLED";
  assert.equal((await rotation.resume(first.poll.ticket)).status, "published");
  const [old, next] = rotation.read().snapshot.keys;
  assert.deepEqual(old, original.keys[0]);
  assert.equal(next.start, cutoff + 1);
  assert.deepEqual(rotation.calls, ["ensure 2", "get 2", "publicKey 2", "sign 2", "sign 1"]);
});

test("an expired poll cannot resume even when the successor is ready", async () => {
  const rotation = await initializedRotation(day87);
  const original = rotation.read().snapshot;
  rotation.createInState("PENDING_GENERATION");
  const first = await rotation.execute(scheduled);
  rotation.time(day87 + 60);
  rotation.key(2).state = "ENABLED";
  assert.equal((await rotation.resume(first.poll.ticket)).status, "conflict");
  assert.deepEqual(rotation.read().snapshot, original);
  assert.deepEqual(rotation.calls, ["ensure 2"]);

  rotation.time(day87 + 3600);
  await rotation.expectStatus(scheduled, "published");
  assert.equal(rotation.read().snapshot.keys[1].start, original.keys[0].end);
  assert.deepEqual(rotation.created, [2]);
});

test("a stop invalidates a sleeping poll before the next KMS call", async () => {
  const rotation = await initializedRotation(day87);
  rotation.createInState("PENDING_GENERATION");
  const pending = await rotation.execute(scheduled);
  await rotation.expectStatus(stop, "stopped");
  rotation.time(day87 + pending.poll.delay / 1000);
  assert.equal((await rotation.resume(pending.poll.ticket)).status, "conflict");
  assert.deepEqual(rotation.calls, ["ensure 2"]);
  assert.equal(rotation.read().highest, 2);
  assert.ok(rotation.read().pendingDisable.some(item => item.version === 2));
});

test("stopped recovery polls the reserved ID and rejects replay after publication", async () => {
  const rotation = rotationFixture();
  await rotation.expectStatus(stop, "stopped");
  rotation.createInState("PENDING_GENERATION");
  const pending = await rotation.execute(rotation.recovery());
  assert.equal(rotation.read().highest, 1);
  const readyAt = epoch + pending.poll.delay / 1000;
  rotation.time(readyAt);
  rotation.key(1).state = "ENABLED";
  assert.equal((await rotation.resume(pending.poll.ticket)).status, "published");
  assert.equal((await rotation.resume(pending.poll.ticket)).status, "conflict");
  assert.deepEqual(rotation.calls, ["ensure 1", "get 1", "publicKey 1", "sign 1"]);
  assert.equal(rotation.read().snapshot.stop, true);
  assert.equal(rotation.read().snapshot.keys[0].start, readyAt);
});
