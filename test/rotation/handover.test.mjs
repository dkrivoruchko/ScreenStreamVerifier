import assert from "node:assert/strict";
import { test } from "node:test";
import { day87, daySeconds, epoch, initializedRotation, scheduled, signingWindow } from "./fixtures.mjs";

test("day 87 prepares the day 90 successor and an early switch reuses it", async () => {
  const rotation = await initializedRotation();
  const cutoff = epoch + signingWindow;
  await rotation.expectRejected(rotation.manual(cutoff + 1));
  await rotation.expectRejected(rotation.manual(epoch + 600));
  assert.equal(rotation.read().highest, 1);
  rotation.time(day87 - 1);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls.splice(0), ["sign 1"]);
  rotation.time(day87);
  await rotation.expectStatus(scheduled, "published");
  assert.deepEqual(rotation.read().snapshot.keys.map(key => [key.version, key.start, key.end]),
    [[1, epoch, cutoff], [2, cutoff, cutoff + signingWindow]]);

  const at = day87 + 120;
  await rotation.expectRejected(rotation.manual(at - 1));
  await rotation.expectRejected(rotation.manual(at, "01"));
  await rotation.expectStatus(rotation.manual(at), "published");
  assert.deepEqual(rotation.read().snapshot.keys.map(key => [key.version, key.start, key.end]),
    [[1, epoch, at], [2, at, at + signingWindow]]);
  assert.deepEqual(rotation.calls, ["ensure 2", "publicKey 2", "sign 2", "sign 1", "sign 2"]);
});

test("an earlier switch invalidates queued commands even when both key IDs still match", async () => {
  const rotation = await initializedRotation(day87);
  await rotation.expectStatus(scheduled, "published");
  const queued = rotation.manual(day87 + 120);
  await rotation.expectStatus(rotation.manual(day87 + 600), "published");
  const updated = rotation.read();
  const before = rotation.calls.length;
  await rotation.expectStatus(queued, "conflict");
  await rotation.expectStatus({ ...queued, seq: undefined }, "conflict");
  assert.equal(rotation.calls.length, before);
  assert.deepEqual(rotation.read(), updated);
  await rotation.expectStatus(rotation.manual(queued.at), "published");
});

test("hourly checks detect a failing active key before and during successor monitoring", async () => {
  const rotation = await initializedRotation(day87);
  rotation.key(1).state = "DISABLED";
  await rotation.expectStatus(scheduled, "operator");
  const published = rotation.read().snapshot;
  assert.deepEqual(published.keys.map(key => key.version), [1, 2]);
  assert.deepEqual(rotation.calls.splice(0), ["ensure 2", "publicKey 2", "sign 2", "sign 1"]);

  const cutoff = published.keys[1].start;
  for (const beforeCutoff of [2 * daySeconds, daySeconds, 3600]) {
    rotation.time(cutoff - beforeCutoff);
    await rotation.expectStatus(scheduled, "operator");
    assert.deepEqual(rotation.calls.splice(0), beforeCutoff > daySeconds ? ["sign 1"] : ["sign 1", "sign 2"]);
    assert.deepEqual(rotation.read().snapshot, published);
  }
  rotation.time(cutoff);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls, ["get 1", "sign 2"]);
});

test("an unavailable published successor raises an operator outcome and prevents an early switch", async () => {
  const rotation = await initializedRotation();
  rotation.time(day87);
  await rotation.expectStatus(scheduled, "published");
  const original = rotation.read().snapshot;
  const cutoff = original.keys[0].end;
  rotation.key(2).state = "DISABLED";
  rotation.calls.length = 0;

  rotation.time(cutoff - daySeconds - 1);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls.splice(0), ["sign 1"]);
  rotation.time(cutoff - daySeconds);
  await rotation.expectStatus(scheduled, "operator");
  await rotation.expectStatus(rotation.manual(cutoff - daySeconds + 120), "operator");
  assert.deepEqual(rotation.read().snapshot, original);
  assert.deepEqual(rotation.calls, ["sign 1", "sign 2", "sign 2"]);
  assert.equal(rotation.key(1).state, "ENABLED");

  rotation.time(cutoff);
  await rotation.expectStatus(scheduled, "operator");
  assert.equal(rotation.key(1).state, "DISABLED");
  assert.equal(rotation.calls.at(-1), "sign 2");
  assert.deepEqual(rotation.read().snapshot, original);
});

test("hourly checks detect a signing failure even after a successful check", async () => {
  const rotation = await initializedRotation();
  const original = rotation.read().snapshot;
  await rotation.expectStatus(scheduled, "idle");
  rotation.time(epoch + 3600);
  await rotation.expectStatus(scheduled, "operator", { check: async () => { throw new Error("unavailable"); } });
  rotation.time(epoch + 7200);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls, ["sign 1", "sign 1"]);
  assert.deepEqual(rotation.read().snapshot, original);
});

test("retirement retries at cutoff and verification keeps the key for another 3660 seconds", async () => {
  const rotation = await initializedRotation(day87);
  await rotation.expectStatus(scheduled, "published");
  const at = day87 + 120;
  await rotation.expectStatus(rotation.manual(at), "published");
  rotation.calls.length = 0;
  rotation.time(at - 1);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls.splice(0), ["sign 1", "sign 2"]);
  rotation.time(at);
  const oldKey = rotation.key(1);
  rotation.keys.delete(rotation.kidFor(1));
  await rotation.expectStatus(scheduled, "retry");
  assert.deepEqual(rotation.calls.splice(0), ["get 1", "sign 2"]);
  rotation.keys.set(rotation.kidFor(1), oldKey);
  rotation.disableFailures.add(rotation.kidFor(1));
  await rotation.expectStatus(scheduled, "retry");
  assert.deepEqual(rotation.calls.splice(0), ["get 1", "disable 1", "get 1", "sign 2"]);
  assert.equal(rotation.key(1).state, "ENABLED");
  rotation.disableFailures.delete(rotation.kidFor(1));
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.calls, ["get 1", "disable 1", "get 1", "sign 2"]);
  assert.equal(rotation.key(1).state, "DISABLED");
  assert.equal(rotation.key(2).state, "ENABLED");

  const beforePrune = rotation.read().snapshot;
  assert.deepEqual(beforePrune.keys.map(key => key.version), [1, 2]);
  rotation.time(at + 3659);
  await rotation.expectStatus(scheduled, "idle");
  assert.deepEqual(rotation.read().snapshot, beforePrune);
  rotation.time(at + 3660);
  await rotation.expectStatus(scheduled, "idle");
  const { snapshot } = rotation.read();
  assert.ok(snapshot.seq > beforePrune.seq);
  assert.deepEqual(snapshot.keys, [beforePrune.keys[1]]);
  assert.equal(snapshot.generation, beforePrune.generation);
});

test("an in-flight scheduled readiness check leaves cutoff retirement free to run", async () => {
  const rotation = await initializedRotation(day87);
  await rotation.expectStatus(scheduled, "published");
  const at = day87 + 120;
  await rotation.expectStatus(rotation.manual(at), "published");
  rotation.time(at - 1);
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  const pending = rotation.execute(scheduled, {
    check: async candidate => {
      if (candidate.kid === rotation.kidFor(1)) return rotation.readiness(candidate);
      started.resolve(candidate.kid);
      await release.promise;
      return rotation.readiness(candidate);
    },
  });
  try {
    assert.equal(await started.promise, rotation.kidFor(2));
    rotation.time(at);
    await rotation.expectStatus(scheduled, "idle");
    assert.equal(rotation.key(1).state, "DISABLED");
  } finally {
    release.resolve();
  }
  assert.equal((await pending).status, "idle");
});

test("late routine readiness publishes immediately with 120 seconds of lead from commit", async () => {
  const rotation = await initializedRotation();
  const old = rotation.read().snapshot.keys[0];
  rotation.time(old.end - 120);
  await rotation.expectStatus(scheduled, "published", {
    check: candidate => {
      rotation.time(old.end - 119);
      return rotation.readiness(candidate);
    },
  });
  const [previous, successor] = rotation.read().snapshot.keys;
  assert.deepEqual(previous, old);
  assert.equal(successor.start, old.end + 1);
  assert.deepEqual(rotation.calls, ["ensure 2", "publicKey 2", "sign 2", "sign 1"]);
});

test("a manual switch still needs 120 seconds of lead after readiness", async () => {
  const rotation = await initializedRotation(day87);
  await rotation.expectStatus(scheduled, "published");
  const original = rotation.read().snapshot;
  await rotation.expectStatus(rotation.manual(day87 + 120), "retry", {
    check: candidate => {
      rotation.time(day87 + 1);
      return rotation.readiness(candidate);
    },
  });
  assert.deepEqual(rotation.read().snapshot, original);
  await rotation.expectStatus(rotation.manual(day87 + 121), "published");
  assert.equal(rotation.read().snapshot.keys[0].end, day87 + 121);
  assert.deepEqual(rotation.created, [2]);
});

test("a switch cannot create another key after the successor starts", async () => {
  const rotation = await initializedRotation(day87);
  await rotation.expectStatus(scheduled, "published");
  const at = day87 + 120;
  await rotation.expectStatus(rotation.manual(at), "published");
  rotation.time(at);
  await rotation.expectRejected(rotation.manual(at + 120, "2"));
  await rotation.expectRejected(rotation.manual(at + 120, "1"));
  assert.deepEqual(rotation.created, [2]);
});

test("a missed handover leaves a gap and later publishes the same named successor", async () => {
  const rotation = await initializedRotation();
  const old = rotation.read().snapshot.keys[0];
  rotation.time(old.end);
  await rotation.expectStatus(scheduled, "retry", { check: async () => "fail" });
  assert.equal(rotation.key(1).state, "DISABLED");
  assert.deepEqual(rotation.read().snapshot.keys, [old]);

  rotation.time(old.end + 3600);
  await rotation.expectStatus(scheduled, "published");
  const [retired, successor] = rotation.read().snapshot.keys;
  assert.deepEqual(retired, old);
  assert.ok(successor.start >= old.end + 3600 + 120);
  assert.equal(successor.end - successor.start, signingWindow);
  assert.deepEqual(rotation.created, [2]);
});

test("a late publication leaves no room for an earlier switch", async () => {
  const rotation = await initializedRotation();
  const old = rotation.read().snapshot.keys[0];
  rotation.time(old.end);
  await rotation.expectStatus(scheduled, "published");
  const successor = rotation.read().snapshot.keys[1];
  assert.equal(successor.start, old.end + 120);
  rotation.calls.length = 0;
  await rotation.expectRejected(rotation.manual(old.end + 119));
  await rotation.expectRejected(rotation.manual(successor.start + 1));
  await rotation.expectStatus(rotation.manual(successor.start), "idle");
  assert.deepEqual(rotation.read().snapshot.keys, [old, successor]);
  assert.equal(rotation.key(1).state, "DISABLED");
  assert.deepEqual(rotation.calls, []);
});

test("a readiness check preserves a retirement retry and the latest cutoff takes priority", async () => {
  const rotation = await initializedRotation(day87);
  await rotation.expectStatus(scheduled, "published");
  const blocked = rotation.kidFor(1);
  await rotation.stopRecoverClear();
  rotation.disableFailures.add(blocked);
  const prepare = day87 + 87 * daySeconds;
  rotation.time(prepare);
  await rotation.expectStatus(scheduled, "published");
  await rotation.expectStatus(rotation.manual(prepare + 120), "published");
  rotation.time(prepare + 119);
  await rotation.expectStatus(scheduled, "idle");
  assert.equal(rotation.calls.at(-1), "sign 2");
  await rotation.expectStatus(scheduled, "retry");
  assert.equal(rotation.calls.at(-1), "sign 2");
  rotation.time(prepare + 120);
  await rotation.execute(scheduled);
  assert.equal(rotation.key(1).state, "DISABLED");
  assert.equal(rotation.key(2).state, "ENABLED");
  assert.deepEqual(new Set(rotation.read().pendingDisable.map(item => rotation.kidFor(item.version, item.generation))),
    new Set([blocked, rotation.kidFor(2)]));
  assert.deepEqual(rotation.calls.filter(call => call.startsWith("disable ")), ["disable 1", "disable 2", "disable 1", "disable 1"]);
});
