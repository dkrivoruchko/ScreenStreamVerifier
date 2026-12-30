import { test } from "node:test";
import assert from "node:assert/strict";
import { iss } from "../shared/android-client.mjs";
import { activeKey, trustFixture, nowMs, generation } from "./fixtures.mjs";
import { isKeyId, keyId, parseSnapshot } from "../../workers/shared/v1.ts";
import { parseCoreControls, SnapshotCache } from "../../workers/core/trust.ts";
import { checkGrantStatus } from "../../workers/core/admission.ts";

test("Core requires explicit local controls for a valid issuer", () => {
  const { controls } = trustFixture();
  assert.deepEqual(parseCoreControls(controls), controls);
  const bootstrap = { iss, stop: true, generation: null };
  assert.deepEqual(parseCoreControls(bootstrap), bootstrap);
  for (const patch of [{ generation: null }, { iss: iss + "/" }, { stop: 0 }, { minIssuerVersion: 0 },
    { stop: undefined }, { other: "x" }]) {
    assert.throws(() => parseCoreControls({ ...controls, ...patch }));
  }
});

test("key IDs require canonical UUIDs and positive safe decimal versions", () => {
  assert.equal(isKeyId(keyId(generation, Number.MAX_SAFE_INTEGER)), true);
  assert.throws(() => keyId(generation, Number.MAX_SAFE_INTEGER + 1));
  for (const id of ["7", generation + ".01", generation + ".9007199254740992",
    generation.replace("-4", "-1") + ".1", generation.replace("-8", "-c") + ".1",
    generation.replace("1111", "FFFF") + ".1", generation + ".1.1"]) {
    assert.equal(isKeyId(id), false);
  }
});

test("validate the entire snapshot, including non-adjacent window overlap and canonical keys", () => {
  const { state } = trustFixture();
  const maxWindowSeconds = 90 * 86400;
  const successor = { ...activeKey, version: 8, start: activeKey.end, end: activeKey.end + maxWindowSeconds };
  const valid = { ...state, keys: [activeKey, successor] };
  assert.deepEqual(parseSnapshot(valid, iss), valid);
  assert.equal(parseSnapshot({ ...state, keys: [], stop: true }, iss).stop, true);
  for (const patch of [
    { v: 2 }, { seq: 1.1 }, { seq: Number.MAX_SAFE_INTEGER + 1 }, { extra: "x" }, { iss: iss + ".other" },
    { stop: 1 }, { keys: [] }, { generation: null }, { generation: "legacy" },
    { keys: [successor, activeKey] }, { keys: [activeKey, { ...successor, version: 7 }] },
    { keys: [activeKey, successor, { ...activeKey, version: 9 }] },
    { keys: [0, 1, 2, 3].map(i => ({ ...activeKey, start: i, end: i + 1, version: i + 1 })) },
  ]) assert.throws(() => parseSnapshot({ ...state, ...patch }, iss));
  for (const patch of [
    { version: 0 }, { version: 7.1 }, { pub: activeKey.pub + "=" }, { pub: activeKey.pub.slice(0, -1) + "x" },
    { start: activeKey.end }, { end: activeKey.start + maxWindowSeconds + 1 }, { end: Infinity }, { jku: iss },
  ]) assert.throws(() => parseSnapshot({ ...state, keys: [{ ...activeKey, ...patch }] }, iss));
});

test("60 seconds run from the read start, even after a slow read and failed refresh", async () => {
  const ctx = trustFixture();
  const read = ctx.trust.read();
  ctx.nowMs += 7900;
  assert.equal((await read).seq, 9);
  ctx.nowMs = nowMs + 59_999;
  ctx.fetchSnapshot = async () => { throw new Error(); };
  assert.equal((await ctx.trust.read()).seq, 9);
  assert.equal(ctx.snapshotReads, 1);
  ctx.nowMs++;
  await assert.rejects(ctx.trust.read());
  assert.equal(ctx.snapshotReads, 2);
});

test("abandoned 8s reads can be replaced, and a late response cannot overwrite a stop", async () => {
  const ctx = trustFixture();
  const pending = Promise.withResolvers();
  ctx.fetchSnapshot = () => pending.promise;
  const abandonedRead = ctx.trust.read();
  ctx.nowMs += 8000;
  ctx.fetchSnapshot = async () => ({ ...ctx.state, seq: 10, stop: true });
  await assert.rejects(ctx.trust.read(), { stage: "stopped" });
  pending.resolve({ ...ctx.state, seq: 11 });
  await assert.rejects(abandonedRead);
  await assert.rejects(ctx.trust.read(), { stage: "stopped" });
  assert.equal(ctx.snapshotReads, 2);
});

test("reject rollback and same-sequence substitution, preserve pinned generation and stops", async () => {
  const ctx = trustFixture();
  assert.equal((await ctx.trust.read()).generation, generation);
  for (const patch of [{ seq: 8 }, { seq: 9, keys: [{ ...activeKey, version: 8 }] },
    { seq: 10, generation: crypto.randomUUID() }]) {
    ctx.nowMs += 60_000;
    ctx.fetchSnapshot = async () => ({ ...ctx.state, ...patch });
    const reads = ctx.snapshotReads;
    await assert.rejects(ctx.trust.read());
    assert.equal(ctx.snapshotReads, reads + 1);
  }
  ctx.nowMs += 1000;
  ctx.fetchSnapshot = async () => ({ ...ctx.state, seq: 12 });
  assert.equal((await ctx.trust.read()).seq, 12);
  ctx.nowMs += 60_000;
  ctx.fetchSnapshot = async () => ({ ...ctx.state, seq: 13, stop: true });
  await assert.rejects(ctx.trust.read(), { stage: "stopped" });
  ctx.nowMs += 59_999;
  ctx.fetchSnapshot = async () => ({ ...ctx.state, seq: 14 });
  await assert.rejects(ctx.trust.read(), { stage: "stopped" });
  ctx.controls.stop = true;
  ctx.nowMs++;
  await assert.rejects(ctx.trust.read(), { stage: "stopped" });
  assert.equal(ctx.snapshotReads, 6);
});

test("one reader cannot change the cached key or another reader's generation", async () => {
  const cache = new SnapshotCache();
  const owner = trustFixture(cache);
  const other = trustFixture(cache);
  const original = await owner.trust.read();
  owner.state.keys[0].version = 20;
  owner.state.generation = crypto.randomUUID();
  // A reader may receive a defensive copy or a read-only object.
  Reflect.set(original, "generation", crypto.randomUUID());
  Reflect.set(original.keys[0], "version", 20);
  Reflect.deleteProperty(original.keys, 0);
  other.controls.generation = crypto.randomUUID();
  const grant = { iss, kid: generation + ".7" };
  assert.deepEqual(await checkGrantStatus(grant, other.trust), { code: "unavailable" });
  assert.deepEqual(await checkGrantStatus(grant, owner.trust), { code: "active" });
  assert.deepEqual((await owner.trust.read()).keys, [activeKey]);
  assert.equal(owner.snapshotReads, 1);
  assert.equal(other.snapshotReads, 0);
});

test("a fresh cache rejects a snapshot from an earlier generation even at a higher sequence", async () => {
  const ctx = trustFixture();
  ctx.state.generation = crypto.randomUUID();
  ctx.state.seq = Number.MAX_SAFE_INTEGER;
  assert.equal((await checkGrantStatus({ iss, kid: generation + ".7" }, ctx.trust)).code, "unavailable");
  ctx.nowMs += 250;
  ctx.state.generation = generation;
  ctx.state.seq = 1;
  assert.equal((await checkGrantStatus({ iss, kid: generation + ".7" }, ctx.trust)).code, "active");
});

test("unknown versions share a cold read and never refresh a fresh snapshot", async () => {
  const ctx = trustFixture();
  const check = version => checkGrantStatus({ iss, kid: keyId(generation, version) }, ctx.trust);
  for (const elapsedMs of [0, 1000, 59_999]) {
    ctx.nowMs = nowMs + elapsedMs;
    const results = await Promise.all(Array.from({ length: 64 }, (_, i) => check(99 + i)));
    assert.ok(results.every(r => r.code === "unavailable"));
    assert.equal(ctx.snapshotReads, 1);
  }
  ctx.state.seq++;
  ctx.state.keys[0].version = 99;
  assert.deepEqual(await check(99), { code: "unavailable" });
  ctx.nowMs++;
  assert.deepEqual(await check(99), { code: "active" });
  assert.deepEqual(await check(100), { code: "unavailable" });
  assert.equal(ctx.snapshotReads, 2);
});

test("a fast snapshot failure pauses required reads without trusting expired keys", async () => {
  const ctx = trustFixture();
  const check = () => checkGrantStatus({ iss, kid: generation + ".7" }, ctx.trust);
  assert.equal((await check()).code, "active");
  ctx.nowMs += 60_000;
  const fetchSnapshot = ctx.fetchSnapshot;
  ctx.fetchSnapshot = async () => { throw new Error(); };
  assert.equal((await check()).code, "unavailable");
  ctx.fetchSnapshot = fetchSnapshot;
  ctx.nowMs += 249;
  assert.equal((await check()).code, "unavailable");
  assert.equal(ctx.snapshotReads, 2);
  ctx.nowMs++;
  assert.equal((await check()).code, "active");
  assert.equal(ctx.snapshotReads, 3);
});

test("a stalled refresh times out, even if its owner is still alive", async t => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: nowMs });
  const ctx = trustFixture();
  ctx.trust.now = Date.now;
  const fetchSnapshot = ctx.fetchSnapshot;
  ctx.fetchSnapshot = () => new Promise(() => {});
  const stalled = ctx.trust.read();
  t.mock.timers.tick(8000);
  await assert.rejects(stalled, { stage: "snapshot", kind: "timeout" });
  await Promise.all(ctx.retainedPromises);
  ctx.fetchSnapshot = fetchSnapshot;
  t.mock.timers.tick(250);
  assert.equal((await ctx.trust.read()).seq, 9);
});

function startSharedRead() {
  const cache = new SnapshotCache();
  const owner = trustFixture(cache);
  const joiner = trustFixture(cache);
  const rpc = Promise.withResolvers();
  owner.fetchSnapshot = () => rpc.promise;
  return { owner, joiner, rpc, first: owner.trust.read() };
}

test("a local stop set during the snapshot RPC overrides the response", async () => {
  const ctx = trustFixture();
  const read = ctx.trust.read();
  ctx.controls.stop = true;
  await assert.rejects(read, { stage: "stopped" });
});

test("a joiner cannot publish a refresh rejected by its owner at the deadline", async () => {
  const { owner, joiner, rpc, first } = startSharedRead();
  const second = joiner.trust.read();
  // The two request contexts can observe different times when the RPC settles.
  owner.nowMs += 8000;
  joiner.nowMs += 7999;
  rpc.resolve(owner.state);
  await assert.rejects(first);
  await assert.rejects(second);
  joiner.nowMs = owner.nowMs + 250;
  await joiner.trust.read();
  assert.equal(joiner.snapshotReads, 1);
});

test("a joiner's timeout cannot clear the owner's pending read", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { owner, joiner, rpc, first } = startSharedRead();
  joiner.nowMs += 7999;
  const second = joiner.trust.read();
  t.mock.timers.tick(1);
  await assert.rejects(second, { stage: "snapshot", kind: "timeout" });
  const third = joiner.trust.read();
  rpc.resolve(owner.state);
  await Promise.all([...owner.retainedPromises, ...joiner.retainedPromises]);
  assert.deepEqual(await first, await third);
  assert.equal((await joiner.trust.read()).seq, 9);
  assert.equal(joiner.snapshotReads, 0);
  assert.equal(owner.snapshotReads, 1);
});
