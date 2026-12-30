import assert from "node:assert/strict";
import { test } from "node:test";
import { bindings } from "cf/config";
import { createAndroidClient, iss } from "../shared/android-client.mjs";
import { assertLogging } from "../shared/logging.mjs";
import { checkServiceAdmission } from "./admission-service.mjs";
import { createFakeGoogle, keyRing } from "./fake-google.mjs";
import {
  rpcData, startServer, workerConfigs, captureIssueRequests, provisionedWorkers, unconfiguredWorkers,
  probes, probeEnv, evictRotation, runWorkflow, postIssueRequest,
} from "./test-server.mjs";

const [api, core, rotation] = workerConfigs;

async function assertErrorResponse(response, status, code) {
  assert.equal(response.status, status);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await response.json(), { v: 1, code });
}

test("local builds disable URLs and logs, isolate authority and start stopped", () => {
  for (const config of workerConfigs) {
    assert.equal(config.workersDev, false);
    assert.equal(config.previewUrls, false);
    assert.deepEqual(config.domains, []);
    assert.deepEqual(config.triggers, []);
    assertLogging(config, false);
  }
  assert.deepEqual(Object.keys(api.env).sort(), ["ISSUE", "ISSUER", "LOG_EVENTS", "RATE_LIMIT"]);
  assert.deepEqual(api.env.ISSUE, { type: "worker", worker: core.name, exportName: "Issue" });
  assert.equal(api.env.RATE_LIMIT.type, "rate-limit");
  assert.deepEqual(Object.keys(core.env).sort(), ["CORE_CONTROLS", "LOG_EVENTS", "POLICY", "SNAPSHOT"]);
  assert.equal(core.env.CORE_CONTROLS.value.stop, true);
  assert.deepEqual(Object.keys(rotation.env).sort(), ["ISSUER", "LOG_EVENTS", "READINESS", "STATE"]);
  assert.equal(rotation.exports.RotationState.storage, "sqlite");
  assert.equal(rotation.exports.RotationWorkflow.schedules, "0 * * * *");
  assert.ok(core.compatibilityFlags.includes("webcrypto_modern_algorithms"));
});

test("unprovisioned named RPCs fail closed and private Workers have no HTTP entrypoint", async t => {
  const server = await startServer(t, unconfiguredWorkers);
  await assertErrorResponse(await postIssueRequest(server, "{}"), 503, "unavailable");
  for (const name of [core.name, rotation.name]) {
    const response = await server.getWorker(name).fetch("/", { method: "POST" });
    assert.equal(response.status, 500);
    assert.match(await response.text(), /does not export a fetch/);
  }
  const { ISSUE } = await server.getWorker(api.name).getEnv();
  const { READINESS } = await server.getWorker(rotation.name).getEnv();
  const { SNAPSHOT } = await server.getWorker(core.name).getEnv();
  const { ADMISSION } = await probeEnv(server);
  const kid = crypto.randomUUID() + ".1";
  assert.equal((await ISSUE.issue(new Uint8Array())).code, "unavailable");
  assert.equal((await ADMISSION.verify({})).code, "unavailable");
  assert.equal((await ADMISSION.status({ iss, kid })).code, "unavailable");
  assert.equal(await READINESS.readiness({ iss, kid, pub: Buffer.alloc(1312).toString("base64url") }), "fail");
  await assert.rejects(async () => SNAPSHOT.snapshot(), /No issuer snapshot available/);
  for (const [binding, forbidden] of [
    [ISSUE, ["verify", "status", "readiness"]],
    [ADMISSION, ["issue", "reportApiFailure", "readiness"]],
    [READINESS, ["issue", "reportApiFailure", "verify", "status"]],
  ]) {
    for (const method of forbidden) {
      await assert.rejects(async () => binding[method](method === "issue" ? new Uint8Array() : {}), new RegExp(method));
    }
  }
  assert.equal(await (await probes(server).getExport()).crypto(), true);
});

test("workerd forwards the original bounded bytes to the named issue binding only", async t => {
  const calls = [];
  const server = await startServer(t, captureIssueRequests(), async request => {
    calls.push([request.url, new Uint8Array(await request.arrayBuffer())]);
    return Response.json({ code: "bad_request" });
  });
  const tls13 = { tlsVersion: "TLSv1.3", tlsCipher: "AEAD-AES128-GCM-SHA256" };
  for (const [tlsClientKeyExchangeGroup, status] of [
    [undefined, 503], ["", 503], ["UNK", 503], [null, 403], ["NONE", 403], ["P-384-other", 403],
  ]) {
    const response = await server.fetch(iss + "/v1/verifier", {
      cf: { ...tls13, tlsClientKeyExchangeGroup },
      headers: { "Content-Type": "application/json", "tlsClientKeyExchangeGroup": "X25519" },
      method: "POST", body: "{}",
    });
    await assertErrorResponse(response, status, status === 503 ? "unavailable" : "denied");
  }
  const head = await server.fetch(iss + "/v1/verifier", {
    cf: { ...tls13, tlsClientKeyExchangeGroup: "X25519" }, method: "HEAD",
  });
  assert.equal(head.status, 405);
  assert.equal(head.headers.get("Allow"), "POST");
  assert.equal(head.headers.get("Cache-Control"), "no-store");
  assert.equal(await head.text(), "");
  for (const path of ["/issue", "/reportApiFailure", "/verify", "/status", "/readiness", "/snapshot", "/stop"]) {
    await assertErrorResponse(await postIssueRequest(server, "{}", path), 404, "not_found");
  }
  await assertErrorResponse(await postIssueRequest(server, "{}", "/v1/verifier?"), 400, "bad_request");
  await assertErrorResponse(await postIssueRequest(server, new Uint8Array(32769)), 413, "too_large");
  assert.equal(calls.length, 0);

  const bytes = new Uint8Array(32768).fill(0xff);
  bytes.set(new TextEncoder().encode('{"key":1,"key":2}'));
  const response = await server.fetch(iss + "/v1/verifier", {
    cf: { ...tls13, tlsClientKeyExchangeGroup: "P-384" },
    headers: { "Content-Type": "application/json" }, method: "POST", body: bytes,
  });
  await assertErrorResponse(response, 400, "bad_request");
  assert.deepEqual(calls, [["https://capture.invalid/", bytes]]);
});

test("the real local rate binding throttles before another private call", async t => {
  const RATE_LIMIT = bindings.rateLimit({ namespace: "1", simple: { limit: 1, period: 60 } });
  let calls = 0;
  const server = await startServer(t, captureIssueRequests({ RATE_LIMIT }), () => {
    calls++;
    return Response.json({ code: "denied" });
  });
  await assertErrorResponse(await postIssueRequest(server, "{}"), 403, "denied");
  // A fixed window can roll over between two requests.
  let response = await postIssueRequest(server, "{}");
  let accepted = 1;
  if (response.status === 403) {
    await assertErrorResponse(response, 403, "denied");
    accepted++;
    response = await postIssueRequest(server, "{}");
  }
  await assertErrorResponse(response, 429, "throttled");
  assert.equal(calls, accepted);
});

const recoveryCalls = ["key-1", "create-1", "get-1", "publicKey", "readiness"];
const disableFirstKeyCalls = ["get-1", "key-1", "disable-1", "get-1"];

async function recoverIssuer(server, seq) {
  const { SNAPSHOT } = await probeEnv(server);
  const { generation } = await SNAPSHOT.snapshot();
  return runWorkflow(server, { kind: "recover", iss, generation, seq, localStop: true, reconciled: true, keyRing });
}

async function initializeIssuer(server, upstream, options = {}) {
  const { SNAPSHOT } = await server.getWorker(core.name).getEnv();

  const stop = await runWorkflow(server, { kind: "stop", iss });
  assert.equal(stop.status, "stopped");
  assert.equal((await SNAPSHOT.snapshot()).stop, true);
  const recover = await recoverIssuer(server, stop.seq);
  assert.equal(recover.status, "published");
  assert.equal(recover.seq, 2);
  assert.deepEqual(upstream.calls, recoveryCalls);
  const ready = await SNAPSHOT.snapshot();
  assert.equal(ready.stop, true);
  assert.equal(ready.keys[0].pub, upstream.pub);
  assert.deepEqual(upstream.kids, [ready.generation + ".1"]);
  await evictRotation(server);
  const restored = await SNAPSHOT.snapshot();
  assert.equal(restored.seq, recover.seq);
  assert.equal(restored.stop, true);

  await assertErrorResponse(await postIssueRequest(server, "{}"), 503, "unavailable");
  const { generation, seq } = rpcData(restored);
  await server.update(provisionedWorkers(false, { ...options, generation }));
  const clear = await runWorkflow(server, { kind: "clear", iss, seq, coreRunning: true, generation, keyRing });
  assert.equal(clear.status, "published");
  assert.equal(clear.seq, seq + 1);
  const { SNAPSHOT: current } = await probeEnv(server);
  assert.equal((await current.snapshot()).stop, false);
  assert.deepEqual(upstream.calls, recoveryCalls);
}

async function startActiveIssuer(t, upstream, { respond = upstream.fetch, ...options } = {}) {
  const server = await startServer(t, provisionedWorkers(true), respond);
  await initializeIssuer(server, upstream, options);
  return server;
}

async function issueCredential(server, upstream, android) {
  upstream.registerPlayEvidence(android);
  const response = await postIssueRequest(server, android.body);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const result = await response.json();
  assert.deepEqual(Object.keys(result).sort(), ["code", "credential", "expiresIn", "v"]);
  assert.equal(result.code, "issued");
  assert.equal(result.v, 1);
  const { iat, exp } = JSON.parse(Buffer.from(result.credential.split(".")[1], "base64url"));
  assert.equal(result.expiresIn, exp - iat);
  assert.ok(result.expiresIn > 0 && result.expiresIn <= 3600);
  return result.credential;
}

async function issueAndAdmit(server, upstream) {
  const android = createAndroidClient("ES256");
  const credential = await issueCredential(server, upstream, android);
  const { ADMISSION } = await probeEnv(server);
  const facts = await ADMISSION.verify(android.present(credential));
  assert.equal(facts.code, "ok");
  const grant = { iss, kid: facts.kid };
  assert.equal((await ADMISSION.status(grant)).code, "active");
  return { grant, present: () => android.present(credential) };
}

test("rolling back an invalid Android policy restores issuance without revoking existing grants", async t => {
  const upstream = createFakeGoogle();
  const server = await startActiveIssuer(t, upstream);
  const { grant, present } = await issueAndAdmit(server, upstream);

  const generation = grant.kid.split(".")[0];
  await server.update(provisionedWorkers(false, { generation, issuerPolicy: {} }));
  const { ADMISSION: admission } = await probeEnv(server);
  // Miniflare's Node RPC proxy would block the host handling the fake KMS request.
  async function readiness(candidate) {
    const response = await probes(server).fetch("/readiness", { method: "POST", body: JSON.stringify(candidate) });
    return response.json();
  }
  assert.equal((await admission.verify(present())).code, "ok");
  assert.equal((await admission.status(grant)).code, "active");
  await assertErrorResponse(await postIssueRequest(server, createAndroidClient("ES256").body), 503, "unavailable");
  const candidate = { kid: grant.kid, pub: upstream.pub };
  assert.equal(await readiness(candidate), "fail");
  assert.equal(await readiness({ ...candidate, iss: "https://other.example.test" }), "fail");
  assert.deepEqual(upstream.calls, [...recoveryCalls, "play", "sign"]);
  assert.equal(await readiness({ ...candidate, iss }), "pass");
  assert.deepEqual(upstream.calls, [...recoveryCalls, "play", "sign", "readiness"]);

  await server.update(provisionedWorkers(false, { generation }));
  const { ADMISSION: restored } = await probeEnv(server);
  assert.equal((await restored.status(grant)).code, "active");
  const fresh = await issueAndAdmit(server, upstream);
  assert.equal(fresh.grant.kid, grant.kid);
});

test("Rotation can bootstrap without Play and rejects a stop with a missing or mismatched issuer", async t => {
  const upstream = createFakeGoogle();
  const options = provisionedWorkers(true);
  delete options.workers[1].miniflareConfig.env.GOOGLE_PLAY;
  const server = await startServer(t, options, upstream.fetch);
  await initializeIssuer(server, upstream);
  const { SNAPSHOT } = await probeEnv(server);
  const original = rpcData(await SNAPSHOT.snapshot());
  for (const command of [{ kind: "stop" }, { kind: "stop", iss: "https://other.example.test" }]) {
    await runWorkflow(server, command, { expectError: true });
    assert.deepEqual(rpcData(await SNAPSHOT.snapshot()), original);
  }
  assert.deepEqual(upstream.calls, recoveryCalls);
});

test("emergency recovery resumes issuance with a new key and revokes the old token and grant", async t => {
  const upstream = createFakeGoogle();
  const server = await startActiveIssuer(t, upstream);
  const previous = await issueAndAdmit(server, upstream);
  await assertErrorResponse(await postIssueRequest(server, "{}"), 400, "bad_request");

  const { status, seq: stopSeq } = await runWorkflow(server, { kind: "stop", iss });
  assert.equal(status, "stopped");
  const priorGeneration = previous.grant.kid.split(".")[0];
  await server.update(provisionedWorkers(true, { generation: priorGeneration }));
  await assertErrorResponse(await postIssueRequest(server, "{}"), 503, "unavailable");
  const { status: recoveryStatus, seq } = await recoverIssuer(server, stopSeq);
  assert.equal(recoveryStatus, "published");
  const { SNAPSHOT } = await probeEnv(server);
  const { stop: stillStopped, generation } = await SNAPSHOT.snapshot();
  assert.equal(stillStopped, true);
  assert.notEqual(generation, priorGeneration);
  await server.update(provisionedWorkers(false, { generation }));
  await assertErrorResponse(await postIssueRequest(server, "{}"), 503, "unavailable");
  const clear = await runWorkflow(server, { kind: "clear", iss, seq, coreRunning: true, generation, keyRing });
  assert.equal(clear.status, "published");

  // An old Core must not accept a fresh snapshot from a different generation.
  await server.update(provisionedWorkers(false, { generation: priorGeneration }));
  const { ADMISSION: mismatched } = await probeEnv(server);
  assert.equal((await mismatched.status(previous.grant)).code, "unavailable");
  await server.update(provisionedWorkers(false, { generation }));
  await assertErrorResponse(await postIssueRequest(server, "{}"), 400, "bad_request");
  const { ADMISSION: resumed } = await probeEnv(server);
  assert.equal((await resumed.verify(previous.present())).code, "revoked");
  assert.equal((await resumed.status(previous.grant)).code, "revoked");
  const fresh = await issueAndAdmit(server, upstream);
  assert.equal(previous.grant.kid, priorGeneration + ".1");
  assert.equal(fresh.grant.kid, generation + ".1");
  await runWorkflow(server, { kind: "scheduled", iss });
  assert.deepEqual(upstream.disabled, [previous.grant.kid]);
});

test("an interrupted recovery keeps the generation and reservation across eviction", async t => {
  const upstream = createFakeGoogle("native", { loseCreateResponse: 1 });
  const server = await startServer(t, provisionedWorkers(true), upstream.fetch);
  const stop = await runWorkflow(server, { kind: "stop", iss });
  const pending = await recoverIssuer(server, stop.seq);
  assert.equal(pending.status, "retry");
  const { ledger } = await runWorkflow(server, { kind: "inspect" });
  const { generation, seq } = ledger.snapshot;
  assert.equal(ledger.operation.version, 1);
  assert.equal(ledger.snapshot.keys.length, 0);
  await evictRotation(server);
  assert.equal((await recoverIssuer(server, seq)).status, "published");
  const { SNAPSHOT } = await probeEnv(server);
  assert.equal((await SNAPSHOT.snapshot()).generation, generation);
  assert.deepEqual(upstream.kids, [generation + ".1"]);
  assert.deepEqual(upstream.calls, ["key-1", "create-1", "key-1", "get-1", "publicKey", "readiness"]);
});

test("stop archives unreadable records and replaces lost state even with a surviving receipt", async t => {
  const upstream = createFakeGoogle();
  const server = await startServer(t, provisionedWorkers(true, { timed: true }), upstream.fetch);
  const stop = { kind: "workflow-redelivery", instanceId: crypto.randomUUID(), timestamp: Date.now(),
    command: { kind: "stop", iss } };
  const fixture = (action, text) => runWorkflow(server, { kind: "journal-fixture", action, text });
  const { SNAPSHOT } = await probeEnv(server);
  await runWorkflow(server, stop);
  const generations = new Set([(await SNAPSHOT.snapshot()).generation]);
  const invalid = ["{", JSON.stringify({ schema: 2 })];
  for (const text of [...invalid, undefined]) {
    await fixture(text ? "replace" : "drop", text);
    await evictRotation(server);
    await assert.rejects(async () => SNAPSHOT.snapshot());
    assert.equal((await runWorkflow(server, stop)).status, "stopped");
    const snapshot = await SNAPSHOT.snapshot();
    assert.equal(snapshot.stop, true);
    assert.equal(snapshot.seq, 1);
    assert.ok(!generations.has(snapshot.generation));
    generations.add(snapshot.generation);
  }
  assert.deepEqual(rpcData(await fixture("archive")), invalid.map(journal => ({ journal })));
  assert.deepEqual(upstream.calls, []);
  assert.equal((await recoverIssuer(server, 1)).status, "published");
});

test("stale commands conflict, invalid commands fail once and a lost clear reply retries after commit",
  { timeout: 15000 }, async t => {
    const upstream = createFakeGoogle();
    const server = await startServer(t, provisionedWorkers(true, { timed: true }), upstream.fetch);
    const fixture = action => runWorkflow(server, { kind: "journal-fixture", action });
    const run = (command, expectError = false) => runWorkflow(server, command, { skipRetryDelays: true, expectError });
    const stop = await runWorkflow(server, { kind: "stop", iss });
    assert.equal((await recoverIssuer(server, stop.seq)).status, "published");
    const { SNAPSHOT: stopped } = await probeEnv(server);
    const ready = rpcData(await stopped.snapshot());
    const { generation, seq } = ready;
    await server.update(provisionedWorkers(false, { timed: true, generation }));
    const { SNAPSHOT } = await probeEnv(server);
    const clear = { kind: "clear", iss, generation, seq, coreRunning: true, keyRing };
    const recover = { kind: "recover", iss, generation, seq, localStop: true, reconciled: true, keyRing };
    await fixture("lose-clear-reply");
    for (const command of [clear, recover]) {
      assert.equal((await run({ ...command, seq: seq - 1 })).status, "conflict");
    }
    // The key is already recovered. Clearing still requires a running Core.
    for (const command of [{ ...clear, coreRunning: false }, recover]) {
      const error = await run(command, true);
      // Miniflare can wrap a step's NonRetryableError in a WorkflowFatalError.
      assert.match(`${error.name}: ${error.message}`, /\bNonRetryableError\b/);
    }
    assert.deepEqual(rpcData(await SNAPSHOT.snapshot()), ready);
    assert.deepEqual(rpcData(await run(clear)), { status: "conflict", seq: seq + 1 });
    assert.deepEqual(rpcData(await SNAPSHOT.snapshot()), { ...ready, stop: false, seq: seq + 1 });
    assert.deepEqual(rpcData(await fixture("attempts")), ["clear", "recover", "clear", "recover", "clear", "clear"]);
    assert.deepEqual(upstream.calls, recoveryCalls);
  });

test("redelivered stops keep their original receipts through recovery and resume", async t => {
  const upstream = createFakeGoogle();
  const server = await startServer(t, provisionedWorkers(true, { timed: true }), upstream.fetch);
  const timestamp = Date.now();
  const delivery = () => ({ kind: "workflow-redelivery", instanceId: crypto.randomUUID(), timestamp, command: { kind: "stop", iss } });
  const firstStop = delivery();
  const stopped = rpcData(await runWorkflow(server, firstStop));
  assert.equal(stopped.status, "stopped");
  const secondStop = await runWorkflow(server, delivery());
  assert.ok(secondStop.seq > stopped.seq);
  const recovered = rpcData(await recoverIssuer(server, secondStop.seq));
  assert.equal(recovered.status, "published");
  await evictRotation(server);
  const { SNAPSHOT } = await probeEnv(server);
  const recoveredSnapshot = rpcData(await SNAPSHOT.snapshot());
  assert.deepEqual(rpcData(await runWorkflow(server, firstStop)), stopped);
  assert.deepEqual(rpcData(await SNAPSHOT.snapshot()), recoveredSnapshot);
  await server.update(provisionedWorkers(false, { timed: true, generation: recoveredSnapshot.generation }));
  const { SNAPSHOT: current } = await probeEnv(server);
  const clear = await runWorkflow(server, {
    kind: "clear", iss, seq: recovered.seq, coreRunning: true, generation: recoveredSnapshot.generation, keyRing,
  });
  assert.equal(clear.status, "published");
  assert.deepEqual(rpcData(await runWorkflow(server, firstStop)), stopped);
  assert.equal((await current.snapshot()).stop, false);
  const newStop = await runWorkflow(server, delivery());
  assert.equal(newStop.status, "stopped");
  assert.ok(newStop.seq > clear.seq);
  assert.equal((await current.snapshot()).stop, true);
});

test("a changed Rotation KMS key ring blocks the running issuer's snapshot", async t => {
  const upstream = createFakeGoogle();
  const server = await startActiveIssuer(t, upstream);
  const generation = upstream.kids[0].split(".")[0];
  const rotationKeyRing = "projects/verify-test/locations/global/keyRings/other";
  await server.update(provisionedWorkers(false, { rotationKeyRing, generation }));
  const { SNAPSHOT } = await probeEnv(server);
  await assert.rejects(async () => SNAPSHOT.snapshot(), /No issuer snapshot available/);
  await server.update(provisionedWorkers(false, { generation }));
  const { SNAPSHOT: restored } = await probeEnv(server);
  assert.equal((await restored.snapshot()).keys[0].pub, upstream.pub);
  assert.deepEqual(upstream.calls, recoveryCalls);
});

async function checkIssuanceAndAdmission(server, upstream) {
  const { ADMISSION } = await probeEnv(server);
  const cold = await Promise.all(Array.from({ length: 8 }, () => ADMISSION.status({ iss, kid: upstream.kids[0] })));
  assert.ok(cold.every(result => result.code === "active"));

  const offCurve = JSON.parse(createAndroidClient("ES256").body);
  offCurve.key.x = offCurve.key.y = "A".repeat(43);
  await assertErrorResponse(await postIssueRequest(server, JSON.stringify(offCurve)), 400, "bad_request");
  const zeroSignature = JSON.parse(createAndroidClient("ES256").body);
  zeroSignature.sig = Buffer.alloc(64).toString("base64url");
  await assertErrorResponse(await postIssueRequest(server, JSON.stringify(zeroSignature)), 403, "denied");
  assert.deepEqual(upstream.calls, [...recoveryCalls, "readiness"]);
  let admission;
  for (const alg of ["ES256", "ML-DSA-65"]) {
    const android = createAndroidClient(alg);
    const before = upstream.calls.length;
    const credential = await issueCredential(server, upstream, android);
    admission = await checkServiceAdmission(ADMISSION, android, credential, upstream.kids[0]);
    assert.deepEqual(upstream.calls.slice(before), ["play", "sign"]);
  }
  return admission;
}

async function checkStops(server, profile, { grant, present }) {
  const { ADMISSION: active } = await probeEnv(server);
  assert.equal((await active.verify(present())).code, "ok");
  // Each stop must suffice on its own. Reload the bindings to discard cached issuer state.
  for (const local of [true, false]) {
    if (!local) {
      assert.equal((await runWorkflow(server, { kind: "stop", iss })).status, "stopped");
    }
    await server.update(provisionedWorkers(local, { profile, generation: grant.kid.split(".")[0] }));
    const { ADMISSION, SNAPSHOT } = await probeEnv(server);
    assert.equal((await SNAPSHOT.snapshot()).stop, !local);
    assert.deepEqual(rpcData(await ADMISSION.status(grant)), { code: "unavailable" });
    assert.deepEqual(rpcData(await ADMISSION.verify(present())), { code: "unavailable" });
    await assertErrorResponse(await postIssueRequest(server, "{}"), 503, "unavailable");
  }
}

for (const profile of ["native", "x509"]) {
  test(`${profile} recovery, issuance, admission, grant status and stop run across the built Workers`,
    { timeout: 20000 }, async t => {
      const upstream = createFakeGoogle(profile);
      const server = await startServer(t, provisionedWorkers(true, { profile }), upstream.fetch);
      assert.equal((await runWorkflow(server, { kind: "scheduled", iss })).status, "missing");
      await initializeIssuer(server, upstream, { profile });
      assert.equal((await runWorkflow(server, { kind: "scheduled", iss })).status, "idle");
      // Neither successful issuance nor an upstream failure should persist client data.
      const inspect = async () => rpcData(await runWorkflow(server, { kind: "inspect" }));
      const original = await inspect();
      assert.equal(original.status, "inspect");
      assert.equal(original.ledger.snapshot.keys[0].pub, upstream.pub);
      const admission = await checkIssuanceAndAdmission(server, upstream);
      const failingClient = createAndroidClient("ES256");
      upstream.registerPlayEvidence(failingClient, crypto.randomUUID());
      const beforeFailure = upstream.calls.length;
      await assertErrorResponse(await postIssueRequest(server, failingClient.body), 503, "unavailable");
      assert.deepEqual(await inspect(), original);
      await checkStops(server, profile, admission);
      assert.deepEqual(upstream.calls.slice(beforeFailure), ["play"]);
      if (profile === "x509") {
        assert.deepEqual(upstream.exchanges, [
          "admin", "admin", "sign", "sign",
          "iam", "play", "sign", "iam", "play", "sign", "iam", "play",
        ]);
      }
    });
}

// Pause the responding service, allowing the test to race a second operation against it.
function pausePoint() {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  return {
    pause() { entered.resolve(); return release.promise; },
    async waitFor(task, message) {
      assert.equal(await Promise.race([entered.promise, task]), undefined, message);
    },
    release: release.resolve,
  };
}

test("a real Workflow cannot publish after another Workflow stops an in-flight KMS creation",
  { timeout: 10000 }, async t => {
    const upstream = createFakeGoogle();
    const created = pausePoint();
    const server = await startServer(t, provisionedWorkers(true), async request => {
      const response = await upstream.fetch(request);
      if (upstream.calls.at(-1) === "create-1") await created.pause();
      return response;
    });
    const first = await runWorkflow(server, { kind: "stop", iss });
    const recover = recoverIssuer(server, first.seq);
    let stopped;
    try {
      await created.waitFor(recover, "Recovery finished before KMS create");
      stopped = await runWorkflow(server, { kind: "stop", iss });
      await evictRotation(server);
    } finally {
      created.release();
    }
    assert.equal((await recover).status, "conflict");
    const { SNAPSHOT } = await server.getWorker(core.name).getEnv();
    const snapshot = rpcData(await SNAPSHOT.snapshot());
    assert.equal(snapshot.seq, stopped.seq);
    assert.equal(snapshot.stop, true);
    assert.equal(snapshot.keys.length, 0);
    assert.deepEqual(upstream.calls, ["key-1", "create-1", "get-1"]);

    // The interrupted reservation can never become the recovery key.
    const { status, seq } = await recoverIssuer(server, stopped.seq);
    assert.equal(status, "published");
    const { generation } = await SNAPSHOT.snapshot();
    assert.notEqual(generation, snapshot.generation);
    assert.deepEqual(upstream.kids, [snapshot.generation + ".1", generation + ".1"]);
    await server.update(provisionedWorkers(false, { generation }));
    await runWorkflow(server, { kind: "clear", iss, seq, coreRunning: true, generation, keyRing });
    await runWorkflow(server, { kind: "scheduled", iss });
    assert.deepEqual(upstream.calls.slice(3), [...recoveryCalls, ...disableFirstKeyCalls, "readiness"]);
    assert.deepEqual(upstream.disabled, [snapshot.generation + ".1"]);
  });

test("a scheduled check recovers the named key after a lost create response and eviction",
  { timeout: 15000 }, async t => {
    const upstream = createFakeGoogle("native", { loseCreateResponse: 2 });
    const server = await startActiveIssuer(t, upstream, { timed: true });
    const { SNAPSHOT } = await probeEnv(server);
    const original = rpcData(await SNAPSHOT.snapshot());
    const before = upstream.calls.length;
    const at = original.keys[0].end;
    const tick = scheduledTime => runWorkflow(server, { kind: "clock-tick", scheduledTime });
    assert.equal((await tick((at - 7200) * 1000)).status, "retry");
    assert.deepEqual(upstream.calls.slice(before), ["key-2", "create-2", "readiness"]);
    await evictRotation(server);
    assert.deepEqual(rpcData(await SNAPSHOT.snapshot()), original);
    const { ledger } = await runWorkflow(server, { kind: "inspect" });
    assert.equal(ledger.highest, 2);
    assert.equal(ledger.operation.version, 2);

    const check = await tick((at - 3600) * 1000);
    assert.equal(check.status, "published");
    assert.equal((await tick((at + 7200) * 1000)).status, "idle");
    assert.deepEqual(upstream.calls.slice(before), [
      "key-2", "create-2", "readiness", "key-2", "get-2", "publicKey", "readiness", "readiness",
      ...disableFirstKeyCalls, "readiness",
    ]);
    await evictRotation(server);
    const restored = await SNAPSHOT.snapshot();
    assert.equal(restored.keys.length, 1);
    assert.equal(restored.keys[0].version, 2);
  });

test("a cancelled POST cannot strand a concurrent status call or force a second snapshot",
  { timeout: 15000 }, async t => {
    const upstream = createFakeGoogle();
    const reading = pausePoint();
    const joined = Promise.withResolvers();
    let reads = 0;
    const server = await startActiveIssuer(t, upstream, {
      observeReads: true,
      async respond(request) {
        if (request.url === "https://snapshot.invalid/") {
          reads++;
          await reading.pause();
        } else if (request.url === "https://joined.invalid/") {
          joined.resolve();
        } else {
          return upstream.fetch(request);
        }
        return new Response(null);
      },
    });

    const controller = new AbortController();
    const first = postIssueRequest(server, "{}", "/v1/verifier", controller.signal);
    let waiter;
    try {
      await reading.waitFor(first, "POST finished before the snapshot read");
      // Use a separate HTTP caller. The Node RPC proxy blocks the host loop
      // that must release the delayed snapshot.
      waiter = probes(server).fetch("/status", {
        method: "POST", body: JSON.stringify({ iss, kid: upstream.kids[0] }),
      }).then(response => response.json());
      assert.equal(await Promise.race([joined.promise, first, waiter]), undefined, "A caller finished before joining");
      controller.abort();
      await assert.rejects(first, { name: "AbortError" });
    } finally {
      reading.release();
    }
    assert.equal((await waiter).code, "active");
    assert.equal(reads, 1);
    await assertErrorResponse(await postIssueRequest(server, "{}"), 400, "bad_request");
    const { ADMISSION } = await probeEnv(server);
    assert.equal((await ADMISSION.status({ iss, kid: upstream.kids[0] })).code, "active");
    assert.equal(reads, 1);
    assert.deepEqual(upstream.calls, recoveryCalls);
  });

test("Core switches on time before hourly disable and retains old tokens and grants",
  { timeout: 15000 }, async t => {
    let now;
    const upstream = createFakeGoogle("native", { now: () => now ?? Date.now(), pendingVersion: 2 });
    const server = await startActiveIssuer(t, upstream, { timed: true });
    const { CLOCK, ADMISSION, SNAPSHOT } = await probeEnv(server);

    async function issueAndVerify(kid) {
      const android = createAndroidClient("ES256");
      const credential = await issueCredential(server, upstream, android);
      const verify = () => ADMISSION.verify(android.present(credential));
      const result = await verify();
      assert.equal(result.code, "ok");
      assert.equal(result.kid, kid);
      return { verify, exp: result.exp, grant: { iss, kid: result.kid } };
    }

    const tick = seconds => runWorkflow(server,
      { kind: "clock-tick", scheduledTime: seconds * 1000 }, { skipSleeps: true });
    const prepare = (await SNAPSHOT.snapshot()).keys[0].end - 3 * 86400;
    now = prepare * 1000;
    await CLOCK.set(now);
    const before = upstream.calls.length;
    const published = await tick(prepare);
    assert.equal(published.status, "published");
    const at = prepare + 600;
    const handover = await runWorkflow(server, { kind: "manual", iss, seq: published.seq, kid: upstream.kids[0], at });
    assert.equal(handover.status, "published");
    assert.deepEqual(upstream.calls.slice(before), [
      "key-2", "create-2", "get-2", "get-2", "publicKey", "readiness", "readiness", "readiness",
    ]);
    const state = await SNAPSHOT.snapshot();
    assert.equal(state.keys[0].end, at);
    assert.equal(state.keys[1].start, at);
    const predecessorToken = await issueAndVerify(upstream.kids[0]);
    now = at * 1000;
    await CLOCK.set(now);
    await issueAndVerify(upstream.kids[1]);
    assert.ok(!upstream.calls.includes("disable-1"));
    assert.equal((await predecessorToken.verify()).code, "ok");

    assert.equal((await tick(prepare + 3600)).status, "idle");
    assert.deepEqual(upstream.calls.slice(-5), [...disableFirstKeyCalls, "readiness"]);
    assert.equal((await SNAPSHOT.snapshot()).keys.length, 2);
    await CLOCK.set(predecessorToken.exp * 1000);
    assert.deepEqual(rpcData(await predecessorToken.verify()), { code: "expired" });
    assert.deepEqual(rpcData(await ADMISSION.status(predecessorToken.grant)), { code: "active" });

    assert.equal((await tick(prepare + 7200)).status, "idle");
    assert.deepEqual(upstream.calls.slice(-2), ["readiness", "readiness"]);
    now = (prepare + 7200) * 1000;
    await CLOCK.set(now);
    assert.equal((await ADMISSION.status(predecessorToken.grant)).code, "active");
    await evictRotation(server);
    const restored = await SNAPSHOT.snapshot();
    assert.equal(restored.keys.length, 1);
    assert.equal(restored.keys[0].version, 2);
  });

test("an unconfirmed disable survives public key removal until the next successful hourly check",
  { timeout: 10000 }, async t => {
    const upstream = createFakeGoogle();
    let rejectDisable = true;
    const server = await startActiveIssuer(t, upstream, {
      timed: true,
      respond(request) {
        if (rejectDisable && request.method === "PATCH") return new Response(null, { status: 503 });
        return upstream.fetch(request);
      },
    });
    const { SNAPSHOT } = await probeEnv(server);
    const at = (await SNAPSHOT.snapshot()).keys[0].end;
    const tick = seconds => runWorkflow(server, { kind: "clock-tick", scheduledTime: seconds * 1000 });
    assert.equal((await tick(at - 3600)).status, "published");
    assert.equal((await tick(at + 7200)).status, "retry");
    assert.deepEqual(rpcData(await SNAPSHOT.snapshot()).keys.map(key => key.version), [2]);
    await evictRotation(server);
    rejectDisable = false;
    assert.equal((await tick(at + 10800)).status, "idle");
    assert.deepEqual(upstream.calls.slice(-5), [...disableFirstKeyCalls, "readiness"]);
    const { ledger } = await runWorkflow(server, { kind: "inspect" });
    assert.deepEqual(ledger.pendingDisable.map(key => key.version), [2]);
  });
