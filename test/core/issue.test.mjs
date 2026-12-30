import { test } from "node:test";
import { registerHooks } from "node:module";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createAndroidClient, iss } from "../shared/android-client.mjs";
import {
  generation, trustFixture, signWithIssuer, playPayload, pub, policyConfig, signerC, nowSeconds, nowMs,
} from "./fixtures.mjs";
import { issueToken, checkKeyReadiness } from "../../workers/core/issue.ts";
import { parsePolicy } from "../../workers/core/policy.ts";
import { checkGrantStatus, verifyAdmission } from "../../workers/core/admission.ts";
import { createKmsSigner, createPlayClient } from "../../workers/core/google.ts";
import { crc32c } from "../../workers/shared/google/kms.ts";

const keyRing = "projects/test/locations/global/keyRings/ring";
const successorPair = generateKeyPairSync("ml-dsa-44");
const successorPub = successorPair.publicKey.export({ format: "jwk" }).pub;

function prepareHandover(ctx) {
  const predecessor = ctx.state.keys[0];
  predecessor.end = nowSeconds + 1;
  ctx.state.keys.push({ version: 8, pub: successorPub, start: predecessor.end, end: predecessor.end + 90 * 86400 });
  return predecessor.end;
}

function issuanceFixture(t, alg = "ES256") {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: nowMs });
  const ctx = trustFixture();
  ctx.trust.now = Date.now;
  const app = createAndroidClient(alg);
  const play = playPayload(app.requestHash);
  const policy = parsePolicy(policyConfig(), iss);
  const calls = [];
  const env = {
    GOOGLE: { profile: "native", keyRing },
    GOOGLE_PLAY: {
      async fetch(url, init) {
        calls.push("decode");
        if (JSON.parse(init.body).integrityToken !== ctx.app.playToken) throw new Error();
        await ctx.playHook?.();
        return ctx.playResponse ?? Response.json({ tokenPayloadExternal: play });
      },
    },
    GOOGLE_KMS: {
      async fetch(url, init) {
        const name = url.slice("https://cloudkms.googleapis.com/v1/".length, -":asymmetricSign".length);
        const kid = name.split("/").at(-3).split("-").at(-1);
        assert.equal(name, `${keyRing}/cryptoKeys/sign-${generation}-${kid}/cryptoKeyVersions/1`);
        calls.push("sign:" + kid);
        const data = Buffer.from(JSON.parse(init.body).data, "base64");
        ctx.signingInput = data;
        await ctx.signHook?.();
        if (ctx.signResponse) return ctx.signResponse();
        const input = ctx.signWrongInput ? Buffer.from("wrong input") : data;
        const signature = kid === "8" ? sign(null, input, successorPair.privateKey) : signWithIssuer(input);
        return Response.json({
          name, protectionLevel: "SOFTWARE", verifiedDataCrc32c: true,
          signature: signature.toString("base64"), signatureCrc32c: crc32c(signature),
        });
      },
    },
  };
  function issue(bindings = env, logEvents = false) {
    return issueToken(ctx.app.body, policy, ctx.trust, createPlayClient(bindings, policy.packageName),
      createKmsSigner(bindings), Date.now(), logEvents);
  }
  return Object.assign(ctx, {
    app, calls, play, policy, env, issue,
    advance: ms => t.mock.timers.setTime(Date.now() + ms),
  });
}

for (const alg of ["ES256", "ML-DSA-65"]) {
  test(alg + " issues, verifies a fresh proof and checks status without further Google calls", async t => {
    const ctx = issuanceFixture(t, alg);
    const result = await ctx.issue();
    assert.equal(result.code, "issued");
    assert.equal(result.expiresIn, 3590);
    assert.equal(result.credential.slice(0, result.credential.lastIndexOf(".")), ctx.signingInput.toString());
    const request = ctx.app.present(result.credential);
    const facts = await verifyAdmission(request, ctx.trust);
    assert.deepEqual(facts, {
      code: "ok", jkt: ctx.app.jkt, kid: generation + ".7", exp: nowSeconds + 3590,
      playIntegrity: {
        appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED" },
        accountDetails: { appLicensingVerdict: "UNLICENSED" },
        deviceIntegrity: ctx.play.deviceIntegrity,
      },
    });
    assert.deepEqual(await checkGrantStatus({ iss, kid: facts.kid }, ctx.trust), { code: "active" });
    const fresh = trustFixture();
    fresh.controls.generation = fresh.state.generation = crypto.randomUUID();
    assert.deepEqual(await checkGrantStatus({ iss, kid: facts.kid }, fresh.trust), { code: "revoked" });
    assert.deepEqual(await verifyAdmission(request, fresh.trust), { code: "revoked" });
    assert.equal(fresh.snapshotReads, 1);
    assert.deepEqual(ctx.calls, ["decode", "sign:7"]);
  });
}

test("copy the complete device with JavaScript JSON ordering and number precision", async t => {
  const ctx = issuanceFixture(t);
  ctx.play.appIntegrity.appRecognitionVerdict = "UNRECOGNIZED_VERSION";
  ctx.play.accountDetails.appLicensingVerdict = "FUTURE";
  const device = {
    deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY", "FUTURE"],
    legacyDeviceRecognitionVerdict: ["MEETS_BASIC_INTEGRITY"],
    deviceAttributes: { sdkVersion: 35 },
    deviceRecall: { values: { bitFirst: true }, writeDates: { yyyymmFirst: 202402 } },
    recentDeviceActivity: { deviceActivityLevel: "LEVEL_1" },
    future: { nested: [true, null, "text"] },
  };
  ctx.play.deviceIntegrity = device;
  const source = JSON.stringify({ tokenPayloadExternal: ctx.play });
  ctx.playResponse = new Response(source.replace('"future":{', '"future":{"2":9007199254740993,"1":1.0,'));
  const { credential } = await ctx.issue();
  const payload = Buffer.from(credential.split(".")[1], "base64url").toString();
  const expectedDevice = { ...device, future: { 1: 1, 2: 9007199254740992, ...device.future } };
  assert.ok(payload.endsWith('"deviceIntegrity":' + JSON.stringify(expectedDevice) + '}}'));
  const facts = await verifyAdmission(ctx.app.present(credential), ctx.trust);
  assert.equal(facts.code, "ok");
  assert.deepEqual(facts.playIntegrity, {
    appIntegrity: { appRecognitionVerdict: "UNRECOGNIZED_VERSION" },
    accountDetails: { appLicensingVerdict: "FUTURE" },
    deviceIntegrity: expectedDevice,
  });
});

test("Play policy and signed device fields use the last value of duplicate JSON names", async t => {
  const ctx = issuanceFixture(t);
  const source = JSON.stringify({ tokenPayloadExternal: ctx.play });
  ctx.playResponse = new Response(source
    .replace('"requestHash":', '"requestHash":null,"requestHash":')
    .replace('"deviceIntegrity":{', '"deviceIntegrity":{"nested":[{"n":1,"\\u006e":2}],'));
  const { credential } = await ctx.issue();
  const facts = await verifyAdmission(ctx.app.present(credential), ctx.trust);
  assert.equal(facts.code, "ok");
  assert.deepEqual(facts.playIntegrity.deviceIntegrity, { ...ctx.play.deviceIntegrity, nested: [{ n: 2 }] });

  const hashField = `"requestHash":"${ctx.app.requestHash}"`;
  ctx.playResponse = new Response(source.replace(hashField, `${hashField},"requestHash":null`));
  assert.deepEqual(await ctx.issue(), { code: "denied" });
  assert.deepEqual(ctx.calls, ["decode", "sign:7", "decode"]);
});

test("removing an app signer blocks new issuance but preserves tokens until expiry and existing grants", async t => {
  const ctx = issuanceFixture(t);
  const original = ctx.app;
  ctx.play.requestDetails.timestampMillis = String(nowMs);
  const { credential, expiresIn } = await ctx.issue();
  assert.equal(expiresIn, 3600);

  ctx.policy.signers = new Set([signerC]);
  ctx.app = createAndroidClient("ES256");
  ctx.play.requestDetails.requestHash = ctx.app.requestHash;
  assert.deepEqual(await ctx.issue(), { code: "denied" });

  t.mock.timers.setTime((nowSeconds + 3600) * 1000 - 1);
  const facts = await verifyAdmission(original.present(credential), ctx.trust);
  assert.equal(facts.code, "ok");
  ctx.advance(1);
  assert.deepEqual(await verifyAdmission(original.present(credential), ctx.trust), { code: "expired" });
  assert.deepEqual(await checkGrantStatus({ iss, kid: facts.kid }, ctx.trust), { code: "active" });
  assert.deepEqual(ctx.calls, ["decode", "sign:7", "decode"]);
});

test("absent versions use the same snapshot until it expires, even across verify and status", async t => {
  const ctx = issuanceFixture(t);
  const request = ctx.app.present((await ctx.issue()).credential);
  const grant = { iss, kid: generation + ".7" };
  const verifier = trustFixture();
  verifier.state.keys[0].version = 6;
  const verify = () => verifyAdmission(request, verifier.trust);
  const status = () => checkGrantStatus(grant, verifier.trust);
  assert.deepEqual(await verify(), { code: "unavailable" });
  verifier.state.keys[0].version = 8;
  verifier.state.seq++;
  verifier.nowMs += 59_999;
  assert.deepEqual(await status(), { code: "unavailable" });
  assert.deepEqual(await verify(), { code: "unavailable" });
  assert.equal(verifier.snapshotReads, 1);
  verifier.nowMs++;
  assert.deepEqual(await verify(), { code: "denied" });
  assert.deepEqual(await status(), { code: "active" });
  assert.deepEqual(await verify(), { code: "denied" });
  assert.equal(verifier.snapshotReads, 2);
  verifier.fetchSnapshot = async () => { throw new Error(); };
  verifier.nowMs += 60_000;
  assert.deepEqual(await verify(), { code: "unavailable" });
  assert.equal(verifier.snapshotReads, 3);
});

test("controls, body, signature, and algorithm checks precede paid calls", async t => {
  const ctx = issuanceFixture(t);
  const body = JSON.parse(ctx.app.body);
  ctx.app.body = Buffer.from("{}");
  ctx.controls.stop = true;
  assert.deepEqual(await ctx.issue(), { code: "unavailable" });
  assert.equal(ctx.snapshotReads, 0);
  ctx.controls.stop = false;
  ctx.state.keys[0].start = nowSeconds + 1;
  assert.deepEqual(await ctx.issue(), { code: "unavailable" });
  ctx.state.keys[0].start = nowSeconds;
  ctx.state.seq++;
  ctx.advance(60_000);
  assert.deepEqual(await ctx.issue(), { code: "bad_request" });
  for (const patch of [{ key: JSON.parse(createAndroidClient("ES256").body).key }, { playToken: body.playToken + "x" }]) {
    ctx.app.body = Buffer.from(JSON.stringify({ ...body, ...patch }));
    assert.deepEqual(await ctx.issue(), { code: "denied" });
  }
  for (const extra of [{ alg: "ES256" }, { jkt: ctx.app.jkt }]) {
    ctx.app.body = Buffer.from(JSON.stringify({ ...body, ...extra }));
    assert.deepEqual(await ctx.issue(), { code: "bad_request" });
  }
  assert.deepEqual(ctx.calls, []);
});

test("missing or stale evidence is denied, unreadable and uncertain are unavailable", async t => {
  const ctx = issuanceFixture(t);
  const stale = structuredClone(ctx.play);
  stale.requestDetails.timestampMillis = String(nowMs - 120001);
  for (const [response, code] of [
    [Response.json({ tokenPayloadExternal: stale }), "denied"],
    [Response.json({ tokenPayloadExternal: {} }), "denied"],
    [Response.json({}), "denied"],
    [new Response("{"), "unavailable"],
    [new Response(ctx.app.playToken, { status: 400 }), "unavailable"],
    [undefined, "unavailable"],
  ]) {
    ctx.playResponse = response;
    ctx.playHook = response ? undefined : () => { throw new Error(ctx.app.playToken); };
    assert.deepEqual(await ctx.issue(), { code });
    assert.deepEqual(ctx.calls.splice(0), ["decode"]);
  }
});

test("use iat after Play and conservatively round the evidence timestamp", async t => {
  const ctx = issuanceFixture(t);
  ctx.playHook = () => ctx.advance(1250);
  for (const [offset, iat, exp] of [
    [-10_000, nowSeconds + 2, nowSeconds + 3590],
    [10_000, nowSeconds + 3, nowSeconds + 3603],
  ]) {
    ctx.play.requestDetails.timestampMillis = String(nowMs + offset);
    const result = await ctx.issue();
    assert.equal(result.code, "issued");
    const claims = JSON.parse(Buffer.from(result.credential.split(".")[1], "base64url"));
    assert.deepEqual([claims.iat, claims.exp, result.expiresIn], [iat, exp, exp - iat]);
  }
});

test("reserve the entire signature before dispatch, including the 8192/8193 boundary", async t => {
  const ctx = issuanceFixture(t);
  ctx.state.keys[0].version = 12;
  ctx.play.deviceIntegrity.deviceRecognitionVerdict = [""];
  const initial = await ctx.issue();
  assert.equal(initial.code, "issued");
  const [, payloadSegment] = initial.credential.split(".");
  // A two-digit version gives a 120-byte encoded header. 3,632 payload
  // bytes then give 4,843 encoded bytes, or 4,964 total signing bytes.
  const length = 3632 - Buffer.from(payloadSegment, "base64url").length;
  ctx.play.deviceIntegrity.deviceRecognitionVerdict = ["é" + "A".repeat(length - 2)];
  assert.equal((await ctx.issue()).credential.length, 8192);
  assert.equal(ctx.signingInput.length, 4964);
  ctx.play.deviceIntegrity.deviceRecognitionVerdict[0] += "B";
  assert.deepEqual(await ctx.issue(), { code: "unavailable" });
  assert.deepEqual(ctx.calls, ["decode", "sign:12", "decode", "sign:12", "decode"]);
});

test("signing switches exactly at T while admission accepts both keys and grants survive cleanup", async t => {
  const ctx = issuanceFixture(t);
  const switchAt = prepareHandover(ctx);
  const first = ctx.app;
  const admit = async (app, credential, kid) => {
    const facts = await verifyAdmission(app.present(credential), ctx.trust);
    assert.equal(facts.code, "ok");
    assert.equal(facts.kid, generation + "." + kid);
    assert.equal(facts.jkt, app.jkt);
    return { iss, kid: facts.kid };
  };

  t.mock.timers.setTime(switchAt * 1000 - 1);
  const before = await ctx.issue();
  assert.equal(before.code, "issued");
  const previousGrant = await admit(first, before.credential, "7");
  assert.deepEqual(ctx.calls, ["decode", "sign:7"]);

  ctx.advance(1);
  ctx.app = createAndroidClient("ML-DSA-65");
  ctx.play.requestDetails.requestHash = ctx.app.requestHash;
  ctx.play.requestDetails.timestampMillis = String(Date.now());
  const after = await ctx.issue();
  assert.equal(after.code, "issued");
  assert.equal(after.expiresIn, 3600);
  const currentGrant = await admit(ctx.app, after.credential, "8");
  await admit(first, before.credential, "7");
  assert.equal(ctx.snapshotReads, 1);

  // A correct header and proof cannot make a signature by the previous key valid.
  const input = after.credential.slice(0, after.credential.lastIndexOf("."));
  const wrong = input + "." + signWithIssuer(Buffer.from(input)).toString("base64url");
  assert.deepEqual(await verifyAdmission(ctx.app.present(wrong), ctx.trust), { code: "denied" });

  ctx.advance(3660_000);
  ctx.state.keys.shift();
  ctx.state.seq++;
  assert.deepEqual(await checkGrantStatus(previousGrant, ctx.trust), { code: "active" });
  assert.deepEqual(await checkGrantStatus(currentGrant, ctx.trust), { code: "active" });
  assert.equal(ctx.snapshotReads, 2);
  assert.deepEqual(ctx.calls, ["decode", "sign:7", "decode", "sign:8"]);
});

// Let the next eligibility check observe changes through normal snapshot expiry.
async function primeExpiringSnapshot(ctx) {
  ctx.advance(-59_999);
  await ctx.trust.read();
  ctx.advance(59_999);
}

const inFlightChanges = {
  stop(ctx) {
    ctx.state.seq++;
    ctx.state.stop = true;
    ctx.advance(1);
  },
  generation(ctx) { ctx.controls.generation = crypto.randomUUID(); },
  handover(ctx) { ctx.advance(1000); },
  stale(ctx) { ctx.advance(1); },
  "public key replacement"(ctx) {
    ctx.state.seq++;
    ctx.state.keys[0].pub = successorPub;
    ctx.advance(1);
  },
};

for (const [name, change] of Object.entries(inFlightChanges)) {
  for (const [stage, hook, calls] of [
    ["Play decode", "playHook", ["decode"]], ["KMS signing", "signHook", ["decode", "sign:7"]],
  ]) {
    test(name + " during " + stage + " returns unavailable", async t => {
      const ctx = issuanceFixture(t);
      prepareHandover(ctx);
      await primeExpiringSnapshot(ctx);
      if (name === "stale") ctx.fetchSnapshot = async () => { throw new Error(); };
      ctx[hook] = () => change(ctx);
      assert.deepEqual(await ctx.issue(), { code: "unavailable" });
      assert.deepEqual(ctx.calls, calls);
      assert.equal(ctx.snapshotReads, name === "generation" ? 1 : 2);
    });
  }
}

test("a refreshed window must still include iat even when the key is active on KMS return", async t => {
  const ctx = issuanceFixture(t);
  await primeExpiringSnapshot(ctx);
  ctx.signHook = () => {
    ctx.advance(1000);
    ctx.state.seq++;
    ctx.state.keys[0].start = nowSeconds + 1;
  };
  assert.deepEqual(await ctx.issue(), { code: "unavailable" });
  assert.deepEqual(ctx.calls, ["decode", "sign:7"]);
});

test("a matching transport checksum cannot replace signature verification", async t => {
  const ctx = issuanceFixture(t);
  ctx.signWrongInput = true;
  assert.deepEqual(await ctx.issue(), { code: "unavailable" });
  assert.deepEqual(ctx.calls, ["decode", "sign:7"]);
});

for (const [playMs, signMs, code] of [[8000, 0, "unavailable"], [7500, 7499, "issued"], [7500, 7500, "unavailable"]]) {
  test("strict deadlines at " + playMs + " ms Play and " + signMs + " ms KMS", async t => {
    const ctx = issuanceFixture(t);
    ctx.playHook = () => ctx.advance(playMs);
    ctx.signHook = () => ctx.advance(signMs);
    assert.equal((await ctx.issue()).code, code);
    assert.deepEqual(ctx.calls, playMs === 8000 ? ["decode"] : ["decode", "sign:7"]);
  });
}

function captureFailures(t) {
  const records = [];
  for (const method of ["info", "error", "warn", "log"]) {
    t.mock.method(console, method, (...args) => records.push([method, ...args]));
  }
  return records;
}

test("Core logs only the final classification, never Play data or raw exceptions", async t => {
  const ctx = issuanceFixture(t);
  const records = captureFailures(t);
  const marker = crypto.randomUUID();
  ctx.play.testingDetails = { isTestingResponse: true, marker };
  assert.deepEqual(await ctx.issue(), { code: "denied" });
  assert.deepEqual(records, []);
  assert.deepEqual(await ctx.issue(ctx.env, true), { code: "denied" });
  ctx.playResponse = new Response(marker, { status: 403 });
  assert.deepEqual(await ctx.issue(ctx.env, true), { code: "unavailable" });
  ctx.playHook = () => { throw new Error(marker); };
  assert.deepEqual(await ctx.issue(ctx.env, true), { code: "unavailable" });
  assert.deepEqual(records, [
    ["error", { event: "issue_denied", stage: "testing" }],
    ["error", { event: "issue_failed", stage: "play", kind: "http", status: 403 }],
    ["error", { event: "issue_failed", stage: "play", kind: "transport" }],
  ]);
});

test("Issue.reportApiFailure accepts only API stages and honors the Core logging switch", async t => {
  // Node lacks workerd's base class. Exercise the real RPC method with just its environment.
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== "cloudflare:workers") return next(specifier, context);
      return { url: "data:text/javascript,export class WorkerEntrypoint {}", shortCircuit: true };
    },
  });
  t.after(() => hooks.deregister());
  const { Issue } = await import("../../workers/core/index.ts");
  const records = captureFailures(t);
  const rpc = new Issue();
  rpc.env = { LOG_EVENTS: false };
  rpc.reportApiFailure("body");
  rpc.env.LOG_EVENTS = true;
  for (const stage of ["play", crypto.randomUUID(), { stage: "rpc" }, "tls", "body"]) rpc.reportApiFailure(stage);
  assert.deepEqual(records, [
    ["error", { event: "api_failed", stage: "tls" }],
    ["error", { event: "api_failed", stage: "body" }],
  ]);
});

for (const stage of ["snapshot", "play", "kms"]) {
  test("the 15-second issuance deadline reports a stalled " + stage + " exactly once", async t => {
    const ctx = issuanceFixture(t);
    const records = captureFailures(t);
    const started = Promise.withResolvers();
    const late = Promise.withResolvers();
    function stall() {
      started.resolve();
      return late.promise;
    }
    // Leave 7.5 seconds so the overall deadline wins over the stalled operation's 8-second timer.
    if (stage === "snapshot") {
      await ctx.trust.read();
      ctx.advance(53_000);
      ctx.playHook = () => t.mock.timers.tick(7500);
      ctx.fetchSnapshot = stall;
    } else if (stage === "play") {
      ctx.fetchSnapshot = async () => {
        t.mock.timers.tick(7500);
        return ctx.state;
      };
      ctx.playHook = stall;
    } else {
      ctx.playHook = () => t.mock.timers.tick(7500);
      ctx.signHook = stall;
    }
    const pending = ctx.issue(ctx.env, true);
    await started.promise;
    t.mock.timers.tick(7499);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(records, []);
    t.mock.timers.tick(1);
    assert.deepEqual(await pending, { code: "unavailable" });
    late.resolve(ctx.state);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(ctx.calls, stage === "kms" ? ["decode", "sign:7"] : ["decode"]);
    assert.deepEqual(records, [["error", { event: "issue_failed", stage, kind: "timeout" }]]);
  });
}

test("readiness validates the candidate and verifies a signature over fixed bytes only", async t => {
  const ctx = issuanceFixture(t);
  delete ctx.env.GOOGLE_PLAY;
  const signer = createKmsSigner(ctx.env);
  const check = candidate => checkKeyReadiness(candidate, iss, signer);
  for (const invalid of [
    { kid: generation + ".7", pub }, { iss: "https://other.example", kid: generation + ".7", pub },
    { iss, kid: "07", pub }, { iss, kid: generation + ".7", pub: pub + "=" }, { iss, kid: generation + ".7", pub, input: "user" },
  ]) {
    assert.equal(await check(invalid), "fail");
  }
  assert.deepEqual(ctx.calls, []);
  assert.equal(await check({ iss, kid: generation + ".7", pub }), "pass");
  assert.equal(ctx.signingInput.toString(), ["ssv1.readiness", iss, generation + ".7"].join("\n"));
  ctx.signWrongInput = true;
  assert.equal(await check({ iss, kid: generation + ".7", pub }), "fail");
  assert.deepEqual(ctx.calls, ["sign:7", "sign:7"]);
});

function x509Bindings(GOOGLE_MTLS) {
  return {
    GOOGLE: {
      profile: "x509", keyRing, chain: ["AQID"], decoder: "play@test.iam.gserviceaccount.com",
      audience: "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/issuer/providers/core",
    },
    GOOGLE_MTLS,
  };
}

function stsResponse(expiresIn = 300) {
  return Response.json({
    access_token: "test", expires_in: expiresIn, token_type: "Bearer",
    issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
  });
}

test("X.509 readiness needs only the KMS scope when the Play decoder is missing", async t => {
  const ctx = issuanceFixture(t);
  const bindings = x509Bindings({
    fetch(_url, init) {
      ctx.calls.push(JSON.parse(init.body).scope.split("/").at(-1));
      return stsResponse();
    },
  });
  delete bindings.GOOGLE.decoder;
  t.mock.method(globalThis, "fetch", ctx.env.GOOGLE_KMS.fetch);
  assert.equal(await checkKeyReadiness({ iss, kid: generation + ".7", pub }, iss, createKmsSigner(bindings)), "pass");
  assert.deepEqual(await ctx.issue(bindings), { code: "unavailable" });
  assert.deepEqual(ctx.calls, ["cloudkms", "sign:7"]);
});

test("a stop during X.509 credential exchange prevents the KMS POST", async t => {
  const ctx = issuanceFixture(t);
  const calls = [];
  const bindings = x509Bindings({
    async fetch(_url, init) {
      const scope = JSON.parse(init.body).scope.split("/").at(-1);
      calls.push(scope);
      if (scope === "cloudkms") ctx.controls.stop = true;
      return stsResponse();
    },
  });
  t.mock.method(globalThis, "fetch", async url => {
    const host = new URL(url).hostname;
    calls.push(host);
    if (host === "iamcredentials.googleapis.com") {
      return Response.json({ accessToken: "decoder", expireTime: new Date(nowMs + 60_000).toISOString() });
    }
    if (host === "playintegrity.googleapis.com") return Response.json({ tokenPayloadExternal: ctx.play });
    throw new Error("Unexpected request");
  });
  assert.deepEqual(await ctx.issue(bindings), { code: "unavailable" });
  assert.deepEqual(calls, ["iam", "iamcredentials.googleapis.com", "playintegrity.googleapis.com", "cloudkms"]);
});

test("a failed Play check denies issuance before signing", async t => {
  const ctx = issuanceFixture(t);
  for (const change of [
    play => { play.requestDetails.requestPackageName = "other.example"; },
    play => { play.appIntegrity.packageName = "other.example"; },
    play => { play.appIntegrity.certificateSha256Digest = [Buffer.alloc(32).toString("base64url")]; },
    play => { delete play.deviceIntegrity; },
    play => { play.appIntegrity = { appRecognitionVerdict: "UNEVALUATED" }; },
    play => { play.testingDetails.isTestingResponse = true; },
    play => { play.requestDetails.requestHash = "wrong"; },
  ]) {
    const evidence = structuredClone(ctx.play);
    change(evidence);
    ctx.playResponse = Response.json({ tokenPayloadExternal: evidence });
    assert.deepEqual(await ctx.issue(), { code: "denied" });
    assert.deepEqual(ctx.calls.splice(0), ["decode"]);
  }
});

test("upstream HTTP 403 stops issuance without denying the client or retrying", async t => {
  const ctx = issuanceFixture(t);
  const reject = () => Response.json({ error: ctx.app.playToken }, { status: 403 });
  const GOOGLE_MTLS = { fetch: () => { ctx.calls.push("sts"); return reject(); } };
  ctx.signResponse = reject;
  const x509 = x509Bindings(GOOGLE_MTLS);
  t.mock.method(globalThis, "fetch", url => { ctx.calls.push(new URL(url).hostname); return reject(); });
  async function rejected(bindings, expectedCalls) {
    assert.deepEqual(await ctx.issue(bindings), { code: "unavailable" });
    assert.deepEqual(ctx.calls.splice(0), expectedCalls);
  }
  await rejected(ctx.env, ["decode", "sign:7"]);
  await rejected(x509, ["sts"]);
  GOOGLE_MTLS.fetch = () => { ctx.calls.push("sts"); return stsResponse(); };
  await rejected(x509, ["sts", "iamcredentials.googleapis.com"]);
});

test("uncertain, late and malformed KMS replies never trigger a second request", async t => {
  const ctx = issuanceFixture(t);
  for (const respond of [
    () => { throw new Error(ctx.app.playToken); },
    () => { ctx.advance(8000); return new Response(ctx.app.playToken, { status: 403 }); },
    () => new Response("{"),
    () => Response.json({ name: ctx.app.playToken }),
    () => { ctx.advance(8000); throw new Error(ctx.app.playToken); },
    () => ({ status: ctx.app.playToken }),
  ]) {
    ctx.signResponse = respond;
    assert.deepEqual(await ctx.issue(), { code: "unavailable" });
    assert.deepEqual(ctx.calls.splice(0), ["decode", "sign:7"]);
  }
});

test("an expired X.509 credential fails locally without a downstream request", async t => {
  const ctx = issuanceFixture(t);
  t.mock.method(globalThis, "fetch", () => Response.json({
    accessToken: "expired", expireTime: new Date(0).toISOString(),
  }));
  const bindings = x509Bindings({
    fetch(_url, init) {
      if (JSON.parse(init.body).scope.endsWith("/cloudkms")) ctx.advance(1000);
      return stsResponse(1);
    },
  });
  const signer = createKmsSigner(bindings);
  assert.equal(await checkKeyReadiness({ iss, kid: generation + ".7", pub }, iss, signer), "fail");
  assert.equal(fetch.mock.callCount(), 0);
  assert.deepEqual(await ctx.issue(bindings), { code: "unavailable" });
  assert.equal(fetch.mock.callCount(), 1);
  assert.match(fetch.mock.calls[0].arguments[0], /^https:\/\/iamcredentials\.googleapis\.com\//);
});

test("missing Google configuration and an inactive signing window need no upstream call", async t => {
  const ctx = issuanceFixture(t);
  assert.equal((await ctx.issue({ ...ctx.env, GOOGLE_KMS: undefined })).code, "unavailable");
  ctx.advance(100_000);
  assert.equal((await ctx.issue()).code, "unavailable");
  assert.deepEqual(ctx.calls, []);
});
