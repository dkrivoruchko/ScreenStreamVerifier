import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { afterEach, beforeEach, test } from "node:test";
import { inspect } from "node:util";
import {
  coreGoogleBindings, parseGoogleIdentities, rotationGoogleBindings,
} from "../../workers/google-bindings.ts";
import { createKmsSigner, createPlayClient } from "../../workers/core/google.ts";
import { crc32c, decodeKmsBytes } from "../../workers/shared/google/kms.ts";
import { createRotationGoogleClient, KmsKeyConflict } from "../../workers/rotation/google.ts";

const keyRing = "projects/test-project/locations/global/keyRings/issuer";
const reservationId = "55ba5847-d959-49a8-a40e-3ce0ff2d1d57";
const previousReservationId = "aae24b1f-6632-4ac6-9c10-09f024220cac";
const generation = "11111111-1111-4111-8111-111111111111";
const kidFor = version => generation + "." + version;
const keyPath = version => keyRing + "/cryptoKeys/sign-" + generation + "-" + version;
const versionPath = version => keyPath(version) + "/cryptoKeyVersions/1";
const kmsUrl = "https://cloudkms.googleapis.com/v1/";
const createUrl = version => kmsUrl + keyRing + "/cryptoKeys?cryptoKeyId=sign-" + generation + "-" + version;
const provider = "projects/123456/locations/global/workloadIdentityPools/issuer/providers/workers";
const decoder = "decoder@test-project.iam.gserviceaccount.com";
const packageName = "org.example.app";
const playUrl = "https://playintegrity.googleapis.com/v1/org.example.app:decodeIntegrityToken";
const stsUrl = "https://sts.mtls.googleapis.com/v1/token";
const iamUrl = `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${decoder}:generateAccessToken`;
const scopePrefix = "https://www.googleapis.com/auth/";
const tokenType = "urn:ietf:params:oauth:token-type:access_token";
const native = { profile: "native", keyRing };
const x509 = { profile: "x509", keyRing, audience: "//iam.googleapis.com/" + provider, chain: ["AQID", "BAU="] };
const deadline = () => Date.now() + 15000;
const data = Buffer.from("123456789");
const { privateKey, publicKey } = generateKeyPairSync("ml-dsa-44");
const signature = sign(null, data, privateKey);
const pub = Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url");
const verdict = { tokenPayloadExternal: { deviceIntegrity: {} } };
const invalidKmsResponse = { stage: "kms", kind: "response", status: 200 };

beforeEach(t => {
  // No test may contact the network, even on an unintended fallback.
  t.mock.method(globalThis, "fetch", async () => { throw new Error("Unexpected outbound request"); });
});

// The adapter catches fetch errors. Check options outside fetch so a failed assertion cannot look like an outage.
const requestOptions = [];
afterEach(() => {
  for (const init of requestOptions.splice(0)) {
    assert.equal(init.redirect, "manual");
    assert.equal(init.cache, "no-store");
    assert.equal(new Headers(init.headers).get("Content-Type"), init.body ? "application/json" : null);
  }
});

function mockTransport(calls, respond) {
  return { async fetch(url, init) {
    requestOptions.push(init);
    const headers = new Headers(init.headers);
    calls.push({
      url, method: init.method, auth: headers.get("Authorization"),
      body: init.body && JSON.parse(init.body),
    });
    return respond(url, init);
  } };
}

function nativeBindings(calls, play, kms = play) {
  return { GOOGLE: native, GOOGLE_PLAY: mockTransport(calls, play), GOOGLE_KMS: mockTransport(calls, kms) };
}

function x509CoreEnv(GOOGLE_MTLS) {
  return { GOOGLE: { ...x509, decoder }, GOOGLE_MTLS };
}

function x509Rotation(GOOGLE_MTLS, chain = x509.chain) {
  return createRotationGoogleClient({ GOOGLE: { ...x509, chain }, GOOGLE_MTLS });
}

function signResponse(bytes = signature) {
  return {
    name: versionPath(7), verifiedDataCrc32c: true, protectionLevel: "SOFTWARE",
    signature: bytes.toString("base64"), signatureCrc32c: crc32c(bytes),
  };
}

function stsResponse(value) {
  return { access_token: value, issued_token_type: tokenType, token_type: "Bearer", expires_in: 3600 };
}

function kmsVersion(version, state = "ENABLED") {
  return {
    name: versionPath(version), state, protectionLevel: "SOFTWARE",
    algorithm: "PQ_SIGN_ML_DSA_44",
  };
}

function publicKeyResponse() {
  return {
    ...kmsVersion(7), publicKeyFormat: "NIST_PQC",
    publicKey: { data: pub.toString("base64"), crc32cChecksum: crc32c(pub) },
  };
}

test("cf bindings keep scopes separate, omit local credentials and never enable remote dev", () => {
  assert.deepEqual(coreGoogleBindings(), {});
  assert.deepEqual(rotationGoogleBindings(), {});
  const config = { ...native, provider, decoder };
  const core = coreGoogleBindings(config);
  const rotation = rotationGoogleBindings(config);
  const expected = {
    type: "federated-credential", provider: "gcp", workloadIdentityProvider: provider,
    audience: "https://iam.googleapis.com/" + provider, scopes: [scopePrefix + "cloudkms"], dev: { remote: false },
  };
  assert.deepEqual(core.GOOGLE_KMS, expected);
  assert.deepEqual(rotation.GOOGLE_KMS, expected);
  assert.deepEqual(core.GOOGLE_PLAY, { ...expected, scopes: [scopePrefix + "playintegrity"], serviceAccount: decoder });
  assert.deepEqual(Object.keys(rotation).sort(), ["GOOGLE", "GOOGLE_KMS"]);
  const cert = { ...config, profile: "x509", certificateId: "test-cert", chain: x509.chain };
  const mtls = coreGoogleBindings(cert);
  assert.deepEqual(mtls.GOOGLE_MTLS, { type: "mtls-certificate", id: cert.certificateId, dev: { remote: false } });
  assert.deepEqual(mtls.GOOGLE.value, { ...x509, decoder });
  assert.deepEqual(rotationGoogleBindings(cert).GOOGLE.value, x509);
  assert.throws(() => coreGoogleBindings({ ...config, decoder: "../../bad" }));
  assert.throws(() => rotationGoogleBindings({ ...config, provider: "https://example.org" }));
});

test("native sends one decode and one direct ML-DSA data signature to distinct bindings", async () => {
  const calls = [];
  const env = nativeBindings(calls, () => Response.json(verdict), () => Response.json(signResponse()));
  assert.deepEqual(await createPlayClient(env, packageName).decode("opaque+/=", deadline()), verdict);
  const result = await createKmsSigner(env).sign(kidFor(7), data, deadline());
  assert.ok(verify(null, data, publicKey, result));
  assert.deepEqual(calls, [
    { url: playUrl, method: "POST", auth: null, body: { integrityToken: "opaque+/=" } },
    { url: kmsUrl + versionPath(7) + ":asymmetricSign", method: "POST", auth: null,
      body: { data: "MTIzNDU2Nzg5", dataCrc32c: "3808858755" } },
  ]);
  assert.equal(fetch.mock.callCount(), 0);
});

test("X.509 concurrent core and rotation exchanges isolate chains, scopes and impersonation", async () => {
  const exchanges = [];
  const rotationExchanges = [];
  const calls = [];
  const coreMtls = mockTransport(exchanges, (_, init) => {
    const { scope: requested } = JSON.parse(init.body);
    return Response.json(stsResponse(requested === scopePrefix + "iam" ? "for-iam" : "for-sign"));
  });
  const rotationMtls = mockTransport(rotationExchanges, () => Response.json(stsResponse("for-rotation")));
  fetch.mock.mockImplementation(mockTransport(calls, url => {
    if (url === iamUrl) return Response.json({ accessToken: "for-play", expireTime: new Date(deadline()).toISOString() });
    if (url === playUrl) return Response.json(verdict);
    if (url === kmsUrl + versionPath(7)) return Response.json(kmsVersion(7));
    return Response.json(signResponse());
  }).fetch);
  const core = x509CoreEnv(coreMtls);
  const rotation = x509Rotation(rotationMtls, ["BwgJ", "BAU="]);
  const [decoded, sig, version] = await Promise.all([
    createPlayClient(core, packageName).decode("opaque", deadline()),
    createKmsSigner(core).sign(kidFor(7), data, deadline()), rotation.get(kidFor(7)),
  ]);
  assert.deepEqual(decoded, verdict);
  assert.ok(verify(null, data, publicKey, sig));
  assert.equal(version.kid, kidFor(7));
  const exchange = (purpose, chain) => ({
    url: stsUrl, method: "POST", auth: null, body: {
      subject_token_type: "urn:ietf:params:oauth:token-type:mtls",
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      requested_token_type: tokenType, audience: x509.audience,
      subject_token: JSON.stringify(chain), scope: scopePrefix + purpose,
    },
  });
  assert.deepEqual(exchanges.sort((a, b) => a.body.scope.localeCompare(b.body.scope)), [
    exchange("cloudkms", x509.chain), exchange("iam", x509.chain),
  ]);
  assert.deepEqual(rotationExchanges, [exchange("cloudkms", ["BwgJ", "BAU="])]);
  assert.deepEqual(calls.find(c => c.url === iamUrl), {
    url: iamUrl, method: "POST", auth: "Bearer for-iam", body: { scope: [scopePrefix + "playintegrity"], lifetime: "300s" },
  });
  assert.deepEqual(calls.map(c => [c.url, c.auth]).sort(), [
    [iamUrl, "Bearer for-iam"], [playUrl, "Bearer for-play"],
    [kmsUrl + versionPath(7) + ":asymmetricSign", "Bearer for-sign"], [kmsUrl + versionPath(7), "Bearer for-rotation"],
  ].sort());
});

test("invalid profiles, path injection and malformed or aliased bindings fail before any request", async () => {
  const calls = [];
  const env = nativeBindings(calls, () => Response.json(verdict));
  const binding = env.GOOGLE_KMS;
  for (const invalid of [
    {}, { ...env, GOOGLE: { ...native, profile: "other" } }, { ...env, GOOGLE: { ...native, keyRing: keyRing + "/../another" } },
    { ...env, GOOGLE_PLAY: binding }, { ...env, GOOGLE_MTLS: binding }, { GOOGLE: x509 },
    ...[{ chain: [] }, { chain: ["!"] }, { decoder: "not-an-email" }, { audience: "https://issuer.test" }].map(change =>
      ({ GOOGLE: { ...x509, decoder, ...change }, GOOGLE_MTLS: binding })),
  ]) await assert.rejects(createPlayClient(invalid, packageName).decode("opaque", deadline()), { stage: "config" });
  await assert.rejects(createPlayClient(env, "org.app?foo").decode("opaque", deadline()), { stage: "config" });
  const cert = { GOOGLE: x509, GOOGLE_MTLS: binding };
  for (const kid of [7, "07", "../7", "1?skip", "0", "9007199254740992"]) {
    await assert.rejects(createKmsSigner(env).sign(kid, data, deadline()));
    await assert.rejects(createKmsSigner(cert).sign(kid, data, deadline()));
  }
  await assert.rejects(createKmsSigner(env).sign(kidFor(7), Buffer.alloc(4965), deadline()));
  await assert.rejects(createRotationGoogleClient(env).disable(-1, reservationId));
  const rotation = createRotationGoogleClient(cert);
  await assert.rejects(rotation.ensure(Number.MAX_SAFE_INTEGER + 1, reservationId));
  for (const invalidReservation of [undefined, "", reservationId.toUpperCase(), "wrong/label", reservationId + "\n"]) {
    await assert.rejects(rotation.ensure(kidFor(7), invalidReservation));
    await assert.rejects(rotation.disable(kidFor(7), invalidReservation));
  }
  await assert.rejects(rotation.get(undefined));
  await assert.rejects(rotation.publicKey("7"));
  await assert.rejects(rotation.disable(0, reservationId));
  assert.equal(calls.length + fetch.mock.callCount(), 0);
});

test("uncertain Play response never replays evidence, follows a redirect, falls back or exposes errors", async () => {
  const calls = [];
  const secret = "private-evidence";
  const handlers = [
    ...[201, 307, 400, 401, 429, 500, 503].map(status => [
      () => new Response(secret, { status, headers: { Location: "https://wrong.example" } }), "http", status,
    ]),
    [() => { throw new Error(secret); }, "transport", undefined],
    [() => new Response('{"value":"' + secret), "response", 200],
    [() => Response.json({ error: { message: secret } }), "response", 200],
    [() => Response.json({ data: "a".repeat(262144) }), "response", 200],
    [() => new Response(Uint8Array.of(123, 34, 255, 34, 58, 49, 125)), "response", 200],
  ];
  for (const [respond, kind, status] of handlers) {
    const core = createPlayClient(nativeBindings(calls, respond), packageName);
    await assert.rejects(core.decode(secret, deadline()), error => {
      assert.equal(error.message, "Google dependency unavailable");
      assert.deepEqual([error.stage, error.kind, error.status], ["play", kind, status]);
      assert.equal(inspect(error).includes(secret), false);
      return true;
    });
    assert.deepEqual(calls.splice(0).map(c => c.url), [playUrl]);
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("the eight-second call limit covers a stalled Play body", async t => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1800000000000 });
  const reading = Promise.withResolvers();
  const calls = [];
  const env = nativeBindings(calls, (_, { signal }) => new Response(new ReadableStream({
    pull() { reading.resolve(signal); },
  }, { highWaterMark: 0 })));
  const pending = assert.rejects(createPlayClient(env, packageName).decode("opaque", deadline()),
    { stage: "play", kind: "timeout", status: 200 });
  const signal = await reading.promise;
  t.mock.timers.tick(7999);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(1);
  await pending;
  assert.equal(signal.aborted, true);
  assert.deepEqual(calls.map(c => c.url), [playUrl]);
});

test("federation and impersonation share the absolute issuance deadline", async t => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1800000000000 });
  const end = deadline();
  const calls = [];
  const impersonating = Promise.withResolvers();
  const mtls = mockTransport(calls, () => {
    t.mock.timers.tick(7500);
    return Response.json(stsResponse("for-iam"));
  });
  fetch.mock.mockImplementation(mockTransport(calls, (_, init) => {
    impersonating.resolve(init.signal);
    return new Promise(() => {});
  }).fetch);
  const core = createPlayClient(x509CoreEnv(mtls), packageName);
  const timed = assert.rejects(core.decode("opaque", end), { stage: "iam", kind: "timeout" });
  const signal = await impersonating.promise;
  t.mock.timers.tick(7499);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(1);
  await timed;
  assert.equal(signal.aborted, true);
  await assert.rejects(core.decode("opaque", end), { stage: "sts", kind: "timeout" });
  assert.deepEqual(calls.map(c => c.url), [stsUrl, iamUrl]);
});

test("invalid federation tokens never authorize a KMS request", async () => {
  const calls = [];
  for (const invalid of [{ expires_in: 0 }, { token_type: "Other" }, { issued_token_type: "id" }, { access_token: "x\ny" }]) {
    const mtls = mockTransport(calls, () => Response.json({ ...stsResponse("private-bearer"), ...invalid }));
    await assert.rejects(x509Rotation(mtls).get(kidFor(7)), { stage: "sts", kind: "response", status: 200 });
    assert.deepEqual(calls.splice(0).map(c => c.url), [stsUrl]);
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("Core rechecks signing eligibility after federation", async () => {
  const events = [];
  const GOOGLE_MTLS = { async fetch() { events.push("exchange"); return Response.json(stsResponse("for-kms")); } };
  const stopped = async () => { events.push("stop"); throw new Error("stopped"); };
  await assert.rejects(createKmsSigner(x509CoreEnv(GOOGLE_MTLS)).sign(kidFor(7), data, deadline(), stopped), /stopped/);
  assert.deepEqual(events, ["exchange", "stop"]);
  assert.equal(fetch.mock.callCount(), 0);
});

test("KMS checksums cover all bytes of public keys and signatures", () => {
  // Independent java.util.zip.CRC32C results for 00 ff fe ... at each length.
  for (const [length, checksum] of [[2, "1545348227"], [1312, "2874869352"], [2420, "3362945557"]]) {
    const bytes = Uint8Array.from({ length }, (_, i) => -i & 255);
    const encoded = Buffer.from(bytes).toString("base64");
    assert.equal(crc32c(bytes), checksum);
    assert.deepEqual(decodeKmsBytes(encoded, length, checksum), bytes);
    assert.throws(() => decodeKmsBytes(encoded.replace(/=+$/, ""), length, checksum));
  }
});

test("KMS integrity and resource checks reject corruption without retry", async () => {
  const calls = [];
  const damaged = Buffer.from(signature);
  damaged[0] ^= 1;
  const failures = [
    { verifiedDataCrc32c: false }, { protectionLevel: "HSM" }, { name: versionPath(8) },
    { signatureCrc32c: undefined }, { signature: damaged.toString("base64") }, signResponse(signature.subarray(1)),
  ];
  function requestSignature(response) {
    const GOOGLE_KMS = mockTransport(calls, () => Response.json(response));
    return createKmsSigner({ GOOGLE: native, GOOGLE_KMS }).sign(kidFor(7), data, deadline());
  }
  for (const change of failures) {
    await assert.rejects(requestSignature({ ...signResponse(), ...change }), invalidKmsResponse);
    assert.deepEqual(calls.splice(0).map(c => c.url), [kmsUrl + versionPath(7) + ":asymmetricSign"]);
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("joint deployment rejects partial, mixed, shared-certificate and overprivileged settings", () => {
  assert.deepEqual(parseGoogleIdentities({}), {});
  const rotation = { ...native, provider };
  const core = { ...rotation, decoder };
  assert.deepEqual(parseGoogleIdentities({ core, rotation }), { core, rotation });
  const coreConfig = { profile: "x509", provider, keyRing, chain: x509.chain, certificateId: "core", decoder };
  const rotationConfig = { profile: "x509", provider, keyRing, chain: ["Bw==", "BAU="], certificateId: "admin" };
  assert.deepEqual(parseGoogleIdentities({ core: coreConfig, rotation: rotationConfig }),
    { core: coreConfig, rotation: rotationConfig });
  for (const config of [
    null, [], { core }, { rotation }, { core, rotation, secret: "x" },
    { core, rotation: { ...rotation, keyRing: keyRing + "-other" } },
    { core, rotation: { ...rotation, provider: provider + "-other" } },
    { core: coreConfig, rotation: { ...rotationConfig, provider: provider + "-other" } },
    { core, rotation: rotationConfig }, { core: coreConfig, rotation },
    { core, rotation: core }, { core: { ...core, secret: "x" }, rotation },
    { core: coreConfig, rotation: { ...rotationConfig, certificateId: coreConfig.certificateId } },
    { core: coreConfig, rotation: { ...rotationConfig, chain: [coreConfig.chain[0]] } },
  ]) assert.throws(() => parseGoogleIdentities(config));
});

function keyTemplate(reservation = reservationId) {
  return {
    purpose: "ASYMMETRIC_SIGN",
    versionTemplate: { algorithm: "PQ_SIGN_ML_DSA_44", protectionLevel: "SOFTWARE" },
    labels: { "verifier-generation": generation, "verifier-reservation": reservation },
  };
}

function cryptoKey(version, reservation = reservationId) {
  return { name: keyPath(version), ...keyTemplate(reservation) };
}

function kmsFailure(status) {
  return new Response(null, { status });
}

function mockRotationClient(calls, ...responses) {
  const binding = mockTransport(calls, () => {
    const value = responses.shift();
    if (value instanceof Error) throw value;
    return value instanceof Response ? value : Response.json(value);
  });
  return createRotationGoogleClient({ GOOGLE: native, GOOGLE_KMS: binding });
}

const get = url => ({ url, method: "GET", auth: null, body: undefined });
const create = version => ({ url: createUrl(version), method: "POST", auth: null, body: keyTemplate() });

test("rotation creates the selected key and reads and disables only exact initial versions", async () => {
  const calls = [];
  const rotation = mockRotationClient(calls,
    kmsFailure(404), cryptoKey(7), kmsVersion(7, "PENDING_GENERATION"), kmsVersion(7),
    publicKeyResponse(), cryptoKey(6, previousReservationId), kmsVersion(6, "DISABLED"),
  );
  assert.deepEqual(await rotation.ensure(kidFor(7), reservationId), { kid: kidFor(7), state: "PENDING_GENERATION" });
  assert.deepEqual(await rotation.get(kidFor(7)), { kid: kidFor(7), state: "ENABLED" });
  assert.equal(await rotation.publicKey(kidFor(7)), pub.toString("base64url"));
  await rotation.disable(kidFor(6), previousReservationId);
  assert.deepEqual(calls, [
    get(kmsUrl + keyPath(7)), create(7), get(kmsUrl + versionPath(7)), get(kmsUrl + versionPath(7)),
    get(kmsUrl + versionPath(7) + "/publicKey?publicKeyFormat=NIST_PQC"), get(kmsUrl + keyPath(6)),
    { url: kmsUrl + versionPath(6) + "?updateMask=state", method: "PATCH", auth: null, body: { state: "DISABLED" } },
  ]);
});

test("a create conflict reuses the same key name and one X.509 credential", async () => {
  const calls = [];
  const credentials = ["for-ensure", "for-get"];
  const mtls = mockTransport(calls, () => Response.json(stsResponse(credentials.shift())));
  const rotation = x509Rotation(mtls);
  const responses = [kmsFailure(404), kmsFailure(409), Response.json(cryptoKey(7)),
    Response.json(kmsVersion(7)), Response.json(kmsVersion(7))];
  fetch.mock.mockImplementation(mockTransport(calls, () => responses.shift()).fetch);
  assert.deepEqual(await rotation.ensure(kidFor(7), reservationId), { kid: kidFor(7), state: "ENABLED" });
  assert.deepEqual(await rotation.get(kidFor(7)), { kid: kidFor(7), state: "ENABLED" });
  assert.deepEqual(calls.map(({ method, url, auth }) => [method, url, auth]), [
    ["POST", stsUrl, null], ["GET", kmsUrl + keyPath(7), "Bearer for-ensure"],
    ["POST", createUrl(7), "Bearer for-ensure"], ["GET", kmsUrl + keyPath(7), "Bearer for-ensure"],
    ["GET", kmsUrl + versionPath(7), "Bearer for-ensure"],
    ["POST", stsUrl, null], ["GET", kmsUrl + versionPath(7), "Bearer for-get"],
  ]);
});

test("a retry after uncertain creation resumes or creates the same named key", async () => {
  for (const created of [true, false]) {
    const calls = [];
    const rotation = mockRotationClient(calls, kmsFailure(404), new Error("disconnected"),
      ...(created ? [cryptoKey(7)] : [kmsFailure(404), cryptoKey(7)]), kmsVersion(7));
    await assert.rejects(rotation.ensure(kidFor(7), reservationId), { stage: "kms", kind: "transport" });
    assert.deepEqual(calls.splice(0), [get(kmsUrl + keyPath(7)), create(7)]);
    assert.deepEqual(await rotation.ensure(kidFor(7), reservationId), { kid: kidFor(7), state: "ENABLED" });
    assert.deepEqual(calls, [get(kmsUrl + keyPath(7)), ...(!created ? [create(7)] : []), get(kmsUrl + versionPath(7))]);
  }
});

test("rotation requires matching key metadata before trusting its initial version", async () => {
  const malformed = [
    cryptoKey(8), { ...cryptoKey(7), purpose: "ASYMMETRIC_DECRYPT" }, { ...cryptoKey(7), importOnly: true },
    cryptoKey(7, previousReservationId), { ...cryptoKey(7), labels: { "verifier-generation": "7" } },
    { ...cryptoKey(7), labels: { ...keyTemplate().labels, "verifier-generation": "07" } },
    { ...cryptoKey(7), versionTemplate: { ...keyTemplate().versionTemplate, algorithm: "PQ_SIGN_ML_DSA_65" } },
    { ...cryptoKey(7), versionTemplate: { ...keyTemplate().versionTemplate, protectionLevel: "HSM" } },
  ];
  for (const bad of malformed) {
    for (const prefix of [[], [kmsFailure(404)], [kmsFailure(404), kmsFailure(409)]]) {
      const calls = [];
      await assert.rejects(mockRotationClient(calls, ...prefix, bad).ensure(kidFor(7), reservationId), KmsKeyConflict);
      assert.deepEqual(calls, [get(kmsUrl + keyPath(7)), ...(prefix.length >= 1 ? [create(7)] : []),
        ...(prefix.length === 2 ? [get(kmsUrl + keyPath(7))] : [])]);
    }
    const calls = [];
    await assert.rejects(mockRotationClient(calls, bad, kmsVersion(7, "DISABLED")).disable(kidFor(7), reservationId), invalidKmsResponse);
    assert.deepEqual(calls, [get(kmsUrl + keyPath(7))]);
  }
  const calls = [];
  const rotation = mockRotationClient(calls, cryptoKey(7), kmsFailure(404), kmsFailure(403));
  await assert.rejects(rotation.ensure(kidFor(7), reservationId), { stage: "kms", kind: "http", status: 404 });
  await assert.rejects(rotation.ensure(kidFor(7), reservationId), { stage: "kms", kind: "http", status: 403 });
  assert.deepEqual(calls, [get(kmsUrl + keyPath(7)), get(kmsUrl + versionPath(7)), get(kmsUrl + keyPath(7))]);
});

test("wrong KMS provenance, update state and invalid PQ public keys are never accepted", async () => {
  for (const invalid of [
    kmsVersion(6), { ...kmsVersion(7), name: keyPath(7) + "/cryptoKeyVersions/2" },
    { ...kmsVersion(7), name: "other/cryptoKeyVersions/1" },
    { ...kmsVersion(7), protectionLevel: "HSM" }, { ...kmsVersion(7), algorithm: "PQ_SIGN_ML_DSA_44_EXTERNAL_MU" },
    { ...kmsVersion(7), importJob: "job" }, { ...kmsVersion(7), reimportEligible: true },
    { ...kmsVersion(7), importTime: "2026-02-28T00:00:00Z" }, { ...kmsVersion(7), importFailureReason: "failed" },
    { ...kmsVersion(7), externalProtectionLevelOptions: {} }, { ...kmsVersion(7), state: null },
  ]) {
    await assert.rejects(mockRotationClient([], invalid).get(kidFor(7)), invalidKmsResponse);
    await assert.rejects(mockRotationClient([], cryptoKey(7), invalid).ensure(kidFor(7), reservationId), KmsKeyConflict);
  }
  await assert.rejects(mockRotationClient([], cryptoKey(7), kmsVersion(7)).disable(kidFor(7), reservationId), invalidKmsResponse);
  await assert.rejects(mockRotationClient([], cryptoKey(7), kmsVersion(8, "DISABLED")).disable(kidFor(7), reservationId), invalidKmsResponse);
  const short = pub.subarray(1);
  const bad = Buffer.from(pub);
  bad[0] ^= 1;
  for (const change of [
    { name: versionPath(8) }, { publicKeyFormat: "DER" }, { algorithm: "PQ_SIGN_ML_DSA_65" },
    { protectionLevel: "EXTERNAL" }, { publicKey: { data: short.toString("base64"), crc32cChecksum: crc32c(short) } },
    { publicKey: { data: bad.toString("base64"), crc32cChecksum: crc32c(pub) } },
  ]) await assert.rejects(mockRotationClient([], { ...publicKeyResponse(), ...change }).publicKey(kidFor(7)), invalidKmsResponse);
});
