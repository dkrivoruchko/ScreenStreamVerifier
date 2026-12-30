import assert from "node:assert/strict";
import { test } from "node:test";
import api from "../../workers/api/index.ts";

const iss = "https://example.test";
const url = iss + "/v1/verifier";
const validTls = {
  tlsVersion: "TLSv1.3", tlsCipher: "AEAD-AES128-GCM-SHA256", tlsClientKeyExchangeGroup: "X25519MLKEM768",
};
const issuedResult = { code: "issued", credential: "e30.e30.AA", expiresIn: 1 };

function request({ target = url, method = "POST", tls = validTls, headers = {}, body } = {}) {
  const req = new Request(target, {
    method, headers: { "Content-Type": "application/json", ...headers }, body, duplex: "half",
  });
  return Object.assign(req, { cf: tls });
}

function mockBindings({ issue = () => issuedResult, limit = () => ({ success: true }) } = {}) {
  const calls = [];
  const env = {
    ISSUER: iss,
    RATE_LIMIT: { limit(input) { calls.push(["limit", input]); return limit(); } },
    ISSUE: { issue(bytes) { calls.push(["issue", bytes]); return issue(); } },
  };
  return { calls, env };
}

async function assertResponse(req, env, status, result, ctx) {
  const response = await api.fetch(req, env, ctx);
  assert.equal(response.status, status);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(response.headers.get("Content-Type"), "application/json");
  if (status === 405) assert.equal(response.headers.get("Allow"), "POST");
  const fields = typeof result === "string" ? { code: result } : result;
  assert.deepEqual(await response.json(), { v: 1, ...fields });
}

test("approved TLS 1.2 ECDHE suites and TLS 1.3 groups deliver the original body once", async () => {
  const allowed = [];
  for (const auth of ["RSA", "ECDSA"]) {
    for (const cipher of ["AES128-GCM-SHA256", "AES256-GCM-SHA384", "CHACHA20-POLY1305"]) {
      allowed.push({ tlsVersion: "TLSv1.2", tlsCipher: "ECDHE-" + auth + "-" + cipher });
    }
  }
  for (const group of ["X25519MLKEM768", "P-384", "X25519", "P-256"]) {
    for (const cipher of ["AEAD-AES128-GCM-SHA256", "AEAD-AES256-GCM-SHA384", "AEAD-CHACHA20-POLY1305-SHA256"]) {
      allowed.push({ ...validTls, tlsClientKeyExchangeGroup: group, tlsCipher: cipher });
    }
  }
  for (const tls of allowed) {
    const { calls, env } = mockBindings();
    const body = Uint8Array.of(255, 0, 65);
    await assertResponse(request({ tls, body }), env, 200, issuedResult);
    assert.deepEqual(calls, [["limit", { key: iss }], ["issue", body]]);
  }
});

test("transport failure never reads the body, invokes the limiter or calls core", async () => {
  const { calls, env } = mockBindings();
  const invalid = [
    { target: url.replace("https:", "http:") },
    { target: url.replace("https:", "http:"), tls: { ...validTls, tlsClientKeyExchangeGroup: "UNK" } },
    { tls: null }, { tls: {} }, { tls: { ...validTls, tlsVersion: "TLSv1.1" } },
    { tls: { tlsVersion: "TLSv1.2", tlsCipher: "AES128-GCM-SHA256" } },
    { tls: { tlsVersion: "TLSv1.2", tlsCipher: "ECDHE-RSA-AES128-SHA256" } },
    { tls: { tlsVersion: "TLSv1.2", tlsCipher: "ECDHE-RSA-AES256-GCM-SHA384-other" } },
    { tls: { ...validTls, tlsCipher: "ECDHE-ECDSA-AES128-GCM-SHA256" } },
    { tls: { tlsVersion: validTls.tlsVersion, tlsCipher: "other" } },
    ...[null, "NONE", "P-384-other", "X25519MLKEM768-other", ["X25519"]].map(tlsClientKeyExchangeGroup =>
      ({ tls: { ...validTls, tlsClientKeyExchangeGroup } })),
  ];
  for (const options of invalid) {
    const req = request({ ...options, body: "unread", headers: { "X-Forwarded-Proto": "https", ...validTls } });
    await assertResponse(req, env, 403, "denied");
    assert.equal(req.bodyUsed, false);
  }
  assert.deepEqual(calls, []);
});

test("unreported TLS 1.3 groups defer before routing, rate limiting or reading evidence", async () => {
  const { calls, env } = mockBindings();
  for (const group of [undefined, "", "UNK"]) {
    const tls = { ...validTls, tlsClientKeyExchangeGroup: group };
    if (group === undefined) delete tls.tlsClientKeyExchangeGroup;
    const req = request({ target: iss + "/unknown", tls, body: "unread", headers: validTls });
    await assertResponse(req, env, 503, "unavailable");
    assert.equal(req.bodyUsed, false);
  }
  assert.deepEqual(calls, []);
});

test("the first failing gate wins before the API reads the body", async () => {
  const oversized = { "Content-Length": "32769" };
  const media = { ...oversized, "Content-Type": "text/plain" };
  const limited = [["limit", { key: iss }]];
  for (const [options, status, code, expected = []] of [
    [{ issuer: "", tls: null }, 503, "unavailable"],
    ...[iss + "/", iss + ":443", "http://example.test"].map(issuer => [{ issuer }, 503, "unavailable"]),
    ...["https://verifier.example.test/v1/verifier", iss + ":8443/v1/verifier", url + "/", url + "%3F", iss + "/status"]
      .map(target => [{ target }, 404, "not_found"]),
    [{ target: iss + "/unknown?", method: "PUT", headers: media }, 404, "not_found"],
    ...["GET", "OPTIONS"].map(method => [{ method }, 405, "method"]),
    [{ target: url + "?", method: "PUT", headers: media }, 405, "method"],
    ...["?", "??", "?x", "?a=b"].map(query => [{ target: url + query, headers: media }, 400, "bad_request"]),
    ...["text/json", "application/json; charset=utf-8", "application/json, application/json"]
      .map(value => [{ headers: { "Content-Type": value } }, 415, "media"]),
    [{ headers: media }, 415, "media"],
    [{ missingType: true }, 415, "media"],
    [{ headers: { "Content-Encoding": "gzip" } }, 415, "media"],
    [{ headers: { "Content-Length": "4e0" } }, 429, "throttled", limited],
    [{ headers: oversized }, 429, "throttled", limited],
    [{ headers: oversized, allow: true }, 413, "too_large", limited],
  ]) {
    const { issuer = iss, allow = false, missingType, ...input } = options;
    const { calls, env } = mockBindings({ limit: () => ({ success: allow }) });
    const body = ["GET", "HEAD"].includes(input.method) ? undefined : "unread";
    const req = request({ ...input, body });
    if (missingType) req.headers.delete("Content-Type");
    await assertResponse(req, { ...env, ISSUER: issuer }, status, code);
    assert.equal(req.bodyUsed, false);
    assert.deepEqual(calls, expected);
  }
});

test("limiter failures stop the request before any body read", async () => {
  for (const limit of [() => ({}), () => Promise.reject(new Error("private"))]) {
    const { calls, env } = mockBindings({ limit });
    const req = request({ body: "unread" });
    await assertResponse(req, env, 503, "unavailable");
    assert.equal(req.bodyUsed, false);
    assert.deepEqual(calls, [["limit", { key: iss }]]);
  }
});

test("a missing body forwards zero bytes only when the declared length allows it", async () => {
  const limit = ["limit", { key: iss }];
  const issue = ["issue", new Uint8Array()];
  for (const [headers, status, code, expected] of [
    [{}, 400, "bad_request", [limit, issue]],
    [{ "Content-Length": "0" }, 400, "bad_request", [limit, issue]],
    [{ "Content-Length": "1" }, 400, "bad_request", [limit]],
    [{ "Content-Length": "32769" }, 413, "too_large", [limit]],
  ]) {
    const { calls, env } = mockBindings({ issue: () => ({ code: "bad_request" }) });
    await assertResponse(request({ headers }), env, status, code);
    assert.deepEqual(calls, expected);
  }
});

test("32 KiB is inclusive and byte exact, including split non-UTF-8 and duplicate fields", async () => {
  const bytes = new Uint8Array(32768).fill(0xff);
  bytes.set(new TextEncoder().encode('{"key":1,"key":2}'));
  for (const headers of [{}, { "Content-Length": "32768" }]) {
    const { calls, env } = mockBindings();
    const body = new ReadableStream({
      start(c) { c.enqueue(bytes.subarray(0, 7)); c.enqueue(bytes.subarray(7)); c.close(); },
    });
    await assertResponse(request({ headers, body }), env, 200, issuedResult);
    assert.deepEqual(calls, [["limit", { key: iss }], ["issue", bytes]]);
  }
});

test("streamed overflow cancels on the first excess byte", async () => {
  for (const headers of [{}, { "Content-Length": "3" }]) {
    const { calls, env } = mockBindings();
    let cancelled = false;
    let reads = 0;
    const body = new ReadableStream({
      pull(c) { c.enqueue(new Uint8Array(++reads === 1 ? 32768 : 1)); },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 });
    await assertResponse(request({ headers, body }), env, 413, "too_large");
    assert.equal(reads, 2);
    assert.equal(cancelled, true);
    assert.deepEqual(calls, [["limit", { key: iss }]]);
  }
});

test("read errors and inconsistent lengths never start issuance", async () => {
  const { calls, env } = mockBindings();
  const body = new ReadableStream({ pull(c) { c.error(new Error("private")); } });
  await assertResponse(request({ body }), env, 503, "unavailable");
  assert.deepEqual(calls, [["limit", { key: iss }]]);
  for (const length of ["0", "1", "10", "4e0", "-1", "4, 4"]) {
    const { calls, env } = mockBindings();
    const req = request({ body: "four", headers: { "Content-Length": length } });
    await assertResponse(req, env, 400, "bad_request");
    assert.deepEqual(calls, [["limit", { key: iss }]]);
  }
});

test("RPC failures, invalid results and extra fields never leak or cause a replay", async () => {
  const valid = { ...issuedResult, credential: "e30.e30." + "A".repeat(8184), expiresIn: 3600 };
  const cases = [
    [400, "bad_request"], [403, "denied"], [413, "too_large"], [503, "unavailable"],
  ].map(([status, code]) => [() => ({ code }), status, code]);
  cases.push([() => valid, 200, valid], [() => Promise.reject(new Error("private")), 503, "unavailable"]);
  for (const result of [
    undefined, { code: "new" }, { code: "throttled" }, { code: "issued" },
    { code: "denied", credential: "private" }, { ...issuedResult, code: "denied" }, { ...issuedResult, extra: "private" },
    ...[0, 3601, 0.5, "1"].map(expiresIn => ({ ...issuedResult, expiresIn })),
    ...["", "aaaa", ".e30.AA", "e30..AA", "e30.e30.", "e30.e30.AA.AA", "e30.e30.AA=", "e30.é.AA", valid.credential + "A"]
      .map(credential => ({ ...issuedResult, credential })),
  ]) cases.push([() => result, 503, "unavailable"]);
  for (const [issue, status, expected] of cases) {
    const { calls, env } = mockBindings({ issue });
    await assertResponse(request({ body: "private" }), env, status, expected);
    assert.deepEqual(calls.map(([op]) => op), ["limit", "issue"]);
  }
});

for (const stalled of ["limiter", "body", "rpc"]) {
  test("the API stops waiting at 20 seconds during " + stalled, async t => {
    t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() });
    const started = Promise.withResolvers();
    const late = Promise.withResolvers();
    let cancelled = false;
    const body = new ReadableStream({
      pull(controller) {
        if (stalled === "body") started.resolve();
        else controller.close();
      },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 });
    const { calls, env } = mockBindings({
      limit() {
        if (stalled === "limiter") {
          started.resolve();
          return late.promise;
        }
        t.mock.timers.tick(4000);
        return { success: true };
      },
      issue() {
        started.resolve();
        return late.promise;
      },
    });
    let settled = false;
    const pending = assertResponse(request({ body }), env, 503, "unavailable").finally(() => { settled = true; });
    await started.promise;
    t.mock.timers.tick(stalled === "limiter" ? 19_999 : 15_999);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(settled, false);
    assert.equal(cancelled, false);
    t.mock.timers.tick(1);
    await pending;
    assert.equal(cancelled, stalled === "body");
    late.resolve(stalled === "limiter" ? { success: true } : issuedResult);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls.map(([name]) => name), stalled === "rpc" ? ["limit", "issue"] : ["limit"]);
  });
}

test("a body completing at the deadline cannot start issuance even before the timer fires", async t => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() });
  const { calls, env } = mockBindings();
  const body = new ReadableStream({
    pull(controller) {
      t.mock.timers.setTime(Date.now() + 20_000);
      controller.close();
    },
  }, { highWaterMark: 0 });
  await assertResponse(request({ body }), env, 503, "unavailable");
  assert.deepEqual(calls, [["limit", { key: iss }]]);
});

test("API reports only internal failure stages to Core, once per stage per minute", async t => {
  // Advance beyond any cooldown left by earlier requests in this isolate.
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() + 120_000 });
  const marker = crypto.randomUUID();
  const req = () => request({ headers: { Authorization: marker, LOG_EVENTS: "true" }, body: marker });
  const { env } = mockBindings({ issue: () => { throw new Error(marker); } });
  const pending = [];
  const ctx = { waitUntil: task => pending.push(task) };
  const reports = [];
  env.ISSUE.reportApiFailure = async (...args) => { reports.push(args); };
  for (const [status, result] of [[503, "unavailable"], [403, "denied"], [200, issuedResult]]) {
    const issue = () => typeof result === "string" ? { code: result } : result;
    await assertResponse(req(), { ...env, ISSUE: { ...env.ISSUE, issue } }, status, result, ctx);
  }
  assert.deepEqual(reports, []);
  await assertResponse(req(), { ...env, ISSUER: "" }, 503, "unavailable", ctx);
  await assertResponse(request({ tls: { ...validTls, tlsClientKeyExchangeGroup: "UNK" } }), env, 503, "unavailable", ctx);
  await assertResponse(req(), { ...env, RATE_LIMIT: {} }, 503, "unavailable", ctx);
  const body = new ReadableStream({ pull(c) { c.error(new Error(marker)); } });
  await assertResponse(request({ body }), env, 503, "unavailable", ctx);
  await assertResponse(req(), env, 503, "unavailable", ctx);
  env.ISSUE.issue = () => ({ ...issuedResult, credential: marker });
  await assertResponse(req(), env, 503, "unavailable", ctx);
  const firstReports = [["config"], ["tls"], ["limiter"], ["body"], ["rpc"], ["core_response"]];
  assert.deepEqual(reports, firstReports);
  t.mock.timers.tick(59_999);
  await assertResponse(req(), { ...env, ISSUER: "" }, 503, "unavailable", ctx);
  assert.deepEqual(reports, firstReports);
  t.mock.timers.tick(1);
  await assertResponse(req(), { ...env, ISSUER: "" }, 503, "unavailable", ctx);
  assert.deepEqual(reports, [...firstReports, ["config"]]);
  assert.equal(pending.length, reports.length);
  await Promise.all(pending);

  const stalled = Promise.withResolvers();
  for (const [report, attached, release] of [
    [undefined, 0], [() => { throw new Error(marker); }, 0],
    [async () => { throw new Error(marker); }, 1], [() => stalled.promise, 1, stalled.resolve],
  ]) {
    t.mock.timers.tick(60_000);
    const { env, calls } = mockBindings({ issue: () => { throw new Error(marker); } });
    env.ISSUE.reportApiFailure = report;
    const tasks = [];
    await assertResponse(req(), env, 503, "unavailable", { waitUntil: task => tasks.push(task) });
    assert.deepEqual(calls.map(([name]) => name), ["limit", "issue"]);
    assert.equal(tasks.length, attached);
    release?.();
    await Promise.all(tasks);
  }
});
