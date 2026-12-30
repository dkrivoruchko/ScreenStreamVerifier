import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { isIssuerOrigin } from "../../workers/shared/v1.ts";
import { checkedCalls, dryRunCf, installFakeCf, temporaryDirectory } from "./fake-cf.mjs";

const account = "a".repeat(32);
const issuer = "https://auth.example.org";
const target = ["DEV", account, issuer];
const complete = output => ({ status: "complete", output });
const stopped = { status: "stopped", seq: 42 };
const snapshot = { iss: issuer, seq: 42, stop: true, generation: "11111111-1111-4111-8111-111111111111" };
const inspect = { status: "inspect", seq: 42, ledger: { snapshot, key: "PRIVATE" } };

// Simulate the child waking just before or at the deadline. Check the requested
// delay in the parent because stop.mjs catches errors thrown during polling.
function pollClock(elapsedMs) {
  const source = `
    import timers from "node:timers/promises";
    import { syncBuiltinESMExports } from "node:module";
    let now = 0;
    performance.now = () => now;
    timers.setTimeout = async ms => { console.error("poll", ms); now += ${elapsedMs}; };
    syncBuiltinESMExports();
  `;
  return ["--import", "data:text/javascript," + encodeURIComponent(source)];
}

function run(t, responses, args = target, input = "DEV\n", nodeArgs = []) {
  const dir = temporaryDirectory(t);
  copyFileSync(new URL("../../scripts/stop.mjs", import.meta.url), join(dir, "stop.mjs"));
  installFakeCf(dir, "cf", responses);
  const result = spawnSync(process.execPath, [...nodeArgs, "stop.mjs", ...args], {
    input, cwd: dir, encoding: "utf8", timeout: 10_000,
    env: { PATH: dir, HOME: dir, XDG_CONFIG_HOME: dir, CLOUDFLARE_API_TOKEN: "PRIVATE", CLOUDFLARE_ACCOUNT_ID: "wrong" },
  });
  const calls = checkedCalls(dir, result, account);
  for (const call of calls) {
    assert.equal(call.cwd, realpathSync(dir));
    assert.equal(call.env.XDG_CONFIG_HOME, dir);
    assert.equal(call.env.CI, "true");
    if (call.args[2] === "create") {
      assert.equal(call.args[4], "--body");
      const { instance_id, params } = JSON.parse(call.args[5]);
      call.id = instance_id;
      call.params = params;
    }
  }
  return { ...result, calls };
}

test("the standalone stop and Workers accept the same exact HTTPS origins", t => {
  const label = "a".repeat(63);
  const maxHost = [label, label, label, "b".repeat(61)].join(".");
  const valid = [
    issuer, "https://example.org", "https://verifier.example.org", "https://auth.dev.example.org",
    "https://xn--bcher-kva.example", "https://a-1.cafe", "https://1.0xg", "https://" + maxHost,
  ];
  const invalid = [
    "", "http://example.org", "https://localhost", "https://127.0.0.1", "https://[::1]",
    "https://example.09", "https://example.0x", "https://example.0xff", "https://xn--.example",
    "https://EXAMPLE.org", "https://bücher.example", "https://*.example", "https://a..example",
    "https://-a.example", "https://a-.example", "https://a_b.example", "https://%61.example",
    "https://user@example.org", "https://" + label + "b.example", "https://" + maxHost + "b",
    ...[".", ":443", ":8443", "/", "/path", "?", "#", " ", "\n"].map(suffix => issuer + suffix),
  ];
  // For parser-dependent Punycode, only parity between the standalone script and Worker is portable.
  for (const origin of ["https://xn--a.example", "https://xn--0.example"]) {
    const result = run(t, [], ["DEV", account, origin], "");
    assert.match(result.stderr, isIssuerOrigin(origin) ? /Cancelled/ : /Usage:/, origin);
    assert.deepEqual(result.calls, []);
  }
  for (const [expected, origins] of [[true, valid], [false, invalid]]) {
    for (const origin of origins) {
      assert.equal(isIssuerOrigin(origin), expected, origin);
      // Cancel at the prompt. Invalid origins must fail before confirmation.
      const result = run(t, [], ["DEV", account, origin], "");
      assert.match(result.stderr, expected ? /Cancelled/ : /Usage:/, origin);
      assert.deepEqual(result.calls, []);
    }
  }
});

test("standalone stop sends one approved command, polls, then checks the durable snapshot", t => {
  const result = run(t, [
    "create", { status: "queued" }, complete(JSON.stringify(stopped)),
    "create", complete(inspect),
  ], target, "DEV\n", pollClock(29_999));
  assert.deepEqual(result.stderr.match(/^poll .*$/gm), ["poll 2000"]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Remote stop confirmed at sequence 42/);
  const workflow = "dev-verifier-rotation";
  const stop = result.calls[0];
  const check = result.calls[3];
  assert.deepEqual(stop.params, { kind: "stop", iss: issuer });
  assert.deepEqual(check.params, { kind: "inspect" });
  assert.match(stop.id, /^stop-/);
  assert.match(check.id, /^inspect-/);
  for (const { args } of result.calls) assert.deepEqual(args.slice(0, 2), ["workflows", "instances"]);
  const get = id => ["get", id, "--workflow-name", workflow];
  const create = ({ id, params }) => ["create", workflow, "--body", JSON.stringify({ instance_id: id, params })];
  assert.deepEqual(result.calls.map(call => call.args.slice(2)), [
    create(stop), get(stop.id), get(stop.id), create(check), get(check.id),
  ]);

  const plan = dryRunCf(stop.cwd, account, stop.args);
  assert.equal(plan.method, "POST");
  assert.equal(plan.url, `https://api.cloudflare.com/client/v4/accounts/${account}/workflows/${workflow}/instances`);
  assert.deepEqual(plan.body, { instance_id: stop.id, params: stop.params });
});

test("rejects invalid targets and requires the matching confirmation before sending anything", t => {
  for (const args of [
    ["dev", account, issuer], ["DEV", "bad", issuer],
    ["DEV", account, "https://verifier.."], [...target, "--force"], [...target, "--check", "bad"],
  ]) {
    const result = run(t, [], args);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Usage:/);
    assert.deepEqual(result.calls, []);
  }
  for (const input of ["", "PROD\n"]) {
    const cancelled = run(t, [], target, input);
    assert.equal(cancelled.status, 1);
    assert.match(cancelled.stderr, /Cancelled/);
    assert.deepEqual(cancelled.calls, []);
  }
});

function submitWithoutResponse(t, args, workflow) {
  const failed = run(t, [], args, args[0] + "\n");
  assert.equal(failed.status, 1);
  assert.equal(failed.calls.length, 1);
  const [call] = failed.calls;
  assert.deepEqual(call.args.slice(2, 5), ["create", workflow, "--body"]);
  const id = call.id;
  assert.ok(failed.stderr.includes("--check " + id));
  return id;
}

test("a lost response leaves a checkable ID and never repeats the stop", t => {
  const id = submitWithoutResponse(t, target, "dev-verifier-rotation");
  const check = run(t, [complete(stopped), "create", complete(inspect)], [...target, "--check", id], "");
  assert.equal(check.status, 0);
  assert.deepEqual(check.calls.map(call => call.args[2]), ["get", "create", "get"]);
  assert.deepEqual(check.calls[0].args.slice(3), [id, "--workflow-name", "dev-verifier-rotation"]);
  assert.deepEqual(check.calls[1].params, { kind: "inspect" });
  assert.equal(check.calls[2].args[3], check.calls[1].id);
});

test("unavailable inspection leaves a completed stop unconfirmed until a check of the same ID", t => {
  const failed = run(t, ["create", complete(stopped)]);
  const id = failed.calls[0].id;
  assert.equal(failed.status, 1);
  assert.match(failed.stderr, /Remote stop unconfirmed during inspection/);
  assert.ok(failed.stderr.includes("--check " + id));
  assert.deepEqual(failed.calls.map(call => call.params?.kind ?? call.args[2]), ["stop", "get", "inspect"]);

  const check = run(t, [complete(stopped), "create", complete(inspect)], [...target, "--check", id], "");
  assert.equal(check.status, 0);
  assert.equal(check.calls[0].args[3], id);
  assert.deepEqual(check.calls.map(call => call.params?.kind ?? call.args[2]), ["get", "inspect", "get"]);
});

test("failed PROD submission and lookup give a manual path without submitting twice", t => {
  const prod = ["PROD", account, "https://verifier.example.com"];
  const id = submitWithoutResponse(t, prod, "prod-verifier-rotation");
  const checked = run(t, [], [...prod, "--check", id], "");
  assert.equal(checked.status, 1);
  assert.deepEqual(checked.calls.map(call => call.args), [
    ["workflows", "instances", "get", id, "--workflow-name", "prod-verifier-rotation"],
  ]);
  assert.match(checked.stderr, /restore Cloudflare access/);
  assert.match(checked.stderr, /offline guide before authorizing a new stop/);
  assert.match(checked.stderr, /missing ID alone cannot rule out a delayed stop/);
});

test("a queued instance at the polling deadline stays unconfirmed", t => {
  const result = run(t, ["create", { status: "queued" }], target, "DEV\n", pollClock(30_000));
  assert.deepEqual(result.stderr.match(/^poll .*$/gm), ["poll 2000"]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Remote stop unconfirmed/);
  assert.deepEqual(result.calls.map(call => call.args[2]), ["create", "get"]);
});

test("rejects failed instances, wrong outcomes and inconsistent snapshots", t => {
  const inspected = (change, seq = inspect.seq) => [
    "create", complete(stopped), "create",
    complete({ ...inspect, seq, ledger: { snapshot: { ...snapshot, ...change } } }),
  ];
  const restarted = run(t, inspected({ seq: 1 }, 1));
  assert.equal(restarted.status, 0);
  assert.ok(restarted.stdout.includes("generation " + snapshot.generation));
  function unconfirmed(phase, responses) {
    const result = run(t, responses);
    assert.equal(result.status, 1);
    assert.match(result.stderr, new RegExp("Remote stop unconfirmed during " + phase));
    assert.equal(result.calls.length, responses.length);
  }
  for (const responses of [
    [{ id: "wrong" }], ["create", { status: "errored" }],
    ["create", complete({ ...stopped, status: "busy" })],
  ]) unconfirmed("stop", responses);
  for (const responses of [
    inspected({ generation: "" }), inspected({ seq: 41 }),
    inspected({ stop: false }), inspected({ iss: "https://verifier.other.org" }),
  ]) unconfirmed("inspection", responses);
});
