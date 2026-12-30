import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync, copyFileSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { readBuildOutput } from "@cloudflare/build-output-utils";
import { releaseChecksum } from "../../scripts/release-output.mjs";
import { checkedCalls, dryRunCf, installFakeCf, temporaryDirectory } from "./fake-cf.mjs";
import { assertLogging, observability } from "../shared/logging.mjs";

const account = "0123456789abcdef0123456789abcdef";
const names = {
  dev: { api: "dev-verifier-api", core: "dev-verifier-core", rotation: "dev-verifier-rotation" },
  prod: { api: "prod-verifier-api", core: "prod-verifier-core", rotation: "prod-verifier-rotation" },
};
const iss = "https://auth.example.org";
const other = "https://verifier.other.test";
const first = "11111111-2222-3333-4444-555555555555";
const second = "b".repeat(32);
const currentGeneration = "11111111-1111-4111-8111-111111111111";
const nextGeneration = "22222222-2222-4222-8222-222222222222";
const keyRing = "projects/test-project/locations/global/keyRings/test";
const active = (...ids) => ({
  deployments: [{ strategy: "percentage", versions: ids.map(version_id => ({ version_id, percentage: 100 / ids.length })) }],
});
const json = iss => ({ type: "json", json: { iss } });
const version = (id, controls = iss, policy = iss, { stop = false, generation = currentGeneration, ring = keyRing } = {}) => ({
  id, env: {
    CORE_CONTROLS: { type: "json", json: { iss: controls, stop, generation } },
    POLICY: json(policy), GOOGLE: { type: "json", json: { keyRing: ring } },
    ...(!stop && { SNAPSHOT: { type: "service", service: names.dev.rotation, entrypoint: "Snapshot" } }),
  },
});

// Match the live API representation, which differs from the build manifest.
function liveReads(release, mode, role, options) {
  const { rotation, core } = names[mode];
  const name = names[mode][role];
  const directory = join(release, ".cloudflare/output/v1/workers", role === "api" ? "default" : name);
  const worker = JSON.parse(readFileSync(join(directory, "worker.config.json")));
  const { domains, env } = worker;
  const state = { type: "durable_object_namespace", class_name: "RotationState", namespace_id: "state-id" };
  const rotationVersion = { id: first, env: {
    ISSUER: { type: "plain_text", text: iss }, STATE: state,
    GOOGLE: { type: "json", json: { keyRing: options.currentRing ?? env.GOOGLE?.value.keyRing } },
    READINESS: { type: "service", service: core, entrypoint: "Readiness" },
  } };
  const enabled = role !== "api";
  const settings = {
    name, subdomain: { enabled: false, previews_enabled: false },
    references: { domains: domains.map(hostname => ({ hostname })) },
    logpush: false, tail_consumers: [],
    observability: {
      enabled, redact_query_string: true,
      logs: { enabled, invocation_logs: false, destinations: [], persist: enabled, head_sampling_rate: 1 },
      traces: { enabled: false, destinations: [] },
    },
  };
  const workflow = { name: rotation, script_name: rotation, class_name: "RotationWorkflow", script_deleted: false,
    schedules: [{ cron: "0 * * * *" }] };
  const live = { id: first, main_module: "index.js", env: {},
    compatibility_date: worker.compatibilityDate, compatibility_flags: worker.compatibilityFlags,
    modules: [{ name: "index.js", content_base64: readFileSync(join(directory, "bundle/index.js"), "base64") }] };
  for (const [key, binding] of Object.entries(env)) {
    if (binding.type === "json") live.env[key] = { type: "json", json: binding.value };
    else if (binding.type === "worker") live.env[key] = { type: "service", service: binding.worker, entrypoint: binding.exportName };
    else if (key === "ISSUER") live.env[key] = { type: "plain_text", text: binding.value };
    else if (key === "STATE") live.env[key] = { ...state };
    else if (key === "RATE_LIMIT") live.env[key] = { type: "ratelimit", namespace_id: binding.namespace, simple: binding.simple };
    else if (key === "GOOGLE_MTLS") live.env[key] = { type: "mtls_certificate", certificate_id: binding.id };
    else live.env[key] = {
      type: "federated_credential", provider: binding.provider, workload_identity_provider: binding.workloadIdentityProvider,
      service_account: binding.serviceAccount, audience: binding.audience, scopes: binding.scopes,
    };
  }
  const workflows = { workers: [], pageInfo: { count: 0, total_count: 0, page: 1 } };
  const post = active(first);
  options.changeLive?.({ settings, live, workflow, rotationVersion, workflows, post });
  const reads = {
    [`workers deployments list --worker ${rotation} --per-page 1`]: active(first),
    [`after deploy: workers deployments list --worker ${name} --per-page 1`]: post,
    [`workers versions get ${first} --worker ${rotation}`]: rotationVersion,
    [`workers versions get ${first} --worker ${name} --include modules`]: live,
    ["workers get " + name]: settings,
    ["workflows get " + rotation]: workflow,
    "workflows list --page 1 --per-page 100": workflows,
  };
  if (options.verifySecondVersion) {
    reads[`workers versions get ${second} --worker ${name} --include modules`] = { ...live, id: second };
  }
  return reads;
}

function run(t, responses, options = {}) {
  const dir = temporaryDirectory(t);
  const {
    role = "core", mode = "dev", args = [], target = mode.toUpperCase(), accountArg = account,
    interactive = true, ci = "", deployStatus = 0, release = stage(dir, role, mode, options),
    action, input = target + "\n",
  } = options;
  // Run a copy with only the fake cf binary installed and no access to a real profile.
  for (const path of ["scripts", "workers/core", "workers/rotation", "workers/shared/google", "node_modules/.bin", "node_modules/@cloudflare"]) mkdirSync(join(dir, path), { recursive: true });
  for (const path of ["scripts/live-state.mjs", "workers/core/trust.ts", "workers/shared/log.ts", "scripts/deploy-release.mjs", "scripts/operator.mjs", "scripts/stop.mjs", "scripts/release-output.mjs",
    "workers/rotation/journal.ts", "workers/shared/google/federation.ts", "workers/shared/google/transport.ts",
    "workers/shared/v1.ts", "workers/core/policy.ts", "workers/core/play.ts", "workers/core/crypto.ts"]) {
    copyFileSync(new URL("../../" + path, import.meta.url), join(dir, path));
  }
  const reader = "node_modules/@cloudflare/build-output-utils";
  symlinkSync(join(import.meta.dirname, "../..", reader), join(dir, reader));
  const reads = liveReads(release, mode, role in names[mode] ? role : "core", options);
  if (options.corrupt) writeFileSync(join(release, ".cloudflare/output/unexpected"), "changed");
  installFakeCf(dir, "node_modules/.bin/cf", responses, deployStatus, reads);
  const tty = "for (const s of [process.stdin,process.stdout,process.stderr]) Object.defineProperty(s,'isTTY',{value:true})";
  const cli = action ? ["scripts/operator.mjs", action, target, accountArg, iss,
    ...args.map(arg => arg === "RELEASE" ? release : arg)] :
    ["scripts/deploy-release.mjs", target, role, accountArg, release, ...args];
  const result = spawnSync(process.execPath, [
    ...(interactive ? ["--import", "data:text/javascript," + encodeURIComponent(tty)] : []),
    ...cli,
  ], {
    input, cwd: dir, encoding: "utf8", timeout: 10_000,
    env: { HOME: dir, PATH: dir, CI: ci, CLOUDFLARE_ACCOUNT_ID: "wrong", CLOUDFLARE_CI_OVERRIDE_WORKER_NAME: "wrong", CLOUDFLARE_API_TOKEN: "PRIVATE" },
  });
  const calls = checkedCalls(dir, result, account);
  for (const { args: [command, resource], env, cwd: actual } of calls) {
    const instance = command === "workflows" && resource === "instances";
    assert.equal(env.CLOUDFLARE_CI_OVERRIDE_WORKER_NAME, undefined);
    assert.equal(env.CI, instance ? "true" : undefined);
    const usesStagedDirectory = !instance && (!action || args.includes("RELEASE"));
    assert.equal(actual, realpathSync(usesStagedDirectory ? release : join(dir, "scripts")));
  }
  const commands = calls.filter(call => !call.override).map(call => call.args);
  if (!action && result.status !== 0 && deployStatus === 0 && !options.allowAttempt) {
    for (const args of commands) {
      if (args[0] !== "workflows") assert.equal(args[0], "workers");
      else if (args[2] === "create") assert.deepEqual(JSON.parse(args[5]).params, { kind: "inspect" });
      else assert.equal(args[2], "get");
    }
  }
  return { ...result, commands, reads: calls.filter(call => call.override).map(call => call.args) };
}

function stage(dir, role, mode, { stop = true, args = [], generation = args.includes("--bootstrap") ? null : currentGeneration, dotenv = false, groupReadable, changeWorker }) {
  const release = join(dir, "release");
  mkdirSync(release, { mode: 0o700 });
  if (groupReadable) chmodSync(release, 0o740);
  const out = join(release, ".cloudflare/output/v1");
  if (dotenv) writeFileSync(join(release, ".env"), "CLOUDFLARE_API_TOKEN=PRIVATE");
  const { core, rotation } = names[mode];
  const issuer = { type: "text", value: iss };
  const env = {
    api: {
      ISSUER: issuer,
      ISSUE: { type: "worker", worker: core, exportName: "Issue" },
      RATE_LIMIT: { type: "rate-limit", namespace: mode === "dev" ? "51001" : "51002", simple: { limit: 60, period: 60 } },
    },
    core: {
      CORE_CONTROLS: { type: "json", value: { iss, stop, generation } },
      POLICY: { type: "json", value: { v: 1, iss, packageName: "com.example", signers: [Buffer.alloc(32).toString("base64url")] } },
      GOOGLE: { type: "json", value: { keyRing } },
      GOOGLE_KMS: { type: "federated-credential", provider: "gcp", workloadIdentityProvider: "test-provider",
        scopes: ["https://www.googleapis.com/auth/cloudkms"], audience: "https://iam.googleapis.com/test-provider" },
      ...(!stop && { SNAPSHOT: { type: "worker", worker: rotation, exportName: "Snapshot" } }),
    },
    rotation: {
      ISSUER: issuer,
      GOOGLE: { type: "json", value: { keyRing } },
      READINESS: { type: "worker", worker: core, exportName: "Readiness" },
      STATE: { type: "durable-object", worker: rotation, exportName: "RotationState" },
    },
  };
  for (const [part, name] of Object.entries(names[mode])) {
    const worker = {
      name, compatibilityDate: "2026-12-17", workersDev: false, previewUrls: false, triggers: [],
      ...(part === "core" && { compatibilityFlags: ["webcrypto_modern_algorithms"] }),
      manifest: { type: "partial", mainModule: "index.js", modules: {} },
      observability: observability(part !== "api"),
      domains: part === "api" ? ["auth.example.org"] : [],
      env: { ...env[part], LOG_EVENTS: { type: "json", value: part !== "api" } },
      exports: part === "rotation" ? {
        RotationState: { type: "durable-object", storage: "sqlite" },
        RotationWorkflow: { type: "workflow", name: rotation, schedules: "0 * * * *" },
      } : {},
    };
    if (part === role) changeWorker?.(worker);
    const directory = join(out, "workers", part === "api" ? "default" : name);
    mkdirSync(join(directory, "bundle"), { recursive: true });
    writeFileSync(join(directory, "bundle/index.js"), "export default {}");
    writeFileSync(join(directory, "worker.config.json"), JSON.stringify(worker));
  }
  writeFileSync(join(out, "config.json"), JSON.stringify({ settings: { accountId: account }, buildContext: { mode, isPreview: false } }));
  writeFileSync(join(release, ".cloudflare/release.sha256"), releaseChecksum(release));
  return release;
}

test("invalid build settings never echo private values", t => {
  const dir = temporaryDirectory(t);
  const file = join(dir, "settings");
  writeFileSync(file, "CLOUDFLARE_ACCOUNT_ID=PRIVATE", { mode: 0o600 });
  const result = spawnSync(process.execPath, [
    join(import.meta.dirname, "../../scripts/build-release.mjs"), "DEV", "running", file,
  ], { cwd: dir, env: {}, encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Invalid CLOUDFLARE_ACCOUNT_ID/);
  assert.doesNotMatch(result.stdout + result.stderr, /PRIVATE/);
});

async function checkedBundles(root, mode) {
  const files = readdirSync(join(root, ".cloudflare/output"), { recursive: true });
  assert.ok(!files.some(path => path.endsWith(".map")), "Build emitted a source map");
  const { workers } = await readBuildOutput(root);
  const bundles = {};
  for (const role of Object.keys(names.dev)) {
    const name = mode ? names[mode][role] : "verifier-" + role;
    const { config, bundleDir } = Object.values(workers).find(w => w.config.name === name);
    assertLogging(config, Boolean(mode) && role !== "api");
    // The integration harness loads one executable module per Worker.
    assert.deepEqual(config.manifest.modules, { "index.js": { type: "esm" } });
    const script = readFileSync(join(bundleDir, config.manifest.mainModule));
    assert.ok(!script.includes("sourceMappingURL="), role + " referenced a source map");
    bundles[role] = { script, config };
  }
  return bundles;
}

function buildExample(t, target, state) {
  const dir = temporaryDirectory(t);
  const guide = readFileSync(new URL("../../docs/configuration.md", import.meta.url), "utf8");
  const file = join(dir, "unrelated name.prod");
  const example = /```text\n([\s\S]+?)```/.exec(guide)[1];
  writeFileSync(file, state === "stopped" ? example.replace(/^ISSUER_GENERATION=.*$/m, "") : example, { mode: 0o600 });
  const release = execFileSync(process.execPath, [
    join(import.meta.dirname, "../../scripts/build-release.mjs"), target, state, file,
  ], { cwd: dir, env: {}, encoding: "utf8" }).trim();
  assert.match(release, new RegExp(`^/tmp/${target.toLowerCase()}-verifier-[a-zA-Z0-9]{6}$`));
  t.after(() => rmSync(release, { recursive: true, force: true }));
  return release;
}

test("the three release Workers match the tested code and deploy individually", async t => {
  const release = buildExample(t, "DEV", "running");
  const local = await checkedBundles(join(import.meta.dirname, "../.."));
  const built = await checkedBundles(release, "dev");
  assert.equal(built.core.config.env.CORE_CONTROLS.value.stop, false);
  for (const role of Object.keys(names.dev)) {
    assert.ok(local[role].script.equals(built[role].script), role + " differs from the local Worker under test");
    const ring = built.core.config.env.GOOGLE.value.keyRing;
    const result = run(t, [active(first), version(first, iss, iss, { ring })], { release, role });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.commands.at(-1), ["deploy", "--prebuilt", "--mode", "dev", "--worker", names.dev[role]]);
    assert.match(result.stdout, /Verified active code, bindings and logging/);
    assert.doesNotMatch(result.stdout, /Deployed/);
  }
});

test("bootstrap selects only stopped Core from a complete release", t => {
  const release = buildExample(t, "PROD", "stopped");
  const options = { release, mode: "prod", args: ["--bootstrap"] };
  const empty = { workers: [], pageInfo: { page: 1, count: 0, total_count: 0 } };
  const result = run(t, [empty], options);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.commands.at(-1), ["deploy", "--prebuilt", "--mode", "prod", "--worker", names.prod.core]);

  // A missing auxiliary Worker invalidates the release even when deploying Core.
  rmSync(join(release, ".cloudflare/output/v1/workers", names.prod.rotation, "bundle"), { recursive: true });
  const incomplete = run(t, [empty], options);
  assert.equal(incomplete.status, 1);
  assert.match(incomplete.stderr, /Invalid staged release/);
  assert.deepEqual(incomplete.commands, []);
});

test("a failed deploy warns the operator to inspect live state without retrying", t => {
  const result = run(t, [active(first), version(first)], { role: "rotation", deployStatus: 1 });
  assert.equal(result.status, 1);
  const targets = result.commands.filter(([command]) => command === "deploy").map(command => command.at(-1));
  assert.deepEqual(targets, [names.dev.rotation]);
  assert.match(result.stderr, /Inspect Cloudflare before retrying/);
});

test("check every active Core version before deploying only the requested prebuilt Worker", t => {
  for (const role of ["api", "core", "rotation"]) {
    const current = active(first, second);
    current.deployments.push({ versions: [{ version_id: "inactive" }] });
    const result = run(t, [current, version(first), version(second)], { role, mode: "prod" });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.commands, [
      ["workers", "deployments", "list", "--worker", "prod-verifier-core", "--per-page", "1"],
      ["workers", "versions", "get", first, "--worker", "prod-verifier-core"],
      ["workers", "versions", "get", second, "--worker", "prod-verifier-core"],
      ["deploy", "--prebuilt", "--mode", "prod", "--worker", names.prod[role]],
    ]);
  }
});

test("ordinary Core deployment cannot clear a stop or change a live generation", t => {
  const activeVersions = [active(first, second), version(first), version(second, iss, iss, { stop: true })];
  const rollback = run(t, activeVersions, { generation: nextGeneration });
  assert.equal(rollback.status, 1);
  assert.match(rollback.stderr, /Changing generation/);
  const premature = run(t, activeVersions, { stop: false });
  assert.equal(premature.status, 1);
  assert.match(premature.stderr, /clear an active stop/);
  const safe = run(t, activeVersions);
  assert.equal(safe.status, 0, safe.stderr);
  assert.equal(safe.commands.at(-1)[0], "deploy");
  const bypass = run(t, [], { stop: false, args: ["--resume"] });
  assert.equal(bypass.status, 1);
  assert.deepEqual(bypass.commands, []);
});

test("ordinary deployment cannot change a stopped Core pin, even during bootstrap", t => {
  for (const previous of [null, currentGeneration]) {
    const result = run(t, liveCore(previous), { generation: nextGeneration });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Changing generation requires operator resume/);
    assert.deepEqual(workflowParams(result), []);
  }
});

test("a ring change requires stopped Core on both sides of the migration", t => {
  const changeWorker = worker => { worker.env.GOOGLE.value.keyRing += "-new"; };
  for (const role of ["core", "rotation"]) {
    const live = run(t, liveCore(currentGeneration, false), { role, changeWorker });
    assert.equal(live.status, 1);
    assert.match(live.stderr, /KMS ring mismatch/);
  }
  const early = run(t, liveCore(currentGeneration), { role: "rotation", changeWorker });
  assert.equal(early.status, 1);
  assert.match(early.stderr, /KMS ring mismatch/);
  const stopped = run(t, liveCore(currentGeneration), { changeWorker });
  assert.equal(stopped.status, 1);
  for (const role of ["core", "rotation"]) {
    const ring = role === "core" ? keyRing : keyRing + "-new";
    const options = { role, changeWorker, currentRing: keyRing, args: ["--replace-ring"] };
    const before = [active(first), version(first, iss, iss, { stop: true, ring }), "create"];
    const approved = run(t, [...before, inspection(), ...before.slice(0, 2)], options);
    assert.equal(approved.status, 0, approved.stderr);
    // A refusal must end at inspection. An extra read would also fail when the fake runs out of responses.
    for (const state of [{ stop: false }, { recovered: 1 }, { operation: {} }, { keyRing: undefined }]) {
      const blocked = run(t, [...before, inspection(state)], options);
      assert.equal(blocked.status, 1);
      assert.equal(blocked.commands.length, 4);
    }
    if (role === "rotation") {
      const beforeCoreMove = run(t, [...liveCore(currentGeneration), "create", inspection()], options);
      assert.equal(beforeCoreMove.status, 1);
      assert.equal(beforeCoreMove.commands.length, 4);
    }
  }
});

const complete = output => ({ status: "complete", output });
const published = seq => complete({ status: "published", seq });
const windowStart = Math.floor(Date.now() / 1000) - 60;
const liveCore = (generation, stop = true) => [active(first), version(first, iss, iss, { stop, generation })];
function inspection({ seq = 42, stop = true, generation = currentGeneration, recovered, highest = 1, ...ledger } = {}) {
  const keys = stop && !recovered ? [] : [{
    version: 1, pub: Buffer.alloc(1312).toString("base64url"), start: windowStart, end: windowStart + 3600,
  }];
  return complete({
    status: "inspect", seq,
    ledger: { schema: 3, snapshot: { v: 1, iss, seq, stop, generation, keys }, keyRing, highest, recovered, pendingDisable: [], ...ledger },
  });
}
const workflowParams = result => result.commands.filter(([command, , verb]) => command === "workflows" && verb === "create")
  .map(command => JSON.parse(command[5]).params);

test("operator stop attempts both independent stops and checks active Core after deployment", t => {
  const options = { action: "stop", args: ["RELEASE"], generation: nextGeneration };
  const workflows = ["create", complete({ status: "stopped", seq: 42 }), "create", inspection({ generation: nextGeneration })];
  const workers = [...liveCore(nextGeneration, false), ...liveCore(nextGeneration)];
  const success = run(t, { workflows, workers }, options);
  assert.equal(success.status, 0, success.stderr);
  assert.match(success.stdout, /Remote stop confirmed/);
  assert.match(success.stdout, /Core confirmed on every active version with stop=true and generation=22222222/);
  assert.deepEqual(workflowParams(success), [{ kind: "stop", iss }, { kind: "inspect" }]);

  const remoteFailed = run(t, { workflows: [], workers }, options);
  assert.equal(remoteFailed.status, 1);
  assert.match(remoteFailed.stderr, /Remote stop unconfirmed/);
  assert.match(remoteFailed.stdout, /Core confirmed/);
  const wrongGeneration = run(t, { workflows, workers }, { ...options, generation: currentGeneration });
  assert.equal(wrongGeneration.status, 1);
  assert.match(wrongGeneration.stderr, /Core stop unconfirmed/);
  assert.match(wrongGeneration.stdout, /Remote stop confirmed/);
  assert.ok(!wrongGeneration.commands.some(([command]) => command === "deploy"));
  const declined = run(t, { workflows, workers: [...liveCore(nextGeneration, false), ...liveCore(nextGeneration, false)] }, options);
  assert.equal(declined.status, 1);
  assert.match(declined.stderr, /Core stop unconfirmed/);
  assert.match(declined.stdout, /Remote stop confirmed/);
});

test("remote stop keeps polling while the first Core read is pending", t => {
  const [deployment, runningCore] = liveCore(currentGeneration, false);
  const workers = [{ afterSecondPoll: deployment }, runningCore, ...liveCore(currentGeneration)];
  const workflows = ["create", { status: "queued" }, complete({ status: "stopped", seq: 42 }), "create", inspection()];
  const result = run(t, { workflows, workers }, { action: "stop", args: ["RELEASE"] });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Remote stop confirmed/);
  assert.match(result.stdout, /Core confirmed/);
});

test("operator status reports both live controls without publishing anything", t => {
  const state = run(t, { workers: liveCore(currentGeneration), workflows: ["create", inspection({ generation: nextGeneration })] }, { action: "status" });
  assert.equal(state.status, 0, state.stderr);
  assert.match(state.stdout, /Core .* stop=true  generation=11111111/);
  assert.match(state.stdout, /Rotation  stop=true  generation=22222222.*  sequence=42/);
  assert.deepEqual(workflowParams(state), [{ kind: "inspect" }]);
});

test("the pinned CLI plans the deployment and Workflow reads offline", t => {
  const dir = temporaryDirectory(t);
  const { core, rotation } = names.dev;
  const onlyCore = { workers: [{ name: core }], pageInfo: { page: 1, total_count: 1, count: 1 } };
  const bootstrap = run(t, [onlyCore, ...liveCore(null)], { args: ["--bootstrap"], role: "rotation" });
  assert.equal(bootstrap.status, 0, bootstrap.stderr);
  const status = run(t, { workers: liveCore(null), workflows: ["create", inspection()] }, { action: "status" });
  assert.equal(status.status, 0, status.stderr);
  const instance = status.commands.find(args => args[1] === "instances" && args[2] === "get");
  const page = { page: "1", per_page: "100" };
  // Replay the arguments actually sent to the fake, including both forms of the version read.
  const [listWorkers, deployments, version] = bootstrap.commands;
  const [listWorkflows, latest, code, settings, workflow] = bootstrap.reads;
  for (const [args, path, query] of [
    [listWorkers, "workers/workers", { ...page, order_by: "name" }],
    [listWorkflows, "workflows", page],
    [deployments, `workers/scripts/${core}/deployments`, { per_page: "1" }],
    [version, `workers/workers/${core}/versions/${first}`],
    [latest, `workers/scripts/${rotation}/deployments`, { per_page: "1" }],
    [code, `workers/workers/${rotation}/versions/${first}`, { include: "modules" }],
    [settings, `workers/workers/${rotation}`],
    [workflow, `workflows/${rotation}`],
    [instance, `workflows/${rotation}/instances/${instance[3]}`],
  ]) {
    const plan = dryRunCf(dir, account, args);
    assert.equal(plan.method, "GET");
    assert.equal(plan.url, `https://api.cloudflare.com/client/v4/accounts/${account}/${path}`);
    assert.deepEqual(plan.query, query);
  }
});

test("recover uses the inspected generation even when publication restarts the sequence", t => {
  const options = { action: "recover", args: ["--reconciled"] };
  const ready = inspection({ seq: 2, generation: nextGeneration, recovered: 1 });
  for (const [pin, generation, state] of [
    [null, currentGeneration, { highest: 0, keyRing: undefined }],
    [currentGeneration, currentGeneration, { keyRing: keyRing + "-lost" }],
    [currentGeneration, nextGeneration, { operation: { kind: "recover", version: 1 } }],
  ]) {
    const seq = state.operation ? 1 : 42;
    const result = run(t, [
      ...liveCore(pin), "create", inspection({ seq, generation, ...state }), ...liveCore(pin),
      "create", published(2), "create", ready,
    ], options);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.stdout.includes("ISSUER_GENERATION=" + nextGeneration));
    assert.ok(result.stdout.includes(`generation=${generation}  sequence=${seq}  recovery ring=${keyRing}\nType DEV`));
    assert.deepEqual(workflowParams(result), [
      { kind: "inspect" }, { kind: "recover", iss, seq, generation, localStop: true, reconciled: true, keyRing }, { kind: "inspect" },
    ]);
  }
  const completed = run(t, [...liveCore(currentGeneration), "create", ready], options);
  assert.equal(completed.status, 0, completed.stderr);
  assert.deepEqual(workflowParams(completed), [{ kind: "inspect" }]);
  const running = run(t, liveCore(currentGeneration, false), options);
  assert.equal(running.status, 1);
  assert.deepEqual(workflowParams(running), []);
  for (const state of [inspection({ stop: false }), complete({ status: "missing", seq: 0 })]) {
    const blocked = run(t, [...liveCore(currentGeneration), "create", state], options);
    assert.equal(blocked.status, 1);
    assert.equal(blocked.commands.length, 4);
    assert.deepEqual(workflowParams(blocked), [{ kind: "inspect" }]);
  }
  const legacy = run(t, [], { ...options, args: ["--reconciled", "--first"] });
  assert.equal(legacy.status, 1);
  assert.deepEqual(legacy.commands, []);
});

test("recovery only submits the inspected revision after confirmation and a stable Core check", t => {
  const options = { action: "recover", args: ["--reconciled"] };
  const checked = [...liveCore(currentGeneration), "create", inspection()];
  const cancelled = run(t, checked, { ...options, input: "no\n" });
  assert.equal(cancelled.status, 1);
  assert.match(cancelled.stderr, /Cancelled/);
  assert.deepEqual(workflowParams(cancelled), [{ kind: "inspect" }]);
  const changed = run(t, [...checked, ...liveCore(nextGeneration)], options);
  assert.equal(changed.status, 1);
  assert.deepEqual(workflowParams(changed), [{ kind: "inspect" }]);
  const stale = run(t, [...checked, ...liveCore(currentGeneration), "create", { status: "errored" }], options);
  assert.equal(stale.status, 1);
  assert.deepEqual(workflowParams(stale), [
    { kind: "inspect" }, { kind: "recover", iss, seq: 42, generation: currentGeneration, localStop: true, reconciled: true, keyRing },
  ]);
});

const resumeOptions = { action: "resume", args: ["RELEASE"], stop: false, generation: nextGeneration };
const ready = ["create", inspection({ generation: nextGeneration, recovered: 1, seq: 2 })];
const running = liveCore(nextGeneration, false);
const cleared = ["create", inspection({ seq: 3, stop: false, generation: nextGeneration })];
const resumeFrom = pin => [...liveCore(pin), ...ready, ...liveCore(pin), null, ...running];

test("resume deploys running Core once under the remote stop and clears it last", t => {
  for (const pin of [null, currentGeneration]) {
    const result = run(t, [...resumeFrom(pin), "create", published(3), ...cleared, ...running], resumeOptions);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(workflowParams(result), [
      { kind: "inspect" }, { kind: "clear", iss, seq: 2, coreRunning: true, generation: nextGeneration, keyRing },
      { kind: "inspect" },
    ]);
    assert.deepEqual(result.commands.map(args => args[0] === "workers" ? args[1] : args[0]), [
      "deployments", "versions", "workflows", "workflows", "deployments", "versions", "deploy",
      "deployments", "versions", "workflows", "workflows", "workflows", "workflows", "deployments", "versions",
    ]);
    assert.match(result.stdout, /Remote stop cleared/);
  }
});

test("resume never deploys over a new stop, unverified recovery or concurrent Core change", t => {
  const invalid = run(t, [], { ...resumeOptions, changeWorker: w => { w.env.POLICY.value.signers = []; } });
  assert.equal(invalid.status, 1);
  assert.deepEqual(invalid.commands, []);
  for (const responses of [
    liveCore(nextGeneration),
    liveCore(currentGeneration, false),
    [...liveCore(currentGeneration), ...cleared],
    [...liveCore(currentGeneration), "create", inspection({ generation: nextGeneration })],
    [...liveCore(currentGeneration), "create", inspection({ generation: currentGeneration, recovered: 1 })],
    [...liveCore(currentGeneration), "create", inspection({ generation: nextGeneration, recovered: 1, keyRing: keyRing + "-other" })],
    [...liveCore(currentGeneration), ...ready, ...liveCore(nextGeneration)],
    [...running, "create", inspection({ generation: nextGeneration, seq: 3 })],
  ]) {
    const refused = run(t, responses, resumeOptions);
    assert.equal(refused.status, 1);
    assert.equal(refused.commands.length, responses.length);
    assert.match(refused.stderr, /Resume unconfirmed/);
    assert.ok(refused.commands.every(([verb]) => verb !== "deploy"));
    assert.ok(workflowParams(refused).every(({ kind }) => kind === "inspect"));
  }
});

test("resume accepts the implicit and explicit default service environment on active Core versions", t => {
  const explicit = version(second, iss, iss, { generation: nextGeneration });
  explicit.env.SNAPSHOT.environment = "production";
  const live = [active(first, second), running[1], explicit];
  const result = run(t, [...live, ...ready, ...live, active(first, second), "create", published(3), ...cleared, ...live],
    { ...resumeOptions, verifySecondVersion: true });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(workflowParams(result).map(({ kind }) => kind), ["inspect", "clear", "inspect"]);
});

test("a failed deploy or wrong live Core binding never clears the remote stop", t => {
  const before = resumeFrom(currentGeneration).slice(0, -2);
  const otherVersion = () => version(second, iss, iss, { generation: nextGeneration });
  for (const binding of [undefined, { service: names.prod.rotation }, { entrypoint: "Other" },
    { environment: "other" }, { environment: null }]) {
    const another = otherVersion();
    another.env.SNAPSHOT = binding && { ...another.env.SNAPSHOT, ...binding };
    const result = run(t, [...before, active(first, second), running[1], another], resumeOptions);
    assert.equal(result.status, 1);
    assert.deepEqual(workflowParams(result), [{ kind: "inspect" }]);
  }
  for (const [live, deployStatus] of [[running, 1], [liveCore(nextGeneration), 0], [liveCore(currentGeneration, false), 0]]) {
    const result = run(t, [...before, ...live], { ...resumeOptions, deployStatus });
    assert.equal(result.status, 1);
    assert.deepEqual(workflowParams(result), [{ kind: "inspect" }]);
  }
});

test("interrupted resume verifies running Core without redeploying and inspects a lost clear response", t => {
  const before = [...running, ...ready, ...running, active(first)];
  const success = run(t, [...before, null, ...cleared, ...running], resumeOptions);
  assert.equal(success.status, 0, success.stderr);
  assert.match(success.stderr, /Clear receipt unconfirmed/);
  assert.ok(success.commands.every(([verb]) => verb !== "deploy"));
  assert.deepEqual(workflowParams(success).map(({ kind }) => kind), ["inspect", "clear", "inspect"]);
  for (const after of [
    ["create", { status: "errored" }, ...ready],
    ["create", published(3), "create", inspection({ seq: 4, stop: false, generation: nextGeneration })],
    ["create", published(3), "create", inspection({ seq: 3, generation: nextGeneration })],
    ["create", published(3), ...cleared, ...liveCore(nextGeneration)],
  ]) {
    const failed = run(t, [...before, ...after], resumeOptions);
    assert.equal(failed.status, 1);
    assert.deepEqual(workflowParams(failed).map(({ kind }) => kind), ["inspect", "clear", "inspect"]);
    assert.ok(failed.commands.every(([verb]) => verb !== "deploy"));
  }
});

test("mismatches, inconsistent bindings, incomplete traffic and unknown reads never deploy", t => {
  for (const bad of [version(second, other), version(second, iss, other)]) {
    const result = run(t, [active(first, second), version(first), bad]);
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(iss) && result.stderr.includes(other));
  }
  function rejectLookup(responses) {
    const result = run(t, responses);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Cannot verify the active Core issuer/);
    assert.equal(result.commands[0][1], "deployments");
  }
  const unknown = active(first);
  unknown.deployments[0].strategy = "unknown";
  for (const responses of [
    [], [{ deployments: [] }], [active()], [active("latest")], [active(first)], [active(first), version(second)],
    [active(first), { id: first, env: {} }], [active(first), version(first, "PRIVATE")],
    [active(first, first), version(first), version(first)], [unknown, version(first)],
  ]) rejectLookup(responses);
  for (const shares of [[50], [100.000000001], [0.001, 99.999]]) {
    const versions = shares.map((percentage, i) => ({ version_id: [first, second][i], percentage }));
    const current = { deployments: [{ strategy: "percentage", versions }] };
    rejectLookup([current, version(first), version(second)]);
  }
});

test("bootstrap requires stopped Core and successful absence of every target role on every page", t => {
  const page = (workers, page, total_count = 101, info) => ({ workers, pageInfo: { page, count: workers.length, total_count, ...info } });
  const full = page(Array.from({ length: 100 }, (_, i) => ({ name: "other-" + i })), 1);
  const last = page([{ name: "prod-verifier-core" }], 2, 101, { per_page: 100, total_pages: 2 });
  const bootstrap = { args: ["--bootstrap"] };
  for (const info of [{}, { total_pages: 0 }, { total_pages: 1 }]) {
    assert.equal(run(t, [page([], 1, 0, info)], bootstrap).status, 0);
  }
  const ok = run(t, [full, last], bootstrap);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.commands[1][ok.commands[1].indexOf("--page") + 1], "2");
  assert.equal(ok.commands.at(-1)[0], "deploy");
  for (const [mode, workers] of Object.entries(names)) {
    for (const name of Object.values(workers)) {
      const conflict = run(t, [full, page([{ name }], 2)], { ...bootstrap, mode });
      assert.equal(conflict.status, 1);
      assert.match(conflict.stderr, /Cannot confirm first deployment/);
      assert.equal(conflict.commands.length, 2);
    }
  }
  for (const replies of [
    [], [full], [full, full], [[]], [page([], 1)], [page([{}], 1, 1)], [{}],
    [page([], 1, 0, { total_pages: 2 })], [page([], 1, 0, { per_page: "100" })],
    [page(full.workers, 1, 101, { total_pages: 1 }), last], [full, page(last.workers, 2, 101, { total_pages: 3 })],
  ]) {
    const result = run(t, replies, bootstrap);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Cannot confirm first deployment/);
    assert.equal(result.commands[0][1], "list");
  }
  for (const patch of [{ role: "api" }, { generation: currentGeneration }, { stop: false }]) {
    const result = run(t, [page([], 1, 0)], { ...bootstrap, ...patch });
    assert.equal(result.status, 1);
    assert.match(result.stderr, patch.role ? /Usage:/ : /Invalid staged release/);
    assert.deepEqual(result.commands, []);
  }
});

test("invalid arguments, unattended deployment and unsafe staging fail before any cf call", t => {
  for (const [error, attempts] of [
    [/Usage:/, [{ role: "all" }, { args: ["--force"] }]],
    [/interactive terminal/, [{ interactive: false }, { ci: "true" }]],
    [/Invalid staged release/, [
      { accountArg: "b".repeat(32) }, { target: "PROD" }, { corrupt: true }, { dotenv: true }, { groupReadable: true },
    ]],
  ]) {
    for (const options of attempts) {
      const result = run(t, [], options);
      assert.equal(result.status, 1);
      assert.match(result.stderr, error);
      assert.deepEqual(result.commands, []);
    }
  }
});

test("staged routing, authority and privacy changes fail before any cf call", t => {
  const current = [active(first), version(first)];
  for (const [role, mutations] of Object.entries({
    api: {
      "duplicate Core name": w => { w.name = names.dev.core; },
      "wrong hostname": w => { w.domains = ["other.test"]; },
      "admission access": w => { w.env.ISSUE.exportName = "Admission"; },
      "PROD rate namespace": w => { w.env.RATE_LIMIT.namespace = "51002"; },
      "public event logging": w => { w.env.LOG_EVENTS.value = true; },
      "Issues monitoring": w => { w.observability.issues.enabled = true; },
      "public observability": w => { w.observability = observability(true); },
      "live defaults in staged API": w => {
        w.observability.logs.invocationLogs = true;
        w.observability.redactQueryString = false;
      },
    },
    core: {
      "workers.dev access": w => { w.workersDev = true; },
      "preview URLs": w => { w.previewUrls = true; },
      "external trigger": w => { w.triggers = [{ type: "fetch", pattern: "auth.example.org/*" }]; },
      "different policy issuer": w => { w.env.POLICY.value.iss = other; },
      "PROD snapshot": w => { w.env.SNAPSHOT.worker = names.prod.rotation; },
      "journal access": w => { w.env.SNAPSHOT.exportName = "RotationState"; },
      "missing observability switch": w => { delete w.observability.enabled; },
      "unredacted query": w => { w.observability.redactQueryString = false; },
      "invocation metadata": w => { w.observability.logs.invocationLogs = true; },
      "external logs": w => { w.observability.logs.destinations = ["other"]; },
      "logpush": w => { w.logpush = true; },
      "tail consumer": w => { w.tailConsumers = [{ service: "other" }]; },
      "streaming tail": w => { w.experimental = { streamingTailConsumers: [{ service: "other" }] }; },
      "metadata override": w => { w.unsafe = { metadata: { logpush: true } }; },
    },
    rotation: {
      "issuance access": w => { w.env.READINESS.exportName = "Issue"; },
      "journal deletion": w => { w.exports.RotationState = { type: "durable-object", state: "deleted" }; },
      "wrong state binding": w => { w.env.STATE.exportName = "Snapshot"; },
      "missing workflow schedule": w => { delete w.exports.RotationWorkflow.schedules; },
      "unexpected workflow schedule": w => { w.exports.RotationWorkflow.schedules = "* * * * *"; },
      "disabled logs": w => { w.observability.logs.enabled = false; },
      "ephemeral logs": w => { w.observability.logs.persist = false; },
      "traces": w => { w.observability.traces.enabled = true; },
      "missing events": w => { w.env.LOG_EVENTS.value = false; },
    },
  })) {
    const control = run(t, current, { role, stop: false });
    assert.equal(control.status, 0, control.stderr);
    for (const [name, changeWorker] of Object.entries(mutations)) {
      const result = run(t, current, { role, stop: false, changeWorker });
      assert.equal(result.status, 1, name);
      assert.match(result.stderr, /Invalid staged release/, name);
      assert.deepEqual(result.commands, [], name);
    }
  }
});

test("bootstrap refuses an existing Workflow or journal and only adds Rotation to pristine Core", t => {
  const empty = { workers: [], pageInfo: { page: 1, total_count: 0, count: 0 } };
  const bootstrap = { args: ["--bootstrap"] };
  const conflict = run(t, [empty], { ...bootstrap, changeLive({ workflows }) {
    workflows.workers.push({ name: names.dev.rotation });
    workflows.pageInfo.count = workflows.pageInfo.total_count = 1;
  } });
  assert.equal(conflict.status, 1);
  assert.ok(conflict.reads.some(([command]) => command === "workflows"));
  const noJournalConfirmation = run(t, [empty], { ...bootstrap, input: "no\n" });
  assert.equal(noJournalConfirmation.status, 1);
  const onlyCore = { workers: [{ name: names.dev.core }], pageInfo: { page: 1, total_count: 1, count: 1 } };
  for (const [pin, expected] of [[currentGeneration, 1], [null, 0]]) {
    const result = run(t, [onlyCore, ...liveCore(pin)], { ...bootstrap, role: "rotation" });
    assert.equal(result.status, expected, result.stderr);
  }
});

test("ordinary Rotation deploy refuses a different issuer, state owner or ring before upload", t => {
  for (const change of [
    env => { env.ISSUER.text = other; },
    env => { env.GOOGLE.json.keyRing += "-other"; },
    env => { env.STATE.script_name = names.prod.rotation; },
    env => { delete env.STATE.namespace_id; },
    env => { env.READINESS.service = names.prod.core; },
  ]) {
    const result = run(t, liveCore(currentGeneration), {
      role: "rotation", changeLive: ({ rotationVersion }) => change(rotationVersion.env),
    });
    assert.equal(result.status, 1);
    assert.ok(!result.commands.some(([command]) => command === "deploy"));
  }
});

test("each attempt reads back serving code, controls, privacy, routing and schedule without retrying", t => {
  for (const [role, changeLive] of [
    ["api", ({ settings }) => { settings.observability.logs.invocation_logs = true; }],
    ["api", ({ settings }) => { settings.observability.issues = { enabled: true }; }],
    ["api", ({ live }) => { live.env.RATE_LIMIT.simple.mitigation_timeout = 60; }],
    ["api", ({ settings }) => { settings.references.domains = []; }],
    ["api", ({ settings }) => { settings.streaming_tail_consumers = [{ service: "other" }]; }],
    ["api", ({ live }) => { live.compatibility_date = "2025-01-01"; }],
    ["api", ({ live }) => { live.compatibility_flags = ["nodejs_compat"]; }],
    ["core", ({ live }) => { delete live.compatibility_flags; }],
    ["api", ({ live }) => { live.env.ISSUE.entrypoint = "Admission"; }],
    ["api", ({ post }) => { post.deployments[0].versions[0].percentage = 99; }],
    ["core", ({ live }) => { live.env.GOOGLE_KMS.service_account = "unexpected@example.org"; }],
    ["core", ({ live }) => { live.modules[0].content_base64 = "PRIVATE"; }],
    ["core", ({ live }) => { live.env.CORE_CONTROLS.json.generation = nextGeneration; }],
    ["core", ({ settings }) => { delete settings.observability.redact_query_string; }],
    ["rotation", ({ live }) => { live.env.STATE.namespace_id = "replacement"; }],
    ["rotation", ({ workflow }) => { workflow.schedules = []; }],
    ["rotation", ({ workflow }) => { workflow.script_deleted = null; }],
    ["rotation", ({ workflow }) => { workflow.script_deleted = "false"; }],
    ["rotation", ({ workflow }) => { workflow.script_deleted = true; }],
  ]) {
    const result = run(t, liveCore(currentGeneration), { role, changeLive, allowAttempt: true });
    assert.equal(result.status, 1, role);
    assert.equal(result.commands.filter(([command]) => command === "deploy").length, 1);
    assert.match(result.stderr, /Inspect Cloudflare/);
  }
  const failed = run(t, liveCore(currentGeneration), { role: "api", deployStatus: 1 });
  assert.equal(failed.status, 1);
  assert.ok(failed.reads.some(args => args.includes("modules")));
  assert.ok(failed.reads.some(args => args[1] === "get"));
  for (const changeLive of [
    ({ settings }) => { settings.logpush = true; },
    ({ settings }) => { settings.observability.issues = { enabled: true }; },
  ]) {
    const unverified = run(t, resumeFrom(currentGeneration), { ...resumeOptions, changeLive });
    assert.equal(unverified.status, 1);
    assert.deepEqual(workflowParams(unverified), [{ kind: "inspect" }]);
  }
});

test("only the API with collection off can report Cloudflare's default pair of logging flags", t => {
  function withDefaults(role, change) {
    return run(t, liveCore(currentGeneration), {
      role, allowAttempt: true, changeLive: ({ settings }) => {
        const { observability } = settings;
        observability.logs.invocation_logs = true;
        observability.redact_query_string = false;
        change?.(observability, settings);
      },
    });
  }
  const defaults = withDefaults("api");
  assert.equal(defaults.status, 0, defaults.stderr);
  assert.match(defaults.stderr, /Streaming tail consumers were not reported/);
  for (const role of ["core", "rotation"]) {
    const result = withDefaults(role);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Inspect Cloudflare/);
  }
  for (const change of [
    o => { o.enabled = true; },
    o => { o.logs.enabled = true; },
    o => { o.traces.enabled = true; },
    o => { o.issues = { enabled: true }; },
    o => { o.logs.destinations = ["other"]; },
    o => { o.traces.destinations = ["other"]; },
    (_, s) => { s.logpush = true; },
    (_, s) => { s.tail_consumers = [{ name: "other" }]; },
    (_, s) => { s.streaming_tail_consumers = [{ name: "other" }]; },
    o => { o.logs.invocation_logs = false; },
    o => { o.redact_query_string = true; },
    o => { delete o.logs.invocation_logs; },
    o => { delete o.redact_query_string; },
    o => { o.logs.invocation_logs = null; },
    o => { o.redact_query_string = null; },
    o => { o.logs.invocation_logs = "true"; },
    o => { o.redact_query_string = 0; },
  ]) {
    const result = withDefaults("api", change);
    assert.equal(result.status, 1, String(change));
    assert.match(result.stderr, /Inspect Cloudflare/);
  }
});

test("readback accepts omitted destinations but rejects invalid or configured exports", t => {
  for (const role of ["core", "rotation"]) {
    const result = run(t, liveCore(currentGeneration), {
      role, changeLive: ({ settings: { observability } }) => {
        delete observability.logs.destinations;
        delete observability.traces.destinations;
      },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(workflowParams(result), []);
  }
  for (const field of ["logs", "traces"]) {
    for (const destinations of [null, {}, ["PRIVATE"]]) {
      const result = run(t, liveCore(currentGeneration), {
        allowAttempt: true, changeLive: ({ settings }) => { settings.observability[field].destinations = destinations; },
      });
      assert.equal(result.status, 1);
      assert.match(result.stderr, /Inspect Cloudflare/);
    }
  }
});

test("an omitted script_deleted requires a new inspection of the expected Rotation journal", t => {
  const missing = complete({ status: "missing", seq: 0 });
  const otherIssuer = inspection();
  otherIssuer.output.ledger.snapshot.iss = other;
  const onlyCore = { workers: [{ name: names.dev.core }], pageInfo: { page: 1, total_count: 1, count: 1 } };
  for (const [bootstrap, response, expected] of [
    [false, inspection({ stop: false }), 0], [false, inspection(), 0],
    [false, missing, 1], [false, otherIssuer, 1], [false, inspection({ schema: 2 }), 1],
    [false, inspection({ generation: "PRIVATE" }), 1], [false, { status: "errored" }, 1],
    [true, missing, 0], [true, inspection(), 1], [true, complete({ status: "missing", seq: 1 }), 1],
    [true, complete({ status: "missing", seq: 0, ledger: {} }), 1],
  ]) {
    const workers = bootstrap ? [onlyCore, ...liveCore(null)] : liveCore(currentGeneration);
    const result = run(t, { workers, workflows: ["create", response] }, {
      role: "rotation", args: bootstrap ? ["--bootstrap"] : [], allowAttempt: true,
      changeLive: ({ workflow }) => { delete workflow.script_deleted; },
    });
    assert.equal(result.status, expected, result.stderr);
    assert.deepEqual(workflowParams(result), [{ kind: "inspect" }]);
    assert.equal(result.commands.at(-3)[0], "deploy");
    assert.equal(result.commands.at(-2)[3], names.dev.rotation);
  }
});

test("readback accepts disabled Issues and the API defaults", t => {
  for (const issues of [null, {}, { enabled: false }]) {
    const result = run(t, liveCore(currentGeneration), {
      changeLive: ({ settings }) => { settings.observability.issues = issues; },
    });
    assert.equal(result.status, 0, result.stderr);
  }
});

test("X.509 readback checks the role's certificate and flags missing streaming tail evidence", t => {
  for (const role of ["core", "rotation"]) {
    const changeWorker = ({ env }) => {
      delete env.GOOGLE_KMS;
      env.GOOGLE.value.profile = "x509";
      env.GOOGLE_MTLS = { type: "mtls-certificate", id: role + "-certificate" };
    };
    const result = run(t, liveCore(currentGeneration), { role, changeWorker });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /Streaming tail consumers were not reported/);
    const wrong = run(t, liveCore(currentGeneration), {
      role, changeWorker, allowAttempt: true,
      changeLive: ({ live }) => { live.env.GOOGLE_MTLS.certificate_id = "unexpected-certificate"; },
    });
    assert.equal(wrong.status, 1);
    assert.match(wrong.stderr, /Inspect Cloudflare/);
  }
});
