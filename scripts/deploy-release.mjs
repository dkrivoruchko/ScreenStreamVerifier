import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { parsePolicy } from "../workers/core/policy.ts";
import { parseCoreControls } from "../workers/core/trust.ts";
import { isIssuerOrigin, parseSnapshot } from "../workers/shared/v1.ts";
import { deployArgs, readRelease, releaseChecksum, workerNames } from "./release-output.mjs";
import { IssuerMismatch, activeCore, activeRotation, checkBootstrap, verifyDeployment } from "./live-state.mjs";
import { cloudEnv, confirm, workflowClient } from "./stop.mjs";

const exec = promisify(execFile);
export const executable = join(import.meta.dirname, "../node_modules/.bin/cf");
export const cliPath = `${dirname(process.execPath)}:/usr/bin:/bin`;

export function canDeploy() {
  // cf can overwrite conflicting domains and DNS records without prompting when stdout is redirected.
  return process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY && !process.env.CI;
}

export function releaseTarget({ target, account, directory }) {
  const mode = target.toLowerCase();
  const names = workerNames(mode);
  const cwd = directory === undefined ? import.meta.dirname : resolve(directory);
  const env = cloudEnv(account, cliPath);
  // Do not block Workflow polling when a Core stop runs alongside the remote stop.
  async function readCloud(...args) {
    const { stdout, stderr } = await exec(executable, args, {
      cwd, env, encoding: "utf8", timeout: 30_000, killSignal: "SIGKILL", maxBuffer: 8 * 1024 * 1024,
    });
    const data = JSON.parse(stdout);
    // cf 1.4 prints pagination metadata separately from the unwrapped response.
    const info = /^result_info: (.+)$/m.exec(stderr);
    return { data, pageInfo: info && JSON.parse(info[1]) };
  }

  function verify(staged, namespace, bootstrap = false) {
    const { inspect } = workflowClient({ target, issuer: staged.issuer, account, executable, path: cliPath });
    return verifyDeployment(readCloud, staged, namespace, { inspect, bootstrap });
  }

  return {
    stage: role => validateStagedWorker(cwd, mode, account, names, role),
    checkBootstrap: role => checkBootstrap(readCloud, names, role),
    activeCore: issuer => activeCore(readCloud, names, issuer),
    activeRotation: (issuer, keyRing) => activeRotation(readCloud, names, issuer, keyRing),
    verify,
    async deploy(role, staged, namespace, bootstrap = false) {
      assert.ok(canDeploy());
      assert.deepEqual(await validateStagedWorker(cwd, mode, account, names, role), staged);
      let status;
      try {
        const child = spawn(executable, deployArgs(mode, names[role]), { cwd, env, stdio: "inherit" });
        [status] = await once(child, "close");
      } finally {
        // A declined prompt can exit successfully. A failed command may have changed live state.
        const versions = await verify(staged, namespace, bootstrap);
        console.log(`Verified active code, bindings and logging for ${names[role]}: ${versions}`);
        console.log("Check routing, DNS and Google access independently. See docs/deployment.md.");
      }
      assert.equal(status, 0);
    },
  };
}

export function readyRecovery(ledger, issuer, keyRing, generation, stopped) {
  assert.equal(ledger?.schema, 3);
  assert.ok(typeof keyRing === "string" && keyRing && ledger.keyRing === keyRing);
  const snapshot = parseSnapshot(ledger.snapshot, issuer);
  assert.equal(snapshot.stop, stopped);
  assert.equal(snapshot.generation, generation);
  assert.equal(ledger.recovered, stopped ? 1 : undefined);
  const [key] = snapshot.keys;
  const now = Date.now() / 1000;
  assert.ok(snapshot.keys.length === 1 && key.version === 1 && key.start <= now && now < key.end);
  return snapshot;
}

async function validateStagedWorker(cwd, mode, account, names, role) {
  // Only use the private, source-free output. cf must not discover a local .env or project config.
  const root = lstatSync(cwd);
  assert.ok(root.isDirectory() && !(root.mode & 0o077));
  assert.deepEqual(readdirSync(cwd), [".cloudflare"]);
  assert.ok(!readdirSync(cwd, { recursive: true, withFileTypes: true }).some(file => file.isSymbolicLink()));
  const release = await readRelease(cwd, mode, account);
  assert.equal(releaseChecksum(cwd), readFileSync(join(cwd, ".cloudflare/release.sha256"), "utf8"));
  const { worker, modulePath } = release[role];
  // Only the selected Worker needs an encoded module for the live comparison.
  const source = readFileSync(modulePath, "base64");
  assert.equal(worker.workersDev, false);
  assert.equal(worker.previewUrls, false);
  assert.deepEqual(worker.triggers, []);
  const { env } = worker;
  const logEvents = role !== "api";
  assert.deepEqual(env.LOG_EVENTS, { type: "json", value: logEvents });
  assert.deepEqual(worker.observability, {
    enabled: logEvents,
    logs: logEvents
      ? { enabled: true, headSamplingRate: 1, invocationLogs: false, persist: true }
      : { enabled: false, invocationLogs: false },
    issues: { enabled: false },
    traces: { enabled: false },
    redactQueryString: true,
  });
  // Reject extra recipients and metadata overrides that bypass the observability check.
  assert.equal(worker.logpush, undefined);
  assert.equal(worker.tailConsumers, undefined);
  assert.equal(worker.experimental?.streamingTailConsumers, undefined);
  assert.equal(worker.unsafe?.metadata, undefined);
  const issuer = role === "core" ? env.CORE_CONTROLS.value.iss : env.ISSUER.value;
  assert.ok(isIssuerOrigin(issuer));
  assert.deepEqual(worker.domains, role === "api" ? [new URL(issuer).hostname] : []);
  if (role !== "api") {
    assert.equal(env.GOOGLE.type, "json");
    assert.ok(typeof env.GOOGLE.value.keyRing === "string" && env.GOOGLE.value.keyRing);
  }
  if (role === "core") {
    assert.equal(env.CORE_CONTROLS.type, "json");
    assert.equal(env.POLICY.type, "json");
    assert.equal(env.POLICY.value.iss, issuer);
    const { stop } = parseCoreControls(env.CORE_CONTROLS.value);
    if (stop) assert.ok(!Object.hasOwn(env, "SNAPSHOT"));
    else {
      parsePolicy(env.POLICY.value, issuer);
      assert.deepEqual(env.SNAPSHOT, { type: "worker", worker: names.rotation, exportName: "Snapshot" });
    }
  } else {
    assert.equal(env.ISSUER.type, "text");
    if (role === "api") {
      assert.deepEqual(env.ISSUE, { type: "worker", worker: names.core, exportName: "Issue" });
      assert.equal(env.RATE_LIMIT.type, "rate-limit");
      assert.equal(env.RATE_LIMIT.namespace, mode === "dev" ? "51001" : "51002");
    } else {
      assert.deepEqual(env.READINESS, { type: "worker", worker: names.core, exportName: "Readiness" });
      assert.deepEqual(env.STATE, { type: "durable-object", worker: worker.name, exportName: "RotationState" });
      // An export deletion or transfer would change the journal independently of STATE.
      assert.deepEqual(worker.exports, {
        RotationState: { type: "durable-object", storage: "sqlite" },
        RotationWorkflow: { type: "workflow", name: worker.name, schedules: "0 * * * *" },
      });
    }
  }
  return { issuer, worker, source, controls: release.core.worker.env.CORE_CONTROLS.value, keyRing: env.GOOGLE?.value?.keyRing };
}

if (import.meta.main) {
  const [target, role, account, directory, option] = process.argv.slice(2);
  const names = workerNames(target?.toLowerCase());
  if (!["DEV", "PROD"].includes(target) || !Object.hasOwn(names, role) || !/^[a-f0-9]{32}$/.test(account) ||
      !directory || process.argv.length > 7 ||
      (option !== undefined && (role === "api" || !["--bootstrap", "--replace-ring"].includes(option)))) {
    console.error("Usage: npm run deploy:release -- <DEV|PROD> <api|core|rotation> <account-id> <release-directory> [--bootstrap|--replace-ring]");
    console.error("Use --bootstrap only for initial stopped Core and Rotation. To resume an issuer, see docs/rotation.md.");
    process.exit(1);
  }
  if (!canDeploy()) {
    console.error("Deploy from an interactive terminal outside CI, without redirects.");
    process.exit(1);
  }
  const release = releaseTarget({ target, account, directory });
  let failure = "Invalid staged release. Check the target, role, account, directory and Core state.";
  try {
    const staged = await release.stage(role);
    const { issuer, keyRing, controls } = staged;
    let namespace;
    if (option === "--bootstrap") {
      assert.ok(controls.stop && controls.generation === null);
      failure = "Cannot confirm first deployment. Check Worker and Workflow inventories. No deployment sent.";
      console.log(`Initial ${role} for ${issuer} with ring ${keyRing}.`);
      if (!await confirm(target, "confirm no existing journal, an empty dedicated ring and no other key writer")) process.exit(1);
      await release.checkBootstrap(role);
      if (role === "rotation") {
        const active = await release.activeCore(issuer);
        assert.ok(active.every(v => v.stop && v.generation === null && v.keyRing === keyRing));
      }
    } else {
      failure = "Cannot verify the active Core issuer and controls. Check the account, deployment and read access. No deployment sent.";
      const active = await release.activeCore(issuer);
      if (role !== "api") {
        failure = "KMS ring mismatch. Check the approved stopped ring replacement procedure. No deployment sent.";
        const currentRing = active[0].keyRing;
        assert.ok(currentRing && active.every(v => v.keyRing === currentRing));
        if (option === "--replace-ring") {
          assert.ok(controls.stop && active.every(v => v.stop));
          console.log(`Replacement ring for ${issuer}: ${keyRing}.`);
          if (!await confirm(target, "confirm both stops, reconciliation and a new empty dedicated ring")) process.exit(1);
          const ledger = await workflowClient({ target, issuer, account, executable, path: cliPath }).inspect();
          assert.ok(ledger?.schema === 3 && parseSnapshot(ledger.snapshot, issuer).stop && ledger.keyRing &&
            !ledger.operation && !ledger.recovered && ledger.keyRing !== keyRing);
          assert.equal(currentRing, role === "core" ? ledger.keyRing : keyRing);
          namespace = await release.activeRotation(issuer, ledger.keyRing);
          assert.deepEqual(await release.activeCore(issuer), active);
        } else {
          assert.equal(keyRing, currentRing);
          if (role === "rotation") {
            failure = "Cannot verify Rotation's issuer, ring and journal bindings. No deployment sent.";
            namespace = await release.activeRotation(issuer, keyRing);
          }
        }
      }
      if (role === "core") {
        const { stop, generation } = controls;
        failure = "Changing generation requires operator resume. No deployment sent.";
        assert.ok(active.every(version => version.generation === generation));
        failure = "Staged Core would clear an active stop. Use the resume procedure in docs/rotation.md. No deployment sent.";
        assert.ok(stop || active.every(version => !version.stop));
      }
    }
    failure = "Deployment or readback did not complete cleanly. Inspect Cloudflare before retrying.";
    await release.deploy(role, staged, namespace, option === "--bootstrap" && role === "rotation");
  } catch (error) {
    // Never echo captured read errors, assertion details or full binding values.
    console.error(error instanceof IssuerMismatch ? `${error.message} No deployment sent.` : failure);
    process.exitCode = 1;
  }
}
