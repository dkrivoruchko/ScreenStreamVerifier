import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { isIssuerOrigin, isPositiveInteger, keyId, parseSnapshot } from "../workers/shared/v1.ts";
import { canDeploy, cliPath, executable, readyRecovery, releaseTarget } from "./deploy-release.mjs";
import { confirm, isStopId, showTarget, stopRemote, workflowClient } from "./stop.mjs";

const [action, target, account, issuer, ...args] = process.argv.slice(2);
const [argument, checkId] = args;
const stoppedRelease = action === "stop" && args.length === 1 && argument && !argument.startsWith("-");
const checkingStop = action === "stop" && args.length === 2 && argument === "--check" && isStopId(checkId);
const validAction = (action === "status" && args.length === 0) ||
  (action === "stop" && (args.length === 0 || stoppedRelease || checkingStop)) ||
  (action === "recover" && argument === "--reconciled" && args.length === 1) ||
  (action === "resume" && args.length === 1 && argument && !argument.startsWith("-"));
if (!["DEV", "PROD"].includes(target) || !/^[a-f0-9]{32}$/.test(account) || !isIssuerOrigin(issuer) || !validAction) {
  console.error("Usage: npm run operator -- <status|stop|recover|resume> <DEV|PROD> <account-id> <issuer-origin> [argument]");
  console.error("stop [stopped-release-directory] | stop --check <stop-id> | recover --reconciled | resume <running-release-directory>");
  process.exit(1);
}

const parameters = { target, account, issuer };
const client = workflowClient({ ...parameters, executable, path: cliPath });
const deployment = releaseTarget({ ...parameters, directory: stoppedRelease || action === "resume" ? argument : undefined });

async function status() {
  const remote = client.inspect().then(ledger => {
    if (!ledger) {
      console.log("Rotation has no saved journal.");
      return;
    }
    const snapshot = parseSnapshot(ledger.snapshot, issuer);
    console.log(`Rotation  stop=${snapshot.stop}  generation=${snapshot.generation}  sequence=${snapshot.seq}`);
    for (const { version, start, end } of snapshot.keys) {
      console.log(`  Published signing key ${keyId(snapshot.generation, version)}  start=${start}  end=${end}`);
    }
    if (isPositiveInteger(ledger.highest)) console.log(`  Highest reserved key ${ledger.highest}`);
    if (isPositiveInteger(ledger.recovered)) console.log(`  Recovered key ${ledger.recovered}`);
    if (isPositiveInteger(ledger.operation?.version)) console.log(`  Pending reservation ${ledger.operation.version}`);
  }).catch(() => {
    console.error("Rotation status could not be verified.");
    process.exitCode = 1;
  });
  try {
    for (const { id, percentage, stop, generation } of await deployment.activeCore(issuer)) {
      console.log(`Core ${id}  traffic=${percentage}%  stop=${stop}  generation=${generation}`);
    }
  } catch {
    console.error("Active Core controls could not be verified.");
    process.exitCode = 1;
  }
  await remote;
}

async function deployCore(staged) {
  const { stop, generation } = staged.controls;
  try {
    await deployment.deploy("core", staged);
  } catch {
    console.error("Core deployment or readback returned an error. Checking the active controls.");
    process.exitCode = 1;
  }
  const active = await deployment.activeCore(issuer);
  assert.ok(active.every(version => version.stop === stop &&
    version.generation === generation && version.keyRing === staged.keyRing));
  console.log(`Core confirmed on every active version with stop=${stop} and generation=${generation}.`);
  return active;
}

async function stopCore() {
  try {
    assert.ok(canDeploy());
    const staged = await deployment.stage("core");
    assert.equal(staged.issuer, issuer);
    assert.equal(staged.controls.stop, true);
    const active = await deployment.activeCore(issuer);
    assert.ok(active.every(version => version.generation === staged.controls.generation &&
      version.keyRing === staged.keyRing));
    await deployCore(staged);
  } catch {
    console.error("Core stop unconfirmed. Check the stopped release, active Core generation and bindings in a private interactive terminal.");
    console.error("Follow docs/emergency-stop.md to verify or set Core's independent stop.");
    process.exitCode = 1;
  }
}

async function recover() {
  const active = await deployment.activeCore(issuer);
  const keyRing = active[0].keyRing;
  assert.ok(typeof keyRing === "string" && keyRing && active.every(version => version.stop && version.keyRing === keyRing));
  const ledger = await client.inspect();
  assert.equal(ledger?.schema, 3);
  const before = parseSnapshot(ledger.snapshot, issuer);
  assert.equal(before.stop, true);

  // A lost response may leave a completed recovery or an in-flight reservation.
  let after = ledger;
  if (ledger.recovered === undefined) {
    if (ledger.operation) assert.ok(ledger.operation.kind === "recover" && ledger.keyRing === keyRing);
    console.log(`Stopped generation=${before.generation}  sequence=${before.seq}  recovery ring=${keyRing}`);
    if (!await confirm(target, "recover after containment and KMS reconciliation")) return;
    assert.deepEqual(await deployment.activeCore(issuer), active);
    // Use the exact journal revision the operator confirmed. A later stop invalidates it.
    const id = "recover-" + randomUUID();
    console.log(`Recovery ID: ${id}`);
    await client.submit({
      kind: "recover", iss: issuer, generation: before.generation, seq: before.seq, localStop: true, reconciled: true, keyRing,
    }, id);
    const result = await client.waitForResult(id);
    if (["busy", "retry", "operator", "conflict"].includes(result.status)) {
      console.error(`Recovery returned ${result.status}. Follow the pending recovery procedure in docs/rotation.md.`);
      process.exitCode = 1;
      return;
    }
    assert.equal(result.status, "published");
    after = await client.inspect();
    assert.equal(after.snapshot.seq, result.seq);
    if (ledger.operation) assert.equal(after.snapshot.generation, before.generation);
    else assert.notEqual(after.snapshot.generation, before.generation);
  }
  const snapshot = readyRecovery(after, issuer, keyRing, after.snapshot.generation, true);
  console.log(`Recovered signing key ${keyId(snapshot.generation, 1)} at sequence ${snapshot.seq}. Both stops remain in place.`);
  console.log(`Set ISSUER_GENERATION=${snapshot.generation} and follow the resume procedure in docs/rotation.md.`);
}

async function resume() {
  assert.ok(canDeploy());
  const staged = await deployment.stage("core");
  assert.equal(staged.issuer, issuer);
  const { keyRing, controls: { stop, generation } } = staged;
  assert.equal(stop, false);
  const active = await deployment.activeCore(issuer);
  const running = version => !version.stop && version.generation === generation &&
    version.keyRing === keyRing && version.hasSnapshot;
  // A local stop on the new generation may be a new incident. Never deploy over it.
  const needsDeploy = active.every(version => version.stop && version.generation !== generation && version.keyRing === keyRing);
  assert.ok(needsDeploy || active.every(running));
  const before = readyRecovery(await client.inspect(), issuer, keyRing, generation, true);
  assert.deepEqual(await deployment.stage("core"), staged);
  assert.deepEqual(await deployment.activeCore(issuer), active);
  const started = needsDeploy ? await deployCore(staged) : active;
  assert.ok(!process.exitCode && started.every(running));

  if (!needsDeploy) await deployment.verify(staged);
  // The remote stop remains in force until all active versions are ready.
  const id = "clear-" + randomUUID();
  console.log(`Clear ID: ${id}`);
  try {
    await client.submit({ kind: "clear", iss: issuer, seq: before.seq, coreRunning: true, generation, keyRing }, id);
    const result = await client.waitForResult(id);
    assert.ok(result.status === "published" && result.seq === before.seq + 1);
  } catch {
    console.error("Clear receipt unconfirmed. Checking the live journal without resubmitting.");
  }
  const after = readyRecovery(await client.inspect(), issuer, keyRing, generation, false);
  assert.equal(after.seq, before.seq + 1);
  assert.deepEqual(after.keys, before.keys);
  assert.deepEqual(await deployment.activeCore(issuer), started);
  console.log(`Remote stop cleared for generation ${generation}. Verify live traffic and bindings.`);
}

showTarget(parameters, client.workflow);
if (action === "status") {
  await status();
} else if (action === "stop") {
  if (checkingStop || await confirm(target, "stop this issuer")) {
    const remote = stopRemote(client, issuer, checkingStop ? checkId : undefined);
    if (stoppedRelease) {
      await Promise.all([remote, stopCore()]);
    } else if (await remote) {
      console.log("Verify Core's independent stop.");
    }
  }
} else {
  if (action === "recover" || await confirm(target, "resume this issuer")) {
    try {
      await (action === "recover" ? recover() : resume());
    } catch {
      if (action === "resume") {
        console.error("Resume unconfirmed. Check both stops and any Clear ID before retrying. Never override a new stop.");
      } else {
        console.error("Recovery unconfirmed. Check live status and any displayed instance ID before retrying.");
      }
      console.error("See docs/rotation.md.");
      process.exitCode = 1;
    }
  }
}
