import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";

// Standalone copy for incident response. No checkout or release settings required.
// Keep the issuer and generation checks in sync with workers/shared/v1.ts.
function isIssuerOrigin(value) {
  if (typeof value !== "string" || !value.startsWith("https://")) return false;
  const host = value.slice("https://".length);
  if (host.length > 253) return false;
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return false;
  // URL parsers treat a numeric final label, including bare 0x, as an IPv4 candidate.
  if (/^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1))) return false;
  try {
    return new URL(value).origin === value;
  } catch {
    return false;
  }
}

export function cloudEnv(account, path) {
  const { HOME, XDG_CONFIG_HOME } = process.env;
  return {
    HOME, PATH: path, XDG_CONFIG_HOME, DO_NOT_TRACK: "1", CLOUDFLARE_ACCOUNT_ID: account,
    // Do not pick up another CLI or project config from a parent directory.
    CF_DELEGATION: "1", CLOUDFLARE_COMPLIANCE_REGION: "public",
    CLOUDFLARE_AUTH_PROFILE: "default", CLOUDFLARE_AUTH_USE_KEYRING: "true",
  };
}

const exec = promisify(execFile);

export function workflowClient({ target, issuer, account, executable = "cf", cwd = import.meta.dirname, path = process.env.PATH }) {
  const workflow = `${target.toLowerCase()}-verifier-rotation`;
  const env = { ...cloudEnv(account, path), CI: "true" };
  async function cf(...args) {
    const { stdout } = await exec(executable, ["workflows", "instances", ...args], {
      cwd, env, encoding: "utf8", timeout: 15_000, killSignal: "SIGKILL",
    });
    return JSON.parse(stdout);
  }

  async function submit(params, id) {
    // --params passes a string. The Workflow expects an object in event.payload.
    const body = JSON.stringify({ instance_id: id, params });
    if ((await cf("create", workflow, "--body", body)).id !== id) throw new Error();
  }

  async function waitForResult(id) {
    const deadline = performance.now() + 30_000;
    do {
      const { status, output } = await cf("get", id, "--workflow-name", workflow);
      if (status === "complete") return typeof output === "string" ? JSON.parse(output) : output;
      if (!["queued", "running", "waiting"].includes(status)) throw new Error();
      await delay(2_000);
    } while (performance.now() < deadline);
    throw new Error();
  }

  async function inspect() {
    const id = "inspect-" + randomUUID();
    await submit({ kind: "inspect" }, id);
    const inspection = await waitForResult(id);
    if (inspection.status === "missing" && inspection.seq === 0 && Object.keys(inspection).length === 2) return undefined;
    const snapshot = inspection.ledger?.snapshot;
    if (inspection.status !== "inspect" || snapshot?.iss !== issuer ||
        !Number.isSafeInteger(snapshot.seq) || snapshot.seq <= 0 || snapshot.seq !== inspection.seq) throw new Error();
    return inspection.ledger;
  }

  return { workflow, inspect, submit, waitForResult };
}

export function showTarget({ target, issuer, account }, workflow) {
  console.log(`${target}  ${issuer}  ${workflow}  account …${account.slice(-6)}`);
}

export async function confirm(target, action) {
  const input = createInterface({ input: process.stdin, output: process.stdout });
  process.stdout.write(`Type ${target} to ${action}: `);
  const { value: answer } = await input[Symbol.asyncIterator]().next();
  input.close();
  if (answer !== target) {
    console.error("Cancelled. No change requested.");
    process.exitCode = 1;
    return false;
  }
  return true;
}

export function isStopId(id) {
  return /^stop-[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id);
}

export async function stopRemote(client, issuer, existingStopId) {
  // Keep a lookup key even if the create response is lost.
  const id = existingStopId ?? "stop-" + randomUUID();
  console.log(`Stop ID: ${id}`);
  let phase = "stop";
  try {
    if (!existingStopId) await client.submit({ kind: "stop", iss: issuer }, id);
    const stopped = await client.waitForResult(id);
    if (stopped.status !== "stopped" || !Number.isSafeInteger(stopped.seq) || stopped.seq <= 0) throw new Error();
    phase = "inspection";
    const snapshot = (await client.inspect())?.snapshot;
    // A receipt can predate recovery. Sequence numbers restart in each generation.
    if (snapshot?.stop !== true || typeof snapshot.generation !== "string" ||
        !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(snapshot.generation)) {
      throw new Error();
    }
    console.log(`Remote stop confirmed at sequence ${snapshot.seq} in generation ${snapshot.generation}.`);
    return true;
  } catch {
    // Raw errors and inspect output can contain private account and issuer data.
    console.error(`Remote stop unconfirmed during ${phase}. Verify the target and restore Cloudflare access if needed.`);
    console.error(`To check this stop, run the original command with --check ${id}.`);
    if (phase === "inspection") {
      console.error("The stop returned stopped. Verify the current issuer state before taking further action.");
    } else if (existingStopId) {
      console.error(`Look up ${id} in ${client.workflow}. Follow the offline guide before authorizing a new stop.`);
      console.error("A missing ID alone cannot rule out a delayed stop.");
    }
    process.exitCode = 1;
    return false;
  }
}

if (import.meta.main) {
  const [target, account, issuer, ...options] = process.argv.slice(2);
  const [option, existingStopId] = options;
  const validOptions = options.length === 0 || (options.length === 2 && option === "--check" && isStopId(existingStopId));
  if (!["DEV", "PROD"].includes(target) || !/^[a-f0-9]{32}$/.test(account) || !isIssuerOrigin(issuer) || !validOptions) {
    console.error("Usage: node stop.mjs <DEV|PROD> <account-id> <issuer-origin> [--check <stop-id>]");
    process.exit(1);
  }
  const parameters = { target, account, issuer };
  const client = workflowClient(parameters);
  showTarget(parameters, client.workflow);
  if (existingStopId || await confirm(target, "stop this issuer")) {
    if (await stopRemote(client, issuer, existingStopId)) console.log("Verify Core's independent stop.");
  }
}
