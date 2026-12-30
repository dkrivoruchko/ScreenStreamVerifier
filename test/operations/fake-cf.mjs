import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export function temporaryDirectory(t) {
  const dir = mkdtempSync(join(tmpdir(), "verifier-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// Ask the pinned CLI to plan the request without credentials or project configuration.
export function dryRunCf(dir, account, args) {
  const cf = join(import.meta.dirname, "../../node_modules/.bin/cf");
  return JSON.parse(execFileSync(cf, [...args, "--dry-run"], {
    cwd: dir, encoding: "utf8", timeout: 10_000,
    env: {
      HOME: dir, XDG_CONFIG_HOME: dir, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
      CI: "true", DO_NOT_TRACK: "1", CF_DELEGATION: "1", CLOUDFLARE_CF_FETCH_ENABLED: "false",
      CLOUDFLARE_COMPLIANCE_REGION: "public", CLOUDFLARE_ACCOUNT_ID: account,
    },
  }));
}

// The stop script finds cf on its isolated PATH. Deploy resolves a project-local executable.
export function installFakeCf(dir, executable, responses, deployStatus = 1, reads = {}) {
  const log = join(dir, "calls");
  writeFileSync(join(dir, executable), `#!${process.execPath}
    const fs = require("node:fs");
    const args = process.argv.slice(2);
    const file = ${JSON.stringify(log)};
    const readCalls = () => fs.existsSync(file) ? fs.readFileSync(file, "utf8").trim().split("\\n").filter(Boolean).map(line => JSON.parse(line)) : [];
    const calls = readCalls();
    const reads = ${JSON.stringify(reads)};
    // Workflow polls can interleave with the first Worker read after a deployment.
    const lastWorker = calls.findLast(call => ["workers", "deploy"].includes(call.args[0]));
    const afterDeploy = args[0] === "workers" && lastWorker?.args[0] === "deploy";
    const command = (afterDeploy ? "after deploy: " : "") + args.join(" ");
    const override = Object.hasOwn(reads, command);
    fs.appendFileSync(file, JSON.stringify({ args, env: process.env, cwd: process.cwd(), override }) + "\\n");
    if (args[0] === "deploy") process.exit(${deployStatus});
    console.error("PRIVATE");
    const responses = ${JSON.stringify(responses)};
    const previous = calls.filter(call => !call.override);
    const response = override ? reads[command] : Array.isArray(responses) ? responses[previous.length] :
      responses[args[0]]?.[previous.filter(call => call.args[0] === args[0]).length];
    if (!response) process.exit(1);
    if (response.pageInfo) console.error("result_info: " + JSON.stringify(response.pageInfo));
    if (response.afterSecondPoll) {
      const timeout = setTimeout(() => process.exit(1), 6000);
      const poll = setInterval(() => {
        if (readCalls().filter(call => call.args[1] === "instances" && call.args[2] === "get").length < 2) return;
        clearInterval(poll);
        clearTimeout(timeout);
        console.log(JSON.stringify(response.afterSecondPoll));
      }, 20);
    } else if (response === "create") {
      if (args[4] !== "--body") process.exit(1);
      console.log(JSON.stringify({ id: JSON.parse(args[5]).instance_id }));
    } else console.log(JSON.stringify(response.pageInfo ? response.workers : response));
  `, { mode: 0o700 });
}

export function checkedCalls(dir, result, account) {
  assert.ifError(result.error);
  assert.doesNotMatch(result.stdout + result.stderr, /PRIVATE/);
  const log = join(dir, "calls");
  const calls = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map(line => JSON.parse(line)) : [];
  for (const { env } of calls) {
    assert.equal(env.CLOUDFLARE_ACCOUNT_ID, account);
    assert.equal(env.CF_DELEGATION, "1");
    assert.equal(env.CLOUDFLARE_COMPLIANCE_REGION, "public");
    assert.equal(env.CLOUDFLARE_AUTH_PROFILE, "default");
    assert.equal(env.CLOUDFLARE_AUTH_USE_KEYRING, "true");
    assert.equal(env.CLOUDFLARE_API_TOKEN, undefined);
    assert.equal(env.DO_NOT_TRACK, "1");
    assert.equal(env.HOME, dir);
  }
  return calls;
}
