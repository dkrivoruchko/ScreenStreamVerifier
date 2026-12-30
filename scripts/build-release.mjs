import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, lstatSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { ConfigError, readConfig } from "../workers/config.ts";
import { readSettingsFile } from "./read-settings.mjs";
import { deployArgs, readRelease, releaseChecksum } from "./release-output.mjs";

const root = join(import.meta.dirname, "..");
const [target, coreState, settingsFile] = process.argv.slice(2);
if (process.argv.length !== 5 || !settingsFile || !["DEV", "PROD"].includes(target) ||
    !["stopped", "running"].includes(coreState)) {
  console.error("Usage: npm run build:release -- <DEV|PROD> <stopped|running> <settings-file>");
  process.exit(1);
}
const mode = target.toLowerCase();

function stageSources(stage) {
  for (const file of ["package.json", "package-lock.json", "tsconfig.json", "cloudflare.config.ts", "vite.config.ts"]) {
    assert.ok(lstatSync(join(root, file)).isFile());
    cpSync(join(root, file), join(stage, file));
  }
  cpSync(join(root, "workers"), join(stage, "workers"), {
    recursive: true,
    filter(path) {
      const name = basename(path);
      if (name.startsWith(".") || name === "node_modules" || name === "dist") return false;
      const stat = lstatSync(path);
      return stat.isDirectory() || (stat.isFile() && name.endsWith(".ts"));
    },
  });
  symlinkSync(join(root, "node_modules"), join(stage, "node_modules"));
}

// Keep the shared Build Output separate from local tests and previous releases.
let destination;
let failure = `Cannot read ${target} settings. Use a regular UTF-8 file with owner-only permissions. Symlinks are unsupported.`;
try {
  const inputs = { ...readSettingsFile(settingsFile), BUILD_CORE: coreState };
  failure = `Invalid ${target} settings. Check docs/configuration.md.`;
  const config = readConfig(mode, inputs);

  failure = "Cannot stage release sources. Check dependencies and temporary directory access.";
  destination = mkdtempSync(`/tmp/${mode}-verifier-`);
  const stage = join(destination, "stage");
  stageSources(stage);
  const env = {
    HOME: stage, TMPDIR: stage, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
    CI: "true", DO_NOT_TRACK: "1", CLOUDFLARE_CF_FETCH_ENABLED: "false",
    // Keep cf on the pinned CLI and prevent region lookup outside the staged project.
    CF_DELEGATION: "1", CLOUDFLARE_COMPLIANCE_REGION: "public",
  };
  failure = "Failed to build Workers. Check npm ci, npm run typecheck and npm test.";
  const cf = join(root, "node_modules/.bin/cf");
  execFileSync(cf, ["build", "--mode", mode], { cwd: stage, env: { ...inputs, ...env }, stdio: "ignore" });
  failure = "Failed to verify release output. Check the Worker configuration.";
  mkdirSync(join(destination, ".cloudflare"));
  renameSync(join(stage, ".cloudflare/output"), join(destination, ".cloudflare/output"));
  const release = await readRelease(destination, mode, config.accountId);
  for (const [role, { worker }] of Object.entries(release)) {
    failure = `Failed to verify ${role} build output. Check the Worker configuration.`;
    assert.deepEqual(worker, config[role]);
    execFileSync(cf, [...deployArgs(mode, worker.name), "--dry-run"], { cwd: destination, env, stdio: "ignore" });
  }
  writeFileSync(join(destination, ".cloudflare/release.sha256"), releaseChecksum(destination));
  rmSync(stage, { recursive: true });
  console.log(destination);
} catch (error) {
  // Tool diagnostics and assertion failures can contain complete binding values.
  console.error(error instanceof ConfigError ? error.message : failure);
  if (destination) rmSync(destination, { recursive: true, force: true });
  process.exitCode = 1;
}
