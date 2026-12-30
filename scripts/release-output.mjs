import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { readBuildOutput } from "@cloudflare/build-output-utils";

// Check release identities independently of the Worker configuration used by the build.
export function workerNames(mode) {
  const prefix = `${mode}-verifier-`;
  return { api: prefix + "api", core: prefix + "core", rotation: prefix + "rotation" };
}

export function deployArgs(mode, name) {
  return ["deploy", "--prebuilt", "--mode", mode, "--worker", name];
}

// Detect accidental changes since the offline manifest checks. This is not an authenticity proof.
export function releaseChecksum(root) {
  const dir = join(root, ".cloudflare/output");
  const hash = createHash("sha256");
  for (const path of readdirSync(dir, { recursive: true }).sort()) {
    const file = join(dir, path);
    if (!lstatSync(file).isFile()) continue;
    const bytes = readFileSync(file);
    hash.update(JSON.stringify([path, bytes.length])).update(bytes);
  }
  return hash.digest("hex");
}

// The release may have moved since the build. Validate it again before any account lookup.
export async function readRelease(root, mode, accountId) {
  const { rootConfig: { settings, buildContext }, workers, containers } = await readBuildOutput(root);
  assert.deepEqual(settings, { accountId });
  assert.deepEqual(buildContext, { mode, isPreview: false });
  assert.equal(containers.length, 0);

  // cf --worker selects by config.name, independently of the output directory name.
  const names = workerNames(mode);
  const outputs = Object.values(workers);
  assert.equal(outputs.length, Object.keys(names).length);
  assert.equal(workers.default.config.name, names.api);
  const release = {};
  for (const [role, name] of Object.entries(names)) {
    const output = outputs.find(output => output.config.name === name);
    assert.ok(output?.bundleDir && !output.assetsDir);
    const { manifest, ...worker } = output.config;
    assert.equal(manifest.mainModule, "index.js");
    assert.deepEqual(Object.keys(manifest.modules), ["index.js"]);
    const modulePath = join(output.bundleDir, manifest.mainModule);
    assert.ok(lstatSync(modulePath).isFile());
    release[role] = { worker, modulePath };
  }
  return release;
}
