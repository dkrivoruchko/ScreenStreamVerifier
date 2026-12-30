import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { readSettingsFile } from "../../scripts/read-settings.mjs";
import { ConfigError, readConfig } from "../../workers/config.ts";
import { signerA, signerB, signerC } from "../core/fixtures.mjs";
import { iss } from "../shared/android-client.mjs";
import { assertLogging } from "../shared/logging.mjs";
import { testGoogleIdentities } from "./fake-google.mjs";

const { core, rotation } = testGoogleIdentities("x509");
const common = {
  BUILD_CORE: "stopped",
  RELEASE_CLOUDFLARE_ACCOUNT_ID: "a".repeat(32), RELEASE_ISSUER_ORIGIN: iss,
  RELEASE_RATE_LIMIT_PER_MINUTE: "120", RELEASE_ISSUER_GENERATION: "11111111-1111-4111-8111-111111111111",
  RELEASE_ANDROID_PACKAGE_NAME: "test.example.stream",
  RELEASE_GOOGLE_FEDERATION_PROFILE: "native", RELEASE_GOOGLE_KMS_KEY_RING: core.keyRing,
  RELEASE_GOOGLE_PLAY_DECODER: core.decoder,
  RELEASE_GOOGLE_PROVIDER: core.provider,
};
const native = { ...common, RELEASE_ANDROID_SIGNERS_SHA256: [signerA, signerB].join(",") };
const x509 = {
  ...common, RELEASE_ANDROID_SIGNERS_SHA256: signerC,
  RELEASE_GOOGLE_FEDERATION_PROFILE: "x509",
  RELEASE_CORE_CERTIFICATE_ID: core.certificateId, RELEASE_CORE_CERTIFICATE_CHAIN: core.chain.join(","),
  RELEASE_ROTATION_CERTIFICATE_ID: rotation.certificateId, RELEASE_ROTATION_CERTIFICATE_CHAIN: rotation.chain.join(","),
};

test("private file names never select the target and list values preserve padding", t => {
  const dir = mkdtempSync(join(tmpdir(), "release-settings-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "unrelated name.prod");
  for (const { BUILD_CORE, ...inputs } of [native, x509]) {
    const lines = Object.entries(inputs).map(([key, value]) => key.slice("RELEASE_".length) + "=" + value);
    writeFileSync(file, ["# file", "", "  # GOOGLE_PROVIDER=disabled", ...lines].join("\r\n"), { mode: 0o600 });
    const parsed = readSettingsFile(file);
    assert.deepEqual(parsed, inputs);
    assert.equal(readConfig("dev", { ...parsed, BUILD_CORE }).core.name, "dev-verifier-core");
  }
  for (const line of ["export KEY=PRIVATE", "KEY=two words", "KEY=", "KEY=PRIVATE\0"]) {
    writeFileSync(file, "# comment\n" + line);
    assert.throws(() => readSettingsFile(file), { message: "Invalid setting on line 2" });
  }
  writeFileSync(file, "# comment\nKEY=1\nKEY=PRIVATE");
  assert.throws(() => readSettingsFile(file), { message: "Duplicate setting on line 3" });
  for (const setting of ["PATH=PRIVATE", "BUILD_CORE=running"]) {
    writeFileSync(file, setting);
    rejectSettings({ ...native, ...readSettingsFile(file) }, /Unexpected/);
  }
  const link = join(dir, "link");
  symlinkSync(file, link);
  for (const path of [dir, link, join(dir, "missing")]) assert.throws(() => readSettingsFile(path));
  chmodSync(file, 0o640);
  assert.throws(() => readSettingsFile(file));
});

test("Google settings share one provider and assign the Play decoder only to Core", () => {
  for (const inputs of [native, x509]) {
    const config = readConfig("dev", inputs);
    for (const [role, identity] of Object.entries(testGoogleIdentities(inputs.RELEASE_GOOGLE_FEDERATION_PROFILE))) {
      const env = config[role].env;
      const { keyRing, profile, provider, decoder, chain, certificateId } = identity;
      if (profile === "native") {
        assert.deepEqual(env.GOOGLE.value, { keyRing, profile });
        assert.equal(env.GOOGLE_KMS.workloadIdentityProvider, provider);
        assert.equal(env.GOOGLE_KMS.serviceAccount, undefined);
        assert.equal(env.GOOGLE_PLAY?.serviceAccount, decoder);
        if (role === "core") assert.equal(env.GOOGLE_PLAY.workloadIdentityProvider, provider);
        else assert.ok(!("GOOGLE_PLAY" in env));
        assert.ok(!("GOOGLE_MTLS" in env));
      } else {
        assert.equal(env.GOOGLE_MTLS.id, certificateId);
        assert.deepEqual(env.GOOGLE.value, {
          keyRing, profile, chain, audience: "//iam.googleapis.com/" + provider, ...(decoder && { decoder }),
        });
        assert.ok(!("GOOGLE_KMS" in env || "GOOGLE_PLAY" in env));
      }
    }
    const { RELEASE_GOOGLE_PROVIDER, ...missing } = inputs;
    rejectSettings(missing, /Missing or invalid GOOGLE_PROVIDER/);
    for (const name of ["RELEASE_GOOGLE_CORE_PROVIDER", "RELEASE_GOOGLE_ROTATION_PROVIDER"]) {
      rejectSettings({ ...inputs, [name]: RELEASE_GOOGLE_PROVIDER }, /Unexpected/);
    }
  }
});

function rejectSettings(inputs, message) {
  assert.throws(() => readConfig("dev", inputs), { constructor: ConfigError, message });
}

test("reject empty, malformed, duplicate and oversized signer lists", () => {
  rejectSettings({ ...common, RELEASE_ANDROID_SIGNERS_SHA256: "" }, /Missing or invalid ANDROID_SIGNERS_SHA256/);
  for (const signers of [signerA + ",", signerA + "+" + signerB, [signerA, signerA].join(",")]) {
    rejectSettings({ ...common, RELEASE_ANDROID_SIGNERS_SHA256: signers }, /Invalid Android policy/);
  }
  rejectSettings({ ...common, RELEASE_ANDROID_SIGNERS_SHA256: "a".repeat(5000) }, /POLICY exceeds/);
});

test("the full configured origin selects the API hostname and preserves existing issuer identities", () => {
  for (const hostname of ["example.test", "verifier.example.test", "auth.dev.example.test"]) {
    const origin = "https://" + hostname;
    const { api, core, rotation } = readConfig("dev", { ...native, RELEASE_ISSUER_ORIGIN: origin });
    assert.deepEqual(api.domains, [hostname]);
    assert.equal(api.env.ISSUER.value, origin);
    assert.equal(rotation.env.ISSUER.value, origin);
    assert.equal(core.env.CORE_CONTROLS.value.iss, origin);
    assert.equal(core.env.POLICY.value.iss, origin);
  }
});

test("only the API is public and stopped Core bootstraps without Rotation", () => {
  for (const [mode, namespace, names] of [
    ["dev", "51001", { api: "dev-verifier-api", core: "dev-verifier-core", rotation: "dev-verifier-rotation" }],
    ["prod", "51002", { api: "prod-verifier-api", core: "prod-verifier-core", rotation: "prod-verifier-rotation" }],
  ]) {
    for (const [state, inputs] of [
      ["stopped", mode === "dev" ? native : x509],
      ["running", mode === "dev" ? x509 : native],
    ]) {
      const signers = inputs === native ? [signerA, signerB] : [signerC];
      const { accountId, api, core, rotation } = readConfig(mode, { ...inputs, BUILD_CORE: state });
      assert.equal(accountId, common.RELEASE_CLOUDFLARE_ACCOUNT_ID);
      for (const [role, worker] of Object.entries({ api, core, rotation })) {
        assertLogging(worker, role !== "api");
        assert.equal(worker.name, names[role]);
        assert.deepEqual(worker.domains, role === "api" ? ["auth.example.test"] : []);
        assert.equal(worker.workersDev, false);
        assert.equal(worker.previewUrls, false);
      }
      assert.deepEqual(Object.keys(api.env).sort(), ["ISSUE", "ISSUER", "LOG_EVENTS", "RATE_LIMIT"]);
      assert.equal(api.env.ISSUER.value, iss);
      assert.equal(rotation.env.ISSUER.value, iss);
      assert.deepEqual(api.env.RATE_LIMIT, { type: "rate-limit", namespace, simple: { limit: 120, period: 60 } });
      assert.deepEqual(api.env.ISSUE, { type: "worker", worker: core.name, exportName: "Issue" });
      assert.deepEqual(core.env.CORE_CONTROLS.value, {
        iss, stop: state === "stopped", generation: inputs.RELEASE_ISSUER_GENERATION,
      });
      assert.deepEqual(core.env.POLICY.value, { v: 1, iss, packageName: common.RELEASE_ANDROID_PACKAGE_NAME, signers });
      if (state === "stopped") assert.ok(!("SNAPSHOT" in core.env));
      else assert.deepEqual(core.env.SNAPSHOT, { type: "worker", worker: rotation.name, exportName: "Snapshot" });
      assert.deepEqual(rotation.env.READINESS, { type: "worker", worker: core.name, exportName: "Readiness" });
      assert.deepEqual(rotation.env.STATE, { type: "durable-object", worker: rotation.name, exportName: "RotationState" });
      assert.equal(rotation.exports.RotationWorkflow.name, rotation.name);
    }
  }
});

test("only stopped Core can omit the issuer generation", () => {
  const { RELEASE_ISSUER_GENERATION, ...bootstrap } = native;
  assert.equal(readConfig("dev", bootstrap).core.env.CORE_CONTROLS.value.generation, null);
  rejectSettings({ ...bootstrap, BUILD_CORE: "running" }, /Missing or invalid ISSUER_GENERATION/);
  rejectSettings({ ...native, RELEASE_MIN_ISSUER_VERSION: "7" }, /Unexpected/);
  for (const invalid of ["1", "null", RELEASE_ISSUER_GENERATION.replace("-4111", "-1111")]) {
    rejectSettings({ ...native, RELEASE_ISSUER_GENERATION: invalid }, /ISSUER_GENERATION/);
  }
});

test("release settings reject incomplete, mixed or shared trust and unauthorized control changes", () => {
  const { RELEASE_ISSUER_ORIGIN, ...missingOrigin } = native;
  rejectSettings(missingOrigin, /Missing or invalid ISSUER_ORIGIN/);
  rejectSettings({ ...missingOrigin, RELEASE_VERIFIER_DOMAIN: "example.test" }, /Missing or invalid ISSUER_ORIGIN/);
  for (const origin of ["example.test", RELEASE_ISSUER_ORIGIN + "/"]) {
    rejectSettings({ ...native, RELEASE_ISSUER_ORIGIN: origin }, /Invalid ISSUER_ORIGIN/);
  }
  const { RELEASE_GOOGLE_KMS_KEY_RING, ...missingRing } = native;
  rejectSettings(missingRing, /Missing or invalid GOOGLE_KMS_KEY_RING/);
  rejectSettings({ ...native, RELEASE_GOOGLE_KMS_KEY: RELEASE_GOOGLE_KMS_KEY_RING + "/cryptoKeys/sign-7" }, /Unexpected/);
  for (const malformedRing of [
    "issuer", RELEASE_GOOGLE_KMS_KEY_RING + "/cryptoKeys/sign-7", RELEASE_GOOGLE_KMS_KEY_RING + "/../ring",
    RELEASE_GOOGLE_KMS_KEY_RING + "%2Fsign-7", RELEASE_GOOGLE_KMS_KEY_RING + "?ring=other",
  ]) rejectSettings({ ...native, RELEASE_GOOGLE_KMS_KEY_RING: malformedRing }, /Invalid Google resources/);
  rejectSettings(common, /Missing or invalid ANDROID_SIGNERS_SHA256/);
  for (const BUILD_CORE of [undefined, "bootstrap"]) rejectSettings({ ...native, BUILD_CORE }, /Invalid BUILD_CORE/);
  for (const overrides of [
    { RELEASE_ROTATION_CERTIFICATE_ID: core.certificateId },
    { RELEASE_ROTATION_CERTIFICATE_CHAIN: core.chain.join(",") },
  ]) rejectSettings({ ...x509, ...overrides }, /Invalid Google resources/);

  for (const invalid of [
    { ...native, RELEASE_VERIFIER_DOMAIN: "example.test" }, { ...x509, RELEASE_UNEXPECTED: signerA },
    { ...native, RELEASE_CORE_CERTIFICATE_ID: core.certificateId },
    { ...native, RELEASE_CORE_STOP: "false" }, { ...native, RELEASE_BUILD_CORE: "running" },
    { ...native, RELEASE_LOG_EVENTS: "true" }, { ...native, RELEASE_BUILD_API: "private" },
  ]) rejectSettings(invalid, /Unexpected or incompatible/);
});
