import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { readBuildOutput } from "@cloudflare/build-output-utils";
import { createTestServer } from "@cloudflare/test-server";
import { bindings } from "cf/config";
import {
  coreGoogleBindings, parseGoogleIdentities, rotationGoogleBindings,
} from "../../workers/google-bindings.ts";
import { iss } from "../shared/android-client.mjs";
import { testGoogleIdentities, policy } from "./fake-google.mjs";

process.env.CLOUDFLARE_CF_FETCH_ENABLED = "false";

// Compare the JSON contract without Miniflare's RPC proxy methods.
export const rpcData = value => JSON.parse(JSON.stringify(value));

export async function startServer(t, options, outbound) {
  const outboundFetch = t.mock.method(globalThis, "fetch",
    outbound ?? (() => { throw new Error("Unexpected outbound request"); }));
  const server = createTestServer(options);
  t.after(async () => {
    await server.close();
    // A Worker can catch an unexpected fetch and still return the expected failure.
    if (!outbound) assert.equal(outboundFetch.mock.callCount(), 0);
  });
  await server.listen();
  return server;
}

const { workers } = await readBuildOutput(".");
function workerBuild(name) {
  const { config, bundleDir } = Object.values(workers).find(w => w.config.name === name);
  return { project: { projectDir: ".", name: config.name }, config, bundleDir };
}

const api = workerBuild("verifier-api");
const core = workerBuild("verifier-core");
const rotation = workerBuild("verifier-rotation");
export const workerConfigs = [api.config, core.config, rotation.config];

// These modules run inside workerd. Keep them out of the deployed bundles.
function workerModule(file) {
  return { type: "esm", contents: readFileSync(new URL("./worker/" + file, import.meta.url), "utf8") };
}

const probeName = "runtime-probes";
export const probes = server => server.getWorker(probeName);
export const probeEnv = server => probes(server).getEnv();
export const evictRotation = server => server.getWorker(rotation.config.name)
  .evictDurableObject("RotationState", { name: "signing-keys:" + iss });

const probeBinding = exportName => bindings.worker({ worker: probeName, exportName });
const googleBinding = role => bindings.worker({ worker: probeName, exportName: "FakeGoogle", props: { role } });
const probe = {
  name: probeName,
  compatibilityDate: core.config.compatibilityDate,
  compatibilityFlags: core.config.compatibilityFlags,
  manifest: {
    mainModule: "probes.mjs",
    modules: {
      "probes.mjs": workerModule("probes.mjs"),
      "crypto.mjs": workerModule("crypto.mjs"),
    },
  },
  env: {
    SNAPSHOT: bindings.worker({ worker: rotation.config.name, exportName: "Snapshot" }),
    ADMISSION: bindings.worker({ worker: core.config.name, exportName: "Admission" }),
    READINESS: bindings.worker({ worker: core.config.name, exportName: "Readiness" }),
    WORKFLOW: bindings.workflow({
      worker: rotation.config.name, name: rotation.config.name, exportName: "RotationWorkflow",
    }),
  },
};

function offlineServerOptions(workers, extraBindings = {}) {
  const miniflareConfig = { ...probe, env: { ...probe.env, ...extraBindings } };
  return { remoteBindings: false, containers: false, workers: [...workers, { miniflareConfig }] };
}

export const unconfiguredWorkers = offlineServerOptions([api.project, core.project, rotation.project]);

export function captureIssueRequests(overrides = {}) {
  return offlineServerOptions([
    { ...api.project, envOverrides: { ISSUER: bindings.text(iss), ISSUE: probeBinding("Capture"), ...overrides } },
    core.project, rotation.project,
  ]);
}

// envOverrides cannot add an unprovisioned credential binding. Run the same
// compiled modules and config, adding only synthetic bindings in memory.
function withTestBindings({ bundleDir, config }, env, clockModule) {
  const { mainModule } = config.manifest;
  const contents = readFileSync(bundleDir + "/" + mainModule, "utf8");
  const modules = { [mainModule]: { type: "esm", contents } };
  // Timed tests re-export the unchanged bundle through a test-only clock module.
  if (clockModule) modules[clockModule] = workerModule(clockModule);
  const manifest = { mainModule: clockModule || mainModule, modules };
  return { miniflareConfig: { ...config, manifest, env: { ...config.env, ...env } } };
}

export function provisionedWorkers(coreStopped, {
  observeReads = false, profile = "native", timed = false,
  issuerPolicy = policy, rotationKeyRing, generation = null,
} = {}) {
  const config = parseGoogleIdentities(testGoogleIdentities(profile));
  if (rotationKeyRing) config.rotation.keyRing = rotationKeyRing;
  const coreEnv = coreGoogleBindings(config.core);
  const rotationEnv = rotationGoogleBindings(config.rotation);
  // Use the real binding builders with synthetic settings and offline transports.
  if (profile === "x509") {
    coreEnv.GOOGLE_MTLS = googleBinding("core");
    rotationEnv.GOOGLE_MTLS = googleBinding("rotation");
  } else {
    coreEnv.GOOGLE_KMS = googleBinding("sign");
    coreEnv.GOOGLE_PLAY = googleBinding("play");
    rotationEnv.GOOGLE_KMS = googleBinding("admin");
  }
  return offlineServerOptions([
    { ...api.project, envOverrides: { ISSUER: bindings.text(iss) } },
    withTestBindings(core, {
      ...(observeReads && { SNAPSHOT: probeBinding("SnapshotProbe") }),
      CORE_CONTROLS: bindings.json({ iss, stop: coreStopped, generation }),
      POLICY: bindings.json(issuerPolicy), ...coreEnv,
    }, timed && "core-clock.mjs"),
    withTestBindings(rotation, {
      ISSUER: bindings.text(iss), ...rotationEnv,
    }, timed && "rotation-clock.mjs"),
  ], timed ? { CLOCK: bindings.worker({ worker: core.config.name, exportName: "Clock" }) } : {});
}

const cf = {
  tlsVersion: "TLSv1.3", tlsCipher: "AEAD-AES128-GCM-SHA256", tlsClientKeyExchangeGroup: "X25519MLKEM768",
};

export function postIssueRequest(server, body, path = "/v1/verifier", signal) {
  return server.fetch(iss + path, { cf, signal, method: "POST", headers: { "Content-Type": "application/json" }, body });
}

export async function runWorkflow(server, params, { skipSleeps = false, expectError = false, skipRetryDelays = false } = {}) {
  const { WORKFLOW } = await probeEnv(server);
  const id = crypto.randomUUID();
  const worker = server.getWorker(rotation.config.name);
  await using handle = await worker.introspectWorkflowInstance("RotationWorkflow", id);
  if (skipSleeps) await handle.modify(modifier => modifier.disableSleeps());
  if (skipRetryDelays) await handle.modify(modifier => modifier.disableRetryDelays());
  await WORKFLOW.create({ id, params });
  await handle.waitForStatus(expectError ? "errored" : "complete");
  return expectError ? await handle.getError() : await handle.getOutput();
}
