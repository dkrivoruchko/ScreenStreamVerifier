import assert from "node:assert/strict";
import { parseCoreControls } from "../workers/core/trust.ts";
import { parseLedger } from "../workers/rotation/journal.ts";
import { isIssuerOrigin, isJsonObject } from "../workers/shared/v1.ts";

// A failed lookup never proves absence. Require a complete, consistent inventory.
async function inventory(read, resource) {
  const pageSize = 100;
  const seen = new Set();
  let total;
  for (let page = 1; ; page++) {
    const sort = resource === "workers" ? ["--order-by", "name"] : [];
    const { data, pageInfo } = await read(resource, "list", ...sort, "--page", String(page), "--per-page", String(pageSize));
    assert.ok(Array.isArray(data));
    assert.equal(pageInfo.page, page);
    assert.equal(pageInfo.count, data.length);
    total ??= pageInfo.total_count;
    assert.ok(Number.isSafeInteger(total) && total === pageInfo.total_count);
    assert.equal(data.length, Math.min(pageSize, total - seen.size));
    if (pageInfo.per_page !== undefined) assert.equal(pageInfo.per_page, pageSize);
    if (pageInfo.total_pages !== undefined) {
      const pages = Math.ceil(total / pageSize);
      assert.ok(pageInfo.total_pages === pages || (total === 0 && pageInfo.total_pages === 1));
    }
    for (const { name } of data) {
      assert.ok(typeof name === "string" && name && !seen.has(name));
      seen.add(name);
    }
    if (seen.size === total) return seen;
  }
}

export async function checkBootstrap(read, names, role) {
  const workers = await inventory(read, "workers");
  assert.equal(workers.has(names.core), role === "rotation");
  assert.ok(!workers.has(names.rotation) && !workers.has(names.api));
  const workflows = await inventory(read, "workflows");
  assert.ok(!workflows.has(names.rotation));
}

// The newest upload may never have served traffic. Read every version in the active deployment.
async function activeVersions(read, name, includeCode = false) {
  const { data: { deployments } } = await read("workers", "deployments", "list", "--worker", name, "--per-page", "1");
  assert.ok(Array.isArray(deployments) && deployments.length);
  const { strategy, versions } = deployments[0];
  assert.equal(strategy, "percentage");
  assert.ok(Array.isArray(versions) && versions.length);
  const seen = new Set();
  const active = [];
  let total = 0;
  for (const { version_id: id, percentage } of versions) {
    assert.ok(typeof id === "string" && /^([a-f0-9]{32}|[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12})$/i.test(id));
    assert.ok(!seen.has(id));
    seen.add(id);
    assert.ok(Number.isFinite(percentage) && percentage >= 0.01 && percentage <= 100);
    total += percentage;
    const include = includeCode ? ["--include", "modules"] : [];
    const { data: version } = await read("workers", "versions", "get", id, "--worker", name, ...include);
    assert.equal(version.id, id);
    active.push({ version, percentage });
  }
  assert.ok(Math.abs(total - 100) < 1e-8);
  return active;
}

export class IssuerMismatch extends Error {}

function defaultEnvironment(binding) {
  return binding.environment === undefined || binding.environment === "production";
}

function service(binding, worker, entrypoint) {
  return binding?.type === "service" && binding.service === worker &&
    binding.entrypoint === entrypoint && defaultEnvironment(binding);
}

export async function activeCore(read, { core, rotation }, issuer) {
  const active = await activeVersions(read, core);
  return active.map(({ version: { id, env }, percentage }) => {
    for (const key of ["CORE_CONTROLS", "POLICY"]) {
      assert.equal(env[key].type, "json");
      const deployed = env[key].json.iss;
      assert.ok(isIssuerOrigin(deployed));
      if (deployed !== issuer) {
        throw new IssuerMismatch(`Issuer mismatch. Expected ${issuer}, deployed Core ${key} ${deployed}.`);
      }
    }
    const { stop, generation } = parseCoreControls(env.CORE_CONTROLS.json);
    const keyRing = env.GOOGLE?.type === "json" ? env.GOOGLE.json?.keyRing : undefined;
    // A broken binding must not prevent an emergency local stop.
    const hasSnapshot = service(env.SNAPSHOT, rotation, "Snapshot");
    return { id, percentage, stop, generation, keyRing, hasSnapshot };
  });
}

function rotationNamespace(state, name) {
  assert.equal(state.type, "durable_object_namespace");
  assert.equal(state.class_name, "RotationState");
  assert.ok(state.script_name === undefined || state.script_name === name);
  assert.ok(defaultEnvironment(state) && !state.dispatch_namespace);
  assert.ok(typeof state.namespace_id === "string" && state.namespace_id);
  return state.namespace_id;
}

export async function activeRotation(read, names, issuer, keyRing) {
  let namespace;
  for (const { version: { env } } of await activeVersions(read, names.rotation)) {
    assert.equal(env.ISSUER.type, "plain_text");
    assert.equal(env.ISSUER.text, issuer);
    assert.equal(env.GOOGLE.type, "json");
    assert.equal(env.GOOGLE.json.keyRing, keyRing);
    assert.ok(service(env.READINESS, names.core, "Readiness"));
    const id = rotationNamespace(env.STATE, names.rotation);
    namespace ??= id;
    assert.equal(namespace, id);
  }
  return namespace;
}

function checkBindings(worker, env, namespace) {
  assert.deepEqual(Object.keys(env).sort(), Object.keys(worker.env).sort());
  for (const [key, expected] of Object.entries(worker.env)) {
    const actual = env[key];
    if (expected.type === "json") {
      assert.equal(actual.type, "json");
      assert.deepEqual(actual.json, expected.value);
    } else if (expected.type === "text") {
      assert.equal(actual.type, "plain_text");
      assert.equal(actual.text, expected.value);
    } else if (expected.type === "worker") {
      assert.ok(service(actual, expected.worker, expected.exportName));
    } else if (key === "STATE") {
      const id = rotationNamespace(actual, worker.name);
      if (namespace !== undefined) assert.equal(id, namespace);
    } else if (key === "RATE_LIMIT") {
      assert.equal(actual.type, "ratelimit");
      assert.equal(actual.namespace_id, expected.namespace);
      assert.deepEqual(actual.simple, expected.simple);
    } else if (key === "GOOGLE_MTLS") {
      assert.equal(actual.type, "mtls_certificate");
      assert.equal(actual.certificate_id, expected.id);
    } else {
      assert.ok(["GOOGLE_KMS", "GOOGLE_PLAY"].includes(key));
      assert.equal(actual.type, "federated_credential");
      assert.equal(actual.provider, "gcp");
      assert.equal(actual.workload_identity_provider, expected.workloadIdentityProvider);
      assert.equal(actual.service_account, expected.serviceAccount);
      assert.equal(actual.audience, expected.audience);
      assert.deepEqual(actual.scopes, expected.scopes);
      assert.equal(actual.subject, undefined);
      assert.equal(actual.target_url, undefined);
    }
  }
}

function checkSettings(settings, worker) {
  assert.equal(settings.name, worker.name);
  assert.equal(settings.subdomain.enabled, false);
  assert.equal(settings.subdomain.previews_enabled, false);
  assert.deepEqual(settings.references.domains.map(domain => domain.hostname), worker.domains);
  assert.equal(settings.logpush, false);
  assert.deepEqual(settings.tail_consumers, []);
  if (settings.streaming_tail_consumers === undefined) {
    console.warn("Streaming tail consumers were not reported. Verify their absence manually before allowing traffic.");
  } else {
    assert.deepEqual(settings.streaming_tail_consumers, []);
  }
  const { enabled, issues, logs, traces, redact_query_string } = settings.observability;
  assert.equal(enabled, worker.observability.enabled);
  // Issues defaults to off. Cloudflare may omit this setting or report null.
  if (issues != null) {
    assert.ok(isJsonObject(issues));
    if (issues.enabled !== undefined) assert.equal(issues.enabled, false);
  }
  assert.equal(logs.enabled, enabled);
  assert.equal(traces.enabled, false);
  // Cloudflare defaults omitted export lists to empty. An explicit null is invalid.
  for (const { destinations = [] } of [logs, traces]) assert.deepEqual(destinations, []);
  // With collection disabled, Cloudflare can report both API flags at their defaults.
  const apiDefaults = worker.name.endsWith("-verifier-api") && enabled === false &&
    logs.invocation_logs === true && redact_query_string === false;
  if (!apiDefaults) {
    assert.equal(logs.invocation_logs, false);
    assert.equal(redact_query_string, true);
  }
  if (enabled) {
    assert.equal(logs.persist, true);
    assert.equal(logs.head_sampling_rate, 1);
  }
}

export async function verifyDeployment(read, { worker, source }, namespace, { inspect, bootstrap = false } = {}) {
  const active = await activeVersions(read, worker.name, true);
  const { data: settings } = await read("workers", "get", worker.name);
  checkSettings(settings, worker);
  for (const { version } of active) {
    assert.equal(version.compatibility_date, worker.compatibilityDate);
    // Versions omits compatibility_flags when no flags are explicitly set.
    const { compatibility_flags = [] } = version;
    assert.ok(Array.isArray(compatibility_flags));
    assert.deepEqual(compatibility_flags.toSorted(), (worker.compatibilityFlags ?? []).toSorted());
    assert.equal(version.main_module, "index.js");
    assert.equal(version.modules.length, 1);
    assert.equal(version.modules[0].name, version.main_module);
    assert.equal(version.modules[0].content_base64, source);
    checkBindings(worker, version.env, namespace);
  }
  if (worker.exports?.RotationWorkflow) {
    const { data: workflow } = await read("workflows", "get", worker.name);
    assert.equal(workflow.name, worker.name);
    assert.equal(workflow.script_name, worker.name);
    assert.equal(workflow.class_name, "RotationWorkflow");
    assert.deepEqual(workflow.schedules.map(schedule => schedule.cron), [worker.exports.RotationWorkflow.schedules]);
    if (workflow.script_deleted === undefined) {
      // The optional flag has no default. Confirm the verified Workflow can reach its journal.
      const ledger = await inspect();
      if (bootstrap) assert.equal(ledger, undefined);
      else parseLedger(ledger, worker.env.ISSUER.value);
    } else {
      assert.equal(workflow.script_deleted, false);
    }
  }
  return active.map(({ version, percentage }) => `${version.id} (${percentage}%)`).join(", ");
}
