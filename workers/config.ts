import { bindings, exports, type JsonBinding } from "cf/config";
import { parsePolicy } from "./core/policy.ts";
import { parseCoreControls } from "./core/trust.ts";
import { coreGoogleBindings, parseGoogleIdentities, rotationGoogleBindings } from "./google-bindings.ts";

const workerDefaults = {
  // Match the workerd version locked by the plugin and test server.
  compatibilityDate: "2026-12-17",
  workersDev: false,
  previewUrls: false,
  domains: [],
  triggers: [],
};

// Rejected HTTP requests can carry sensitive URLs. Keep the public Worker and local builds quiet.
const noLogs = {
  enabled: false,
  issues: { enabled: false },
  logs: { enabled: false, invocationLogs: false },
  traces: { enabled: false },
  redactQueryString: true,
};

// The launcher can report these messages. Never include setting values.
export class ConfigError extends Error {}

// Parser errors can include arbitrary input or internal details.
function validate<T>(message: string, parse: () => T): T {
  try {
    return parse();
  } catch {
    throw new ConfigError(message);
  }
}

function checkSize(name: string, value: unknown) {
  // Use a conservative 5 KB bound on the actual JSON sent to Workers.
  if (new TextEncoder().encode(JSON.stringify(value)).length > 5_000) {
    throw new ConfigError(name + " exceeds 5 KB");
  }
}

function checkGoogleSize(name: string, workerBindings: { GOOGLE?: JsonBinding }) {
  if (!workerBindings.GOOGLE) throw new ConfigError("Missing " + name);
  checkSize(name, workerBindings.GOOGLE.value);
}

/** Only the release launcher supplies RELEASE_* values. Operator choices stay separate. */
function parseBuildSettings(mode: string | undefined, env: Record<string, string | undefined>) {
  if (mode === "development") {
    return {
      accountId: undefined, hostname: undefined, namespace: "1", rateLimit: 60,
      controls: { iss: "", stop: true, generation: null }, policy: {}, google: parseGoogleIdentities({}),
    };
  }
  if (mode !== "dev" && mode !== "prod") throw new ConfigError("Expected dev or prod build mode");
  const { BUILD_CORE } = env;
  if (BUILD_CORE !== "stopped" && BUILD_CORE !== "running") throw new ConfigError("Invalid BUILD_CORE");

  const prefix = "RELEASE_";
  const unusedSettings = new Set(Object.keys(env)
    .filter(key => key.startsWith(prefix))
    .map(key => key.slice(prefix.length)));
  function requiredSetting(name: string) {
    const value = env[prefix + name];
    if (!unusedSettings.delete(name) || typeof value !== "string" || !value || /\s/.test(value)) {
      throw new ConfigError("Missing or invalid " + name);
    }
    return value;
  }
  function positiveIntegerSetting(name: string) {
    const text = requiredSetting(name);
    if (!/^[1-9]\d*$/.test(text)) throw new ConfigError("Invalid " + name);
    const value = Number(text);
    if (!Number.isSafeInteger(value)) throw new ConfigError("Invalid " + name);
    return value;
  }

  const accountId = requiredSetting("CLOUDFLARE_ACCOUNT_ID");
  if (!/^[a-f0-9]{32}$/.test(accountId)) throw new ConfigError("Invalid CLOUDFLARE_ACCOUNT_ID");
  const iss = requiredSetting("ISSUER_ORIGIN");
  const rateLimit = positiveIntegerSetting("RATE_LIMIT_PER_MINUTE");
  const generation = BUILD_CORE === "stopped" && !unusedSettings.has("ISSUER_GENERATION")
    ? null : requiredSetting("ISSUER_GENERATION");
  const controls = validate("Invalid ISSUER_ORIGIN or ISSUER_GENERATION", () =>
    parseCoreControls({ iss, stop: BUILD_CORE === "stopped", generation }));

  const policy = {
    v: 1, iss, packageName: requiredSetting("ANDROID_PACKAGE_NAME"),
    signers: requiredSetting("ANDROID_SIGNERS_SHA256").split(","),
  };
  checkSize("POLICY", policy);
  validate("Invalid Android policy or signing fingerprints", () => parsePolicy(policy, iss));

  const profile = requiredSetting("GOOGLE_FEDERATION_PROFILE");
  const keyRing = requiredSetting("GOOGLE_KMS_KEY_RING");
  const provider = requiredSetting("GOOGLE_PROVIDER");
  function identity(role: "CORE" | "ROTATION") {
    return {
      profile, keyRing, provider,
      ...(profile === "x509" && {
        certificateId: requiredSetting(role + "_CERTIFICATE_ID"),
        chain: requiredSetting(role + "_CERTIFICATE_CHAIN").split(","),
      }),
    };
  }
  const identities = {
    core: { ...identity("CORE"), decoder: requiredSetting("GOOGLE_PLAY_DECODER") },
    rotation: identity("ROTATION"),
  };
  if (unusedSettings.size) throw new ConfigError("Unexpected or incompatible release variables");
  const google = validate("Invalid Google resources or federation profile", () => parseGoogleIdentities(identities));
  const hostname = new URL(iss).hostname;
  return { accountId, hostname, namespace: mode === "dev" ? "51001" : "51002", rateLimit, controls, policy, google };
}

export function readConfig(mode: string | undefined, env: Record<string, string | undefined> = process.env) {
  const { accountId, hostname, namespace, rateLimit, controls, policy, google } = parseBuildSettings(mode, env);
  const local = mode === "development";
  const prefix = local ? "verifier-" : `${mode}-verifier-`;
  const coreName = prefix + "core";
  const rotationName = prefix + "rotation";
  // Invocation records include request metadata. Collect classified events on private Workers only.
  const privateObservability = local ? noLogs : {
    // The script-settings PATCH schema also requires the top-level enabled flag.
    enabled: true,
    issues: { enabled: false },
    logs: { enabled: true, headSamplingRate: 1, invocationLogs: false, persist: true },
    traces: { enabled: false },
    redactQueryString: true,
  };
  const LOG_EVENTS = bindings.json(!local);
  const ISSUER = bindings.text(controls.iss);
  const coreGoogle = coreGoogleBindings(google.core);
  const rotationGoogle = rotationGoogleBindings(google.rotation);
  if (!local) {
    checkGoogleSize("Core GOOGLE", coreGoogle);
    checkGoogleSize("Rotation GOOGLE", rotationGoogle);
  }

  return {
    accountId,
    api: {
      ...workerDefaults,
      observability: noLogs,
      name: prefix + "api",
      domains: hostname ? [hostname] : [],
      env: {
        LOG_EVENTS: bindings.json(false), ISSUER,
        // All clients of this issuer share the approximate limit at each Cloudflare location.
        RATE_LIMIT: bindings.rateLimit({ namespace, simple: { limit: rateLimit, period: 60 } }),
        ISSUE: bindings.worker({ worker: coreName, exportName: "Issue" }),
      },
    },
    core: {
      ...workerDefaults,
      observability: privateObservability,
      name: coreName,
      compatibilityFlags: ["webcrypto_modern_algorithms"],
      env: {
        LOG_EVENTS,
        CORE_CONTROLS: bindings.json(controls),
        POLICY: bindings.json(policy),
        // Stopped Core can check readiness before Rotation exists. Local tests exercise both bindings.
        ...((local || !controls.stop) && { SNAPSHOT: bindings.worker({ worker: rotationName, exportName: "Snapshot" }) }),
        ...coreGoogle,
      },
    },
    rotation: {
      ...workerDefaults,
      observability: privateObservability,
      name: rotationName,
      exports: {
        RotationState: exports.durableObject({ storage: "sqlite" }),
        RotationWorkflow: exports.workflow({ name: rotationName, schedules: "0 * * * *" }),
      },
      env: {
        LOG_EVENTS, ISSUER,
        STATE: bindings.durableObject({ worker: rotationName, exportName: "RotationState" }),
        READINESS: bindings.worker({ worker: coreName, exportName: "Readiness" }),
        ...rotationGoogle,
      },
    },
  };
}
