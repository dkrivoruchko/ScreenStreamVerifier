import { VerifierError } from "../log.ts";
import { isPositiveInteger } from "../v1.ts";
import { expiredCredential, googleErrorMessage, requestGoogleJson, requireGoogle, type GoogleTransport } from "./transport.ts";

export const scopePrefix = "https://www.googleapis.com/auth/";
export const audiencePrefix = "//iam.googleapis.com/";
export const providerPathPattern = /^projects\/[1-9]\d*\/locations\/global\/workloadIdentityPools\/[a-z0-9-]+\/providers\/[a-z0-9-]+$/;
const decoderEmailPattern = /^[a-z][a-z0-9-]*@[a-z][a-z0-9-]*\.iam\.gserviceaccount\.com$/;
const keyRingPathPattern = /^projects\/[a-z0-9][a-z0-9-]*\/locations\/[a-z][a-z0-9-]*\/keyRings\/[\w-]{1,63}$/;
const accessTokenType = "urn:ietf:params:oauth:token-type:access_token";

export type NativeFederation = { profile: "native"; keyRing: string };
export type X509Federation = { profile: "x509"; keyRing: string; audience: string; chain: string[] };

export type GoogleEnv<T extends X509Federation = X509Federation> = {
  GOOGLE?: NativeFederation | T;
  GOOGLE_KMS?: GcpCredentialBinding;
  GOOGLE_MTLS?: GoogleTransport;
};

export function isKeyRingPath(value: unknown): value is string {
  return typeof value === "string" && keyRingPathPattern.test(value);
}

export function isDecoderEmail(value: unknown): value is string {
  return typeof value === "string" && decoderEmailPattern.test(value);
}

/** Check the chain's encoding. Google verifies certificate trust and the match to the mTLS leaf. */
export function isCertificateChain(chain: unknown): chain is string[] {
  try {
    if (!Array.isArray(chain) || !chain.length || chain.length > 5) return false;
    for (const cert of chain) {
      if (typeof cert !== "string" || !cert || cert !== btoa(atob(cert))) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function requireGoogleConfig(condition: unknown): asserts condition {
  if (!condition) throw new VerifierError("config", googleErrorMessage);
}

/** Reject absent or mixed KMS bindings. Switching federation profiles requires redeployment. */
export function resolveGoogleBindings<T extends X509Federation>(env: GoogleEnv<T>) {
  const config = env.GOOGLE;
  requireGoogleConfig(config && isKeyRingPath(config.keyRing));
  if (config.profile === "native") {
    requireGoogleConfig(env.GOOGLE_KMS && !env.GOOGLE_MTLS);
    return { ...config, kms: env.GOOGLE_KMS };
  }
  requireGoogleConfig(config.profile === "x509" && env.GOOGLE_MTLS && !env.GOOGLE_KMS);
  requireGoogleConfig(typeof config.audience === "string" && config.audience.startsWith(audiencePrefix)
    && providerPathPattern.test(config.audience.slice(audiencePrefix.length)));
  requireGoogleConfig(isCertificateChain(config.chain));
  return { ...config, mtls: env.GOOGLE_MTLS };
}

/** Callers must pin the URL to the Google endpoint for this scope. Expiry is in Unix milliseconds. */
export function bearerTransport(source: "sts" | "iam", value: unknown, expiresAtMs: number): GoogleTransport {
  requireGoogle(typeof value === "string" && /^[a-zA-Z0-9._~+/-]+=*$/.test(value));
  return {
    fetch(url, init) {
      if (!(Date.now() < expiresAtMs)) throw expiredCredential[source];
      const headers = new Headers(init?.headers);
      headers.set("Authorization", "Bearer " + value);
      return fetch(url, { ...init, headers });
    },
  };
}

/**
 * Use the Worker's mTLS binding only for the Security Token Service exchange.
 * Keep the resulting credential local to one operation so concurrent calls
 * cannot share tokens across Workers or scopes.
 */
export async function exchangeMtlsToken(
  config: X509Federation & { mtls: GoogleTransport }, purpose: "cloudkms" | "iam", deadlineMs: number,
): Promise<GoogleTransport> {
  const startedAtMs = Date.now();
  const body = {
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    audience: config.audience,
    scope: scopePrefix + purpose,
    requested_token_type: accessTokenType,
    subject_token_type: "urn:ietf:params:oauth:token-type:mtls",
    subject_token: JSON.stringify(config.chain),
  };
  return requestGoogleJson("sts", config.mtls, "https://sts.mtls.googleapis.com/v1/token", deadlineMs, token => {
    const ttlSeconds = token.expires_in;
    requireGoogle(token.token_type === "Bearer" && token.issued_token_type === accessTokenType
      && isPositiveInteger(ttlSeconds));
    return bearerTransport("sts", token.access_token, startedAtMs + ttlSeconds * 1000);
  }, body);
}
