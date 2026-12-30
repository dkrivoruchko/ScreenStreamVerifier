import { bindings } from "cf/config";
import { isJsonObject } from "./shared/v1.ts";
import { requireGoogle } from "./shared/google/transport.ts";
import {
  audiencePrefix, isCertificateChain, isDecoderEmail, isKeyRingPath, providerPathPattern, scopePrefix,
  type X509Federation, type NativeFederation,
} from "./shared/google/federation.ts";

/**
 * Use Google resource names for the KMS key ring and workload identity provider.
 * For X.509, supply the public DER certificates as base64 strings, leaf first.
 * The private key stays in Cloudflare's mTLS store.
 */
type WorkerGoogleConfig = {
  keyRing: string;
  provider: string;
} & ({ profile: "native" } | { profile: "x509"; certificateId: string; chain: string[] });

type CoreGoogleConfig = WorkerGoogleConfig & { decoder: string };

function parseGoogleConfig(input: unknown): WorkerGoogleConfig {
  requireGoogle(isJsonObject(input));
  const { keyRing, provider, profile, certificateId, chain } = input;
  requireGoogle(isKeyRingPath(keyRing) && typeof provider === "string" && providerPathPattern.test(provider));
  const fields = ["keyRing", "provider", "profile"];
  if (profile === "x509") fields.push("certificateId", "chain");
  requireGoogle(Object.keys(input).every(field => fields.includes(field)));
  if (profile === "native") return { keyRing, provider, profile };
  requireGoogle(profile === "x509" && typeof certificateId === "string" && /^[\w-]+$/.test(certificateId));
  requireGoogle(isCertificateChain(chain));
  return { keyRing, provider, profile, certificateId, chain };
}

/**
 * Validate both Workers' trusted settings together.
 * Empty settings leave Google access unprovisioned. Otherwise the Workers must
 * share a key ring, federation profile and provider. This check rejects shared X.509
 * certificate IDs and leaf certificates. Operators must configure separate IAM
 * grants for each Worker identity.
 */
export function parseGoogleIdentities(input: unknown): { core?: CoreGoogleConfig; rotation?: WorkerGoogleConfig } {
  requireGoogle(isJsonObject(input));
  if (!Object.keys(input).length) return {};
  requireGoogle(Object.keys(input).length === 2 && isJsonObject(input.core));
  const { decoder, ...coreConfig } = input.core;
  requireGoogle(isDecoderEmail(decoder));
  const core = { ...parseGoogleConfig(coreConfig), decoder };
  const rotation = parseGoogleConfig(input.rotation);
  requireGoogle(core.profile === rotation.profile && core.keyRing === rotation.keyRing && core.provider === rotation.provider);
  if (core.profile === "x509" && rotation.profile === "x509") {
    requireGoogle(core.certificateId !== rotation.certificateId && core.chain[0] !== rotation.chain[0]);
  }
  return { core, rotation };
}

function nativeCredential(provider: string, ...[scope, decoder]: ["cloudkms"] | ["playintegrity", string]) {
  // IAM must trust the account's /federated issuer, deployed execution and
  // the exact Worker subject. Enable only when the applicable terms allow it.
  return bindings.federatedCredential({
    provider: "gcp",
    workloadIdentityProvider: provider,
    audience: "https:" + audiencePrefix + provider,
    scopes: [scopePrefix + scope],
    ...(scope === "playintegrity" && { serviceAccount: decoder }),
    dev: { remote: false },
  });
}

function googleBindings(config: WorkerGoogleConfig, decoder?: string) {
  const { keyRing, profile, provider } = config;
  requireGoogle(providerPathPattern.test(provider));
  if (profile === "native") {
    const google: NativeFederation = { keyRing, profile };
    return {
      GOOGLE: bindings.json(google),
      GOOGLE_KMS: nativeCredential(provider, "cloudkms"),
      ...(decoder && { GOOGLE_PLAY: nativeCredential(provider, "playintegrity", decoder) }),
    };
  }
  requireGoogle(profile === "x509" && config.certificateId);
  const google: X509Federation = {
    profile, keyRing, audience: audiencePrefix + provider, chain: config.chain,
  };
  return {
    GOOGLE: bindings.json({ ...google, ...(decoder && { decoder }) }),
    GOOGLE_MTLS: bindings.mtlsCertificate({ id: config.certificateId, dev: { remote: false } }),
  };
}

/** Only Core impersonates the decoder. It uses its own identity for KMS calls. */
export function coreGoogleBindings(config?: CoreGoogleConfig) {
  if (!config) return {};
  requireGoogle(isDecoderEmail(config.decoder));
  return googleBindings(config, config.decoder);
}

export function rotationGoogleBindings(config?: WorkerGoogleConfig) {
  return config ? googleBindings(config) : {};
}
