import { hasExactFields, isCanonicalBase64url, isIssuerOrigin, isPlainObject } from "../shared/v1.ts";
import { isPlayPackageName, readPlayClaims, type PlayIntegrityClaims } from "./play.ts";

/** Issuer rules for new tokens. Changes do not invalidate previously issued tokens. */
export type IssuerPolicy = {
  packageName: string;
  signers: Set<string>;
};

function normalizeSignerDigest(value: unknown): string | null {
  if (typeof value !== "string") return null;
  // Google specifies URL-safe base64. Padding does not change the digest.
  const unpadded = value.endsWith("=") ? value.slice(0, -1) : value;
  return isCanonicalBase64url(unpadded, 32) ? unpadded : null;
}

export function parsePolicy(input: unknown, iss: string): IssuerPolicy {
  if (!hasExactFields(input, ["v", "iss", "packageName", "signers"]) ||
      input.v !== 1 || !isIssuerOrigin(iss) || input.iss !== iss ||
      !isPlayPackageName(input.packageName) ||
      !Array.isArray(input.signers) || !input.signers.length) {
    throw new Error("Invalid issuer policy");
  }
  const signers = new Set<string>();
  for (const value of input.signers) {
    const digest = normalizeSignerDigest(value);
    if (!digest) throw new Error("Invalid certificate digest");
    signers.add(digest);
  }
  if (signers.size !== input.signers.length) throw new Error("Duplicate configured signer");
  return { packageName: input.packageName, signers };
}

type PlayVerdict =
  | { reason: "evidence" | "request" | "testing" | "app_unevaluated" | "package" | "signer" }
  | { timestampMillis: number; playIntegrity: PlayIntegrityClaims };

/** The Google adapter handles decode failures separately from rejected evidence. */
export function evaluatePlayEvidence(
  response: unknown, policy: IssuerPolicy, requestHash: string, nowMs: number,
): PlayVerdict {
  if (!isPlainObject(response) || !isPlainObject(response.tokenPayloadExternal)) return { reason: "evidence" };
  const { requestDetails: request, appIntegrity: app, testingDetails: testing } = response.tokenPayloadExternal;
  if (!isPlainObject(request) || request.requestHash !== requestHash ||
      typeof request.timestampMillis !== "string" || !/^[0-9]+$/.test(request.timestampMillis)) {
    return { reason: "request" };
  }
  const timestampMillis = Number(request.timestampMillis);
  const ageMs = nowMs - timestampMillis;
  if (!Number.isSafeInteger(timestampMillis) || ageMs < -10_000 || ageMs > 120_000) return { reason: "request" };

  if (testing !== undefined && (!isPlainObject(testing) ||
      (testing.isTestingResponse !== undefined && testing.isTestingResponse !== false))) {
    return { reason: "testing" };
  }
  if (!isPlainObject(app)) return { reason: "evidence" };
  // Play omits the app identity fields when it cannot evaluate the app.
  if (app.appRecognitionVerdict === "UNEVALUATED") return { reason: "app_unevaluated" };
  if (!isPlayPackageName(request.requestPackageName) || !isPlayPackageName(app.packageName)) {
    return { reason: "evidence" };
  }
  const playIntegrity = readPlayClaims(response.tokenPayloadExternal);
  if (!playIntegrity) return { reason: "evidence" };

  // Never classify malformed or incomplete evidence as a configuration mismatch.
  const digests = app.certificateSha256Digest;
  if (!Array.isArray(digests) || !digests.length) return { reason: "evidence" };
  let signersMatch = true;
  for (const value of digests) {
    const digest = normalizeSignerDigest(value);
    if (!digest) return { reason: "evidence" };
    if (!policy.signers.has(digest)) signersMatch = false;
  }
  const packageMatches = request.requestPackageName === policy.packageName && app.packageName === policy.packageName;
  if (!packageMatches) return { reason: "package" };
  if (!signersMatch) return { reason: "signer" };
  return { timestampMillis, playIntegrity };
}
