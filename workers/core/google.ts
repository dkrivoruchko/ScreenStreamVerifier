import {
  bearerTransport, requireGoogleConfig, resolveGoogleBindings, isDecoderEmail, exchangeMtlsToken, scopePrefix,
  type X509Federation, type GoogleEnv,
} from "../shared/google/federation.ts";
import { decodeKmsBytes, crc32c, keyVersionPath, kmsOperation, requireSoftwareKeyVersion } from "../shared/google/kms.ts";
import { requestGoogleJson, requireGoogle, parseTimestampMs } from "../shared/google/transport.ts";
import { isKeyId } from "../shared/v1.ts";
import { ISSUER_SIGNATURE_BYTES } from "./crypto.ts";
import { isPlayPackageName } from "./play.ts";
import { MAX_SIGNING_INPUT_BYTES } from "./token.ts";

export type CoreGoogleEnv = GoogleEnv<X509Federation & { decoder?: string }> & {
  GOOGLE_PLAY?: GcpCredentialBinding;
};

/** Core passes the same absolute deadline in Unix milliseconds through each issuance step. */
export interface PlayClient {
  /** Decode once. Core still has to validate the returned evidence against the request and policy. */
  decode(playToken: string, deadlineMs: number): Promise<{ tokenPayloadExternal: unknown }>;
}

export interface KmsSigner {
  /**
   * Sign the exact token or readiness bytes. Issuance supplies `beforeSign` to
   * recheck eligibility immediately before the KMS fetch. Native federation
   * can still exchange credentials inside that call. Readiness can run during
   * a stop. Both callers must verify the returned signature locally.
   */
  sign(kid: string, input: Uint8Array, deadlineMs: number, beforeSign?: () => Promise<void> | void): Promise<Uint8Array>;
}

async function resolvePlayTransport(env: CoreGoogleEnv, deadlineMs: number) {
  const config = resolveGoogleBindings(env);
  if (config.profile === "native") {
    requireGoogleConfig(env.GOOGLE_PLAY && env.GOOGLE_PLAY !== config.kms);
    return env.GOOGLE_PLAY;
  }
  requireGoogleConfig(!env.GOOGLE_PLAY && isDecoderEmail(config.decoder));
  // Only the impersonated account receives the Play scope.
  const iamTransport = await exchangeMtlsToken(config, "iam", deadlineMs);
  const url = `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${config.decoder}:generateAccessToken`;
  return requestGoogleJson("iam", iamTransport, url, deadlineMs,
    result => bearerTransport("iam", result.accessToken, parseTimestampMs(result.expireTime)),
    { scope: [scopePrefix + "playintegrity"], lifetime: "300s" });
}

/** Pin the Play endpoint to the package from issuer policy before sending any evidence. */
export function createPlayClient(env: CoreGoogleEnv, packageName: string): PlayClient {
  return {
    async decode(playToken, deadlineMs) {
      requireGoogleConfig(isPlayPackageName(packageName));
      const playTransport = await resolvePlayTransport(env, deadlineMs);
      const url = `https://playintegrity.googleapis.com/v1/${packageName}:decodeIntegrityToken`;
      return requestGoogleJson("play", playTransport, url, deadlineMs,
        result => ({ tokenPayloadExternal: result.tokenPayloadExternal }), { integrityToken: playToken });
    },
  };
}

/** Readiness and issuance share the signer. Only issuance needs a Play binding or Android policy. */
export function createKmsSigner(env: GoogleEnv): KmsSigner {
  return {
    async sign(kid, input, deadlineMs, beforeSign) {
      requireGoogle(isKeyId(kid));
      requireGoogle(input.length > 0 && input.length <= MAX_SIGNING_INPUT_BYTES);
      const body = { data: btoa(String.fromCharCode(...input)), dataCrc32c: crc32c(input) };
      const kms = await kmsOperation(env, deadlineMs);
      const path = keyVersionPath(kms.keyRing, kid);
      await beforeSign?.();
      return kms.request(path + ":asymmetricSign", result => {
        requireSoftwareKeyVersion(result, path);
        requireGoogle(result.verifiedDataCrc32c === true);
        return decodeKmsBytes(result.signature, ISSUER_SIGNATURE_BYTES, result.signatureCrc32c);
      }, body);
    },
  };
}
