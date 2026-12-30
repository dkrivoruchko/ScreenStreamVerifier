import { VerifierError } from "../shared/log.ts";
import { base64url, isUuidV4, isJsonObject, ISSUER_PUBLIC_KEY_BYTES } from "../shared/v1.ts";
import type { GoogleEnv } from "../shared/google/federation.ts";
import { decodeKmsBytes, kmsOperation, keyVersionPath, requireSoftwareKeyVersion, signingKeyId } from "../shared/google/kms.ts";
import { requireGoogle, type JsonObject } from "../shared/google/transport.ts";

export type RotationGoogleEnv = GoogleEnv;
export type KmsVersion = { kid: string; state: string };

export class KmsKeyConflict extends VerifierError {
  constructor() {
    super("kms", "Unexpected signing key", "response", 200);
  }
}

/** The Workflow manages one named CryptoKey per logical issuer key. */
export interface RotationGoogleClient {
  /** Create or resume the exact name already reserved by the journal. */
  ensure(kid: string, reservationId: string): Promise<KmsVersion>;
  get(kid: string): Promise<KmsVersion>;
  /** Return the raw ML-DSA-44 public key as unpadded base64url for Core's readiness check. */
  publicKey(kid: string): Promise<string>;
  /** The Workflow confirms the disabled state with a separate read before retiring the reference. */
  disable(kid: string, reservationId: string): Promise<void>;
}

const issuerAlgorithm = "PQ_SIGN_ML_DSA_44";
const purpose = "ASYMMETRIC_SIGN";
const generationLabel = "verifier-generation";
const reservationLabel = "verifier-reservation";
const versionTemplate = { algorithm: issuerAlgorithm, protectionLevel: "SOFTWARE" };

function requireSigningKey(value: JsonObject, name: string, kid: string, reservationId: string) {
  requireGoogle(value.name === name && value.purpose === purpose
    && isJsonObject(value.versionTemplate)
    && value.versionTemplate.algorithm === versionTemplate.algorithm
    && value.versionTemplate.protectionLevel === versionTemplate.protectionLevel
    && isJsonObject(value.labels) && value.labels[generationLabel] === kid.slice(0, kid.indexOf("."))
    && value.labels[reservationLabel] === reservationId
    && (value.importOnly === undefined || value.importOnly === false));
}

/** Check the identity and origin before the journal uses the KMS version state. */
function parseKmsVersion(value: JsonObject, name: string, kid: string): KmsVersion {
  requireSoftwareKeyVersion(value, name);
  requireGoogle(value.algorithm === issuerAlgorithm
    && !("importJob" in value) && !("importTime" in value) && !("importFailureReason" in value)
    && !("externalProtectionLevelOptions" in value)
    && (value.reimportEligible === undefined || value.reimportEligible === false)
    && typeof value.state === "string" && /^[A-Z_]+$/.test(value.state));
  return { kid, state: value.state };
}

export function isKmsStatus(error: unknown, status: number) {
  return error instanceof VerifierError && error.stage === "kms" && error.kind === "http" && error.status === status;
}

/** A verified response with mismatched metadata requires operator attention. */
function checkReservedKey<T>(check: () => T): T {
  try {
    return check();
  } catch {
    throw new KmsKeyConflict();
  }
}

export function createRotationGoogleClient(env: RotationGoogleEnv): RotationGoogleClient {
  async function beginOperation(kid: string) {
    const id = signingKeyId(kid);
    const kms = await kmsOperation(env, Date.now() + 30_000);
    const collection = kms.keyRing + "/cryptoKeys";
    const name = `${collection}/${id}`;
    return { kms, id, collection, name, path: keyVersionPath(kms.keyRing, kid) };
  }

  return {
    async ensure(kid, reservationId) {
      requireGoogle(isUuidV4(reservationId));
      const { kms, id, collection, name, path } = await beginOperation(kid);
      const readKey = () => kms.request(name, result => result);
      let key: JsonObject;
      try {
        key = await readKey();
      } catch (error) {
        if (!isKmsStatus(error, 404)) throw error;
        try {
          // Cloud KMS creates version 1 with the key unless skipInitialVersionCreation is true.
          key = await kms.request(`${collection}?cryptoKeyId=${id}`, result => result, {
            purpose, versionTemplate, labels: { [generationLabel]: kid.slice(0, kid.indexOf(".")), [reservationLabel]: reservationId },
          });
        } catch (error) {
          if (!isKmsStatus(error, 409)) throw error;
          key = await readKey();
        }
      }
      checkReservedKey(() => requireSigningKey(key, name, kid, reservationId));
      const result = await kms.request(path, result => result);
      return checkReservedKey(() => parseKmsVersion(result, path, kid));
    },

    async get(kid) {
      const { kms, path } = await beginOperation(kid);
      return kms.request(path, result => parseKmsVersion(result, path, kid));
    },

    async publicKey(kid) {
      const { kms, path } = await beginOperation(kid);
      return kms.request(path + "/publicKey?publicKeyFormat=NIST_PQC", result => {
        requireSoftwareKeyVersion(result, path);
        requireGoogle(result.algorithm === issuerAlgorithm && result.publicKeyFormat === "NIST_PQC"
          && isJsonObject(result.publicKey));
        return base64url(decodeKmsBytes(result.publicKey.data, ISSUER_PUBLIC_KEY_BYTES, result.publicKey.crc32cChecksum));
      });
    },

    async disable(kid, reservationId) {
      requireGoogle(isUuidV4(reservationId));
      const { kms, name, path } = await beginOperation(kid);
      // A stop can retire a reservation whose existing key failed the ownership check.
      await kms.request(name, result => requireSigningKey(result, name, kid, reservationId));
      await kms.request(path + "?updateMask=state", result => {
        requireGoogle(parseKmsVersion(result, path, kid).state === "DISABLED");
      }, { state: "DISABLED" }, "PATCH");
    },
  };
}
