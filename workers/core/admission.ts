import { logFailure, VerifierError } from "../shared/log.ts";
import { hasExactFields, isJsonObject, type IssuerSnapshot } from "../shared/v1.ts";
import {
  assertWire, decodeBase64url, hashBase64url, InvalidWireData, utf8,
  verifyClientSignature, verifyIssuerSignature,
} from "./crypto.ts";
import {
  splitJws, parseTokenClaims, readTokenKey, parseKeyId, type TokenClaims,
} from "./token.ts";
import type { IssuerTrust } from "./trust.ts";
import {
  assertOrderedFields, MAX_CLIENT_KEY_BYTES, parseCanonicalJson, parseClientSignatureAndImportKey,
} from "./wire.ts";

type AdmissionResult =
  | ({ code: "ok"; jkt: string; kid: string } & Pick<TokenClaims, "exp" | "playIntegrity">)
  | { code: "unavailable" | "denied" | "expired" | "revoked" };

// A failed trust read is an outage even if the binding throws a parsing error.
async function readSnapshot(trust: IssuerTrust) {
  try {
    return await trust.read();
  } catch (error) {
    if (error instanceof VerifierError) throw error;
    throw new VerifierError("snapshot", "Snapshot unavailable");
  }
}

/** A grant survives key retirement. An unverified kid never triggers an extra snapshot read. */
function resolveKeyVersion(snapshot: IssuerSnapshot, generation: string, version: number) {
  if (generation !== snapshot.generation) return "revoked";
  if (version > snapshot.keys.at(-1)!.version) throw new VerifierError("snapshot", "Unknown issuer key version");
  return "active";
}

/** Authenticate the whole proof. Only the service interprets its own signed fields. */
async function verifyProof(credential: string, clientKeyBytes: Uint8Array, proof: string, iss: string) {
  const { header, input, payloadSegment, signatureSegment } = splitJws(proof);
  assertOrderedFields(header, "alg", "typ");
  assertWire(header.typ === "ssv-proof+jws");
  const { alg, publicKey, signatureBytes } =
    await parseClientSignatureAndImportKey(parseCanonicalJson(clientKeyBytes), header.alg, signatureSegment);
  assertWire(await verifyClientSignature(alg, publicKey, utf8(input), signatureBytes));

  const proofPayload = parseCanonicalJson(decodeBase64url(payloadSegment));
  assertWire(isJsonObject(proofPayload) && proofPayload.v === 1 && proofPayload.aud === iss);
  assertWire(proofPayload.ath === await hashBase64url("SHA-256", utf8(credential)));
}

/**
 * Check the token, original client key bytes and proof without calling Google.
 * The service must atomically consume the challenge and check its fields in this proof before calling verify.
 * It owns authorization and rechecks both expiry times when committing a grant.
 */
export async function verifyAdmission(
  request: unknown, trust: IssuerTrust, logEvents = false,
): Promise<AdmissionResult> {
  try {
    // IssuerTrust.read rejects either stop and unusable state before any client input is examined.
    const snapshot = await readSnapshot(trust);
    // Service errors must not cause Android to discard a usable token.
    if (!hasExactFields(request, ["iss", "credential", "key", "proof"]) || request.iss !== trust.iss ||
        typeof request.credential !== "string" || !(request.key instanceof Uint8Array) || typeof request.proof !== "string") {
      throw new VerifierError("admission", "Invalid admission request or issuer");
    }
    const { credential, key: clientKeyBytes, proof } = request;
    const token = splitJws(credential);
    const { kid, generation, version } = readTokenKey(token.header);
    // Malformed encoding wins over revocation. Signature length and claims still require a known key.
    const payload = decodeBase64url(token.payloadSegment);
    const signature = decodeBase64url(token.signatureSegment);
    const code = resolveKeyVersion(snapshot, generation, version);
    if (code !== "active") return { code };
    // Admission also needs the actual public key, even for an older version.
    const issuerKey = snapshot.keys.find(key => key.version === version);
    if (!issuerKey) return { code: "denied" };

    // Android uses these codes for recovery. Check the signature and binding
    // before reporting expiry, then check the proof.
    assertWire(await verifyIssuerSignature(issuerKey.pub, utf8(token.input), signature));
    const { iat, exp, cnf, playIntegrity } = parseTokenClaims(payload, trust.iss);
    assertWire(issuerKey.start <= iat && iat < issuerKey.end);
    assertWire(clientKeyBytes.byteLength <= MAX_CLIENT_KEY_BYTES);
    assertWire(cnf.jkt === await hashBase64url("SHA-256", clientKeyBytes));
    const nowSeconds = Math.floor(trust.now() / 1000);
    assertWire(iat <= nowSeconds);
    if (nowSeconds >= exp) return { code: "expired" };

    // Only the service sees the envelope and can enforce the 24 KiB total.
    await verifyProof(credential, clientKeyBytes, proof, trust.iss);
    return { code: "ok", jkt: cnf.jkt, kid, exp, playIntegrity };
  } catch (error) {
    if (error instanceof InvalidWireData) return { code: "denied" };
    logFailure(logEvents, "admission_unavailable", "admission", error);
    return { code: "unavailable" };
  }
}

/**
 * Check revocation before each protected action using the issuer and kid saved at admission.
 * The service must defer on unavailable state and never reuse an earlier answer.
 */
export async function checkGrantStatus(
  request: unknown, trust: IssuerTrust, logEvents = false,
): Promise<{ code: "active" | "revoked" | "unavailable" }> {
  try {
    const snapshot = await readSnapshot(trust);
    if (!hasExactFields(request, ["iss", "kid"]) || request.iss !== trust.iss) {
      throw new VerifierError("status", "Invalid grant record or issuer");
    }
    const { generation, version } = parseKeyId(request.kid);
    return { code: resolveKeyVersion(snapshot, generation, version) };
  } catch (error) {
    logFailure(logEvents, "status_unavailable", "status", error);
    return { code: "unavailable" };
  }
}
