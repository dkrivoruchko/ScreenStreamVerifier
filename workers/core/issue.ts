import { logFailure, VerifierError, type Stage } from "../shared/log.ts";
import { isReadinessCandidate, keyId, MAX_TOKEN_TTL_SECONDS, type IssuerKey, type IssuerSnapshot } from "../shared/v1.ts";
import { utf8, verifyIssuerSignature } from "./crypto.ts";
import type { KmsSigner, PlayClient } from "./google.ts";
import { evaluatePlayEvidence, type IssuerPolicy } from "./policy.ts";
import { assembleToken, tokenSigningInput, type TokenClaims } from "./token.ts";
import { withTimeout, type IssuerTrust } from "./trust.ts";
import { verifyIssueRequest } from "./wire.ts";

const OPERATION_BUDGET_MS = 15_000;

export type IssueResult =
  | { code: "issued"; credential: string; expiresIn: number }
  | { code: "bad_request" | "denied" | "too_large" | "unavailable" };

/**
 * Issue a credential only after verifying the client proof, Play evidence and KMS signature.
 * The 15-second budget starts at RPC entry (`startedAtMs` in Unix milliseconds). If a call
 * times out or its outcome is uncertain, Core returns `unavailable` without a credential.
 */
export async function issueToken(
  body: Uint8Array, policy: IssuerPolicy, trust: IssuerTrust, play: PlayClient, signer: KmsSigner,
  startedAtMs = trust.now(), logEvents = false,
): Promise<IssueResult> {
  const deadlineMs = startedAtMs + OPERATION_BUDGET_MS;
  let stage: Stage = "snapshot";

  function nowBeforeDeadline() {
    const nowMs = trust.now();
    if (!(nowMs < deadlineMs)) throw new VerifierError(stage, "Issuance deadline exceeded", "timeout");
    return nowMs;
  }

  function selectSigningKey(snapshot: IssuerSnapshot) {
    const nowSeconds = Math.floor(nowBeforeDeadline() / 1000);
    const key = snapshot.keys.find(key =>
      key.start <= nowSeconds && nowSeconds < key.end);
    if (!key) throw new VerifierError("signing_window", "No active issuer key");
    return { key, kid: keyId(snapshot.generation, key.version), nowSeconds };
  }

  async function issue(): Promise<IssueResult | { reason: Stage }> {
    // Pin one version for the entire attempt. A handover must never trigger a
    // second signing request or a replay of the client's Play token.
    const { key, kid } = selectSigningKey(await trust.read());
    stage = "request";
    const request = await verifyIssueRequest(body, trust.iss);
    if (request.code === "denied") return { reason: "proof" };
    if (request.code !== "ok") return request;

    nowBeforeDeadline();
    stage = "play";
    const response = await play.decode(request.playToken, deadlineMs);
    const verdict = evaluatePlayEvidence(response, policy, request.requestHash, nowBeforeDeadline());
    if ("reason" in verdict) return verdict;

    const iat = Math.floor(nowBeforeDeadline() / 1000);
    const exp = Math.min(iat, Math.floor(verdict.timestampMillis / 1000)) + MAX_TOKEN_TTL_SECONDS;
    if (exp <= iat) return { reason: "evidence" };
    return signToken(key, kid, {
      iss: trust.iss, aud: trust.iss, iat, exp, cnf: { jkt: request.jkt }, playIntegrity: verdict.playIntegrity,
    });
  }

  async function signToken(key: IssuerKey, kid: string, claims: TokenClaims): Promise<IssueResult> {
    const { iat, exp } = claims;
    stage = "token_size";
    const signingInput = tokenSigningInput(kid, claims);

    // A refreshed snapshot can shorten the window. Both the signed issue time
    // and the current time must still fall inside it.
    async function requireSigningEligibility() {
      stage = "snapshot";
      const { key: active, kid: activeKid, nowSeconds } = selectSigningKey(await trust.read());
      if (activeKid !== kid || active.pub !== key.pub ||
          iat < active.start || iat > nowSeconds || nowSeconds >= exp) {
        throw new VerifierError("signing_window", "Signing eligibility changed");
      }
      stage = "kms";
    }

    await requireSigningEligibility();
    // Recheck before the KMS fetch. The native binding may still exchange
    // credentials during fetch, so check again when the signature arrives.
    const signature = await signer.sign(kid, signingInput, deadlineMs, requireSigningEligibility);
    await requireSigningEligibility();
    stage = "signature_verify";
    if (!await verifyIssuerSignature(key.pub, signingInput, signature)) {
      throw new VerifierError("signature_verify", "Invalid issuer signature");
    }
    await requireSigningEligibility();
    return { code: "issued", credential: assembleToken(signingInput, signature), expiresIn: exp - iat };
  }

  try {
    const remainingMs = deadlineMs - nowBeforeDeadline();
    const result = await withTimeout(issue(), remainingMs, "deadline");
    nowBeforeDeadline();
    // Only report the final decision. A timed-out operation may still finish later.
    if ("reason" in result) {
      logFailure(logEvents, "issue_denied", result.reason);
      return { code: "denied" };
    }
    return result;
  } catch (error) {
    logFailure(logEvents, "issue_failed", stage, error);
    return { code: "unavailable" };
  }
}

/**
 * Check a candidate against KMS before Rotation publishes it. Sign only the fixed
 * readiness message and return the verdict. This check needs no trusted snapshot.
 */
export async function checkKeyReadiness(
  candidate: unknown, iss: string, signer: KmsSigner, now = Date.now, logEvents = false,
): Promise<"pass" | "fail"> {
  let stage: Stage = "candidate";
  try {
    if (!isReadinessCandidate(candidate, iss)) throw new VerifierError("candidate", "Invalid readiness candidate");
    const message = utf8(["ssv1.readiness", iss, candidate.kid].join("\n"));
    const deadlineMs = now() + OPERATION_BUDGET_MS;
    stage = "kms";
    const signature = await withTimeout(
      signer.sign(candidate.kid, message, deadlineMs), OPERATION_BUDGET_MS, "deadline",
    );
    if (!(now() < deadlineMs)) throw new VerifierError(stage, "Readiness deadline exceeded", "timeout");
    stage = "signature_verify";
    if (!await verifyIssuerSignature(candidate.pub, message, signature)) {
      throw new VerifierError("signature_verify", "Invalid readiness signature");
    }
    return "pass";
  } catch (error) {
    logFailure(logEvents, "readiness_failed", stage, error);
    return "fail";
  }
}
