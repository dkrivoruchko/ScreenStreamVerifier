import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { isCompactJwsText } from "../../workers/shared/v1.ts";
import { iss } from "../shared/android-client.mjs";
import { rpcData } from "./test-server.mjs";

// This synthetic service owns its schema. The unverified read can only reject.
// A real service must also enforce single use and recheck state and expiry at commit.
function matchesRequest(proof, expected) {
  if (!isCompactJwsText(proof)) return false;
  try {
    const encoded = proof.split(".")[1];
    const payload = JSON.parse(Buffer.from(encoded, "base64url"));
    if (Buffer.from(JSON.stringify(payload)).toString("base64url") !== encoded) return false;
    const { v, aud, ath, ...fields } = payload;
    return isDeepStrictEqual(fields, expected);
  } catch {
    return false;
  }
}

export async function checkServiceAdmission(rpc, android, credential, kid) {
  let calls = 0;
  async function verify(request, expected) {
    if (!matchesRequest(request.proof, expected)) return { code: "challenge_rejected" };
    calls++;
    return rpcData(await rpc.verify(request));
  }

  function attempt(expectedId, id = expectedId) {
    const chal = randomBytes(32).toString("base64url");
    const expected = { chal, op: "read", svc: "test", resource: { id: expectedId } };
    const request = android.present(credential, { chal, op: "read", svc: "test", resource: { id } });
    return { request, expected };
  }

  // Coercing the two decimal strings to Number would make them equal.
  const id = "9007199254740993";
  const otherId = "9007199254740992";
  for (const { request, expected } of [attempt(id, otherId), attempt("42", 42)]) {
    assert.deepEqual(await verify(request, expected), { code: "challenge_rejected" });
  }
  assert.equal(calls, 0);

  // Matching fields with a signature for another resource must still reach Core and fail.
  const altered = attempt(id, otherId);
  const [header, payload, signature] = altered.request.proof.split(".");
  const fields = JSON.parse(Buffer.from(payload, "base64url"));
  fields.resource.id = altered.expected.resource.id;
  altered.request.proof = [header, Buffer.from(JSON.stringify(fields)).toString("base64url"), signature].join(".");
  assert.deepEqual(await verify(altered.request, altered.expected), { code: "denied" });
  assert.equal(calls, 1);

  const { request, expected } = attempt(id);
  const facts = await verify(request, expected);
  const { exp } = JSON.parse(Buffer.from(credential.split(".")[1], "base64url"));
  assert.deepEqual(facts, {
    code: "ok", kid, exp, jkt: android.jkt,
    playIntegrity: {
      appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED" },
      accountDetails: { appLicensingVerdict: "UNLICENSED" },
      deviceIntegrity: { deviceAttributes: { sdkVersion: 35 }, future: [true, null] },
    },
  });
  const grant = { iss, kid: facts.kid };
  assert.deepEqual(rpcData(await rpc.status(grant)), { code: "active" });
  return { grant, present: () => attempt(id).request };
}
