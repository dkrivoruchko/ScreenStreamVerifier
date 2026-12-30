// Pipe raw instrumentation output here. Only the synthetic test issuer and data are valid.
import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import { decodeBase64url, verifyClientSignature } from "../../workers/core/crypto.ts";
import { parseCanonicalJson, parseClientSignatureAndImportKey, verifyIssueRequest } from "../../workers/core/wire.ts";
import { isCanonicalBase64url } from "../../workers/shared/v1.ts";
import vector from "./vectors/ES256.json" with { type: "json" };

const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
const ath = createHash("sha256").update("YQ.Yg.Yw").digest("base64url");

export async function verifyDeviceSample(sample) {
  const parts = sample.split(".");
  if (parts.length !== 4) throw new Error("Expected POST and proof");
  const [post, header, payload, signature] = parts;
  const body = decodeBase64url(post);
  const issue = await verifyIssueRequest(body, vector.iss);
  if (issue.code !== "ok" || issue.playToken !== "synthetic") throw new Error("Invalid synthetic issuance");

  // The mock credential has no issuer signature. Check proof bytes and the real
  // Keystore signature with the key that authenticated the POST.
  const { key, requestId } = parseCanonicalJson(body);
  const { alg, publicKey, signatureBytes } = await parseClientSignatureAndImportKey(key, undefined, signature);
  const { chal } = parseCanonicalJson(decodeBase64url(payload));
  const expected = { v: 1, aud: vector.iss, ...vector.nestedFields, chal, ath };
  if (!isCanonicalBase64url(chal, 32) || header !== encode({ alg, typ: "ssv-proof+jws" }) ||
      payload !== encode(expected)) throw new Error("Unexpected device proof input");
  if (!await verifyClientSignature(alg, publicKey, Buffer.from(header + "." + payload), signatureBytes)) {
    throw new Error("Invalid device proof signature");
  }
  return { alg, requestId };
}

if (import.meta.main) {
  const prefix = "INSTRUMENTATION_STATUS: verifierSample=";
  const expectedSamples = 5;
  const algorithms = new Set();
  const requestIds = new Set();
  let state = "waiting";
  for await (const line of createInterface({ input: process.stdin })) {
    if (line.startsWith(prefix)) {
      if (state !== "running") throw new Error("Sample outside device test");
      if (requestIds.size === expectedSamples) throw new Error("Too many device samples");
      const { alg, requestId } = await verifyDeviceSample(line.slice(prefix.length));
      if (requestIds.has(requestId)) throw new Error("Repeated device request ID");
      requestIds.add(requestId);
      algorithms.add(alg);
    } else if (line.startsWith("INSTRUMENTATION_STATUS_CODE:")) {
      // 1 starts the test, 2 carries its progress bundles. Only 0 passes the test.
      if (line === "INSTRUMENTATION_STATUS_CODE: 1" && state === "waiting") state = "running";
      else if (line === "INSTRUMENTATION_STATUS_CODE: 0" && state === "running") state = "passed";
      else if (line !== "INSTRUMENTATION_STATUS_CODE: 2") throw new Error("Device test failed or skipped");
    } else if (line.startsWith("INSTRUMENTATION_CODE:")) {
      // AndroidJUnitRunner can finish with RESULT_OK even when the test failed.
      if (state !== "passed" || line !== "INSTRUMENTATION_CODE: -1") throw new Error("Incomplete or failed device test");
      state = "finished";
    } else if (/^INSTRUMENTATION_(ABORTED|FAILED):/.test(line)) {
      throw new Error("Instrumentation failed");
    }
  }
  if (state !== "finished" || requestIds.size !== expectedSamples) {
    throw new Error("Expected one complete device run with five verifier samples");
  }
  console.log(`Verified ${requestIds.size} synthetic POST and proof pairs (${[...algorithms].join(", ")})`);
}
