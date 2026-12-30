import { test } from "node:test";
import assert from "node:assert/strict";
import { iss } from "../shared/android-client.mjs";
import { signerA, signerB, signerC, playPayload, policyConfig, nowMs } from "./fixtures.mjs";
import { evaluatePlayEvidence, parsePolicy } from "../../workers/core/policy.ts";

const requestHash = "A".repeat(64);
const config = policyConfig();
const policy = parsePolicy(config, iss);
const evaluatePayload = (value, current = policy) =>
  evaluatePlayEvidence({ tokenPayloadExternal: value }, current, requestHash, nowMs);

function expectDenial(value, reason, current = policy) {
  assert.deepEqual(evaluatePayload(value, current), { reason });
}

test("policy requires one flat, nonempty list of unique SHA-256 fingerprints", () => {
  for (const patch of [
    { v: 2 }, { iss: iss + ".other" }, { packageName: "x/y" }, { extra: true },
    ...[undefined, signerA, [], [[signerA]], [signerA, signerA + "="], ["bad"], [signerA + "=="],
      ["A".repeat(42) + "B"], ["A".repeat(42) + "B="]]
      .map(signers => ({ signers })),
  ]) assert.throws(() => parsePolicy({ ...config, ...patch }, iss));
});

test("the Play timestamp accepts exactly the inclusive age window", () => {
  for (const ageMs of [-10001, -10000, 120000, 120001]) {
    const value = playPayload(requestHash);
    value.requestDetails.timestampMillis = String(nowMs - ageMs);
    if (ageMs === -10000 || ageMs === 120000) {
      assert.equal(evaluatePayload(value).timestampMillis, nowMs - ageMs);
    } else expectDenial(value, "request");
  }
});

test("unusable evidence is distinct from a mismatched request, package or signer", () => {
  for (const field of ["requestDetails", "appIntegrity", "deviceIntegrity", "accountDetails"]) {
    for (const bad of [null, [], undefined, true]) {
      expectDenial({ ...playPayload(requestHash), [field]: bad }, field === "requestDetails" ? "request" : "evidence");
    }
  }
  for (const [field, patch, stage = "evidence"] of [
    ["requestDetails", { requestPackageName: "other.example" }, "package"],
    ["appIntegrity", { packageName: "other.example" }, "package"],
    ["requestDetails", { requestPackageName: undefined }],
    ["appIntegrity", { packageName: "" }],
    ["requestDetails", { requestHash: requestHash + "=" }, "request"],
    ...[nowMs, null, String(nowMs) + ".0", "+1", "1e9", ""]
      .map(timestampMillis => ["requestDetails", { timestampMillis }, "request"]),
    ["appIntegrity", { appRecognitionVerdict: "UNEVALUATED" }, "app_unevaluated"],
    ...["UNKNOWN", "OTHER", undefined].map(appRecognitionVerdict => ["appIntegrity", { appRecognitionVerdict }]),
    ["testingDetails", { isTestingResponse: true }, "testing"],
    ["testingDetails", { isTestingResponse: "false" }, "testing"],
    ["deviceIntegrity", { deviceRecognitionVerdict: [null] }], ["deviceIntegrity", { deviceRecognitionVerdict: null }],
    ...["", 42, null, undefined].map(appLicensingVerdict => ["accountDetails", { appLicensingVerdict }]),
  ]) {
    const value = playPayload(requestHash);
    Object.assign(value[field], patch);
    expectDenial(value, stage);
  }
});

test("testing details may omit the flag, but must be an object when present", () => {
  const value = playPayload(requestHash);
  delete value.testingDetails;
  assert.ok(evaluatePayload(value).playIntegrity);
  for (const testingDetails of [{}, { isTestingResponse: false }]) {
    assert.ok(evaluatePayload({ ...value, testingDetails }).playIntegrity);
  }
  for (const testingDetails of [null, []]) expectDenial({ ...value, testingDetails }, "testing");
});

test("issuance ignores app version codes and still checks signers", () => {
  const current = parsePolicy({ ...config, signers: [signerA, signerB] }, iss);
  for (const appRecognitionVerdict of ["PLAY_RECOGNIZED", "UNRECOGNIZED_VERSION"]) {
    for (const version of [undefined, 42, "invalid", "42"]) {
      const value = playPayload(requestHash);
      value.appIntegrity.appRecognitionVerdict = appRecognitionVerdict;
      if (version === undefined) delete value.appIntegrity.versionCode;
      else value.appIntegrity.versionCode = version;
      assert.deepEqual(evaluatePayload(value, current).playIntegrity?.appIntegrity, { appRecognitionVerdict });
      value.appIntegrity.certificateSha256Digest = [signerC];
      expectDenial(value, "signer", current);
    }
  }
});

test("both recognition verdicts require every reported signer to be trusted", () => {
  const current = parsePolicy({ ...config, signers: [signerA, signerB + "="] }, iss);
  const value = playPayload(requestHash);
  for (const verdict of ["PLAY_RECOGNIZED", "UNRECOGNIZED_VERSION"]) {
    value.appIntegrity.appRecognitionVerdict = verdict;
    for (const digests of [[signerA], [signerB], [signerB, signerA], [signerA, signerA], [signerB + "="]]) {
      value.appIntegrity.certificateSha256Digest = digests;
      assert.ok(evaluatePayload(value, current).playIntegrity);
    }
    for (const digests of [[signerC], [signerA, signerC]]) {
      value.appIntegrity.certificateSha256Digest = digests;
      expectDenial(value, "signer", current);
    }
    for (const digests of [undefined, [], [signerA, 1], [signerA, "bad"], [signerC, "bad"]]) {
      value.appIntegrity.certificateSha256Digest = digests;
      expectDenial(value, "evidence", current);
    }
  }
});

test("copy any nonempty licensing verdict and all device evidence without classification", () => {
  const value = playPayload(requestHash);
  for (const [verdict, device] of [
    ["LICENSED", {}], ["UNLICENSED", { future: true }], ["UNKNOWN", { deviceRecognitionVerdict: [] }],
    ["UNEVALUATED", {}], ["FUTURE", { deviceRecognitionVerdict: ["OTHER", "OTHER"], extra: { nested: [1, null] } }],
  ]) {
    value.accountDetails.appLicensingVerdict = verdict;
    value.deviceIntegrity = device;
    const expected = structuredClone(device);
    assert.deepEqual(evaluatePayload(value).playIntegrity, {
      appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED" },
      accountDetails: { appLicensingVerdict: verdict },
      deviceIntegrity: expected,
    });
  }
});
