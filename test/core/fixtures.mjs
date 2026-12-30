import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { SnapshotCache } from "../../workers/core/trust.ts";
import { iss } from "../shared/android-client.mjs";

export const generation = "11111111-1111-4111-8111-111111111111";
export const nowMs = 1_808_123_456_789;
export const nowSeconds = Math.floor(nowMs / 1000);
const packageName = "test.example.stream";
const versionCode = "9223372036854775807";
export const [signerA, signerB, signerC] = Array.from({ length: 3 }, () => randomBytes(32).toString("base64url"));

export function policyConfig() {
  return { v: 1, iss, packageName, signers: [signerA, signerB, signerC] };
}

export function playPayload(requestHash) {
  return {
    requestDetails: { requestPackageName: packageName, requestHash, timestampMillis: String(nowMs - 10_000) },
    appIntegrity: {
      packageName, versionCode, certificateSha256Digest: [signerB, signerA], appRecognitionVerdict: "PLAY_RECOGNIZED",
    },
    accountDetails: { appLicensingVerdict: "UNLICENSED", extra: true },
    deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY", "OTHER"], extra: true },
    testingDetails: { isTestingResponse: false },
  };
}

const issuerPair = generateKeyPairSync("ml-dsa-44");
export const { pub } = issuerPair.publicKey.export({ format: "jwk" });
export const signWithIssuer = bytes => sign(null, bytes, issuerPair.privateKey);
export const activeKey = { version: 7, start: nowSeconds - 100, end: nowSeconds + 100, pub };

export function trustFixture(cache = new SnapshotCache()) {
  const controls = { iss, stop: false, generation };
  const state = { v: 1, iss, stop: false, generation, seq: 9, keys: [{ ...activeKey }] };
  const ctx = {
    controls, state, nowMs, snapshotReads: 0, retainedPromises: [],
    waitUntil(promise) { this.retainedPromises.push(promise); },
    async fetchSnapshot() { return ctx.state; },
    trust: {
      iss, now: () => ctx.nowMs,
      read: () => cache.read(ctx.controls, () => {
        ctx.snapshotReads++;
        return ctx.fetchSnapshot();
      }, ctx, ctx.trust.now),
    },
  };
  return ctx;
}
