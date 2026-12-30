import { generateKeyPairSync, sign } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { crc32c } from "../../workers/shared/google/kms.ts";
import { iss } from "../shared/android-client.mjs";

export const keyRing = "projects/verify-test/locations/global/keyRings/issuer";
const keysPath = keyRing + "/cryptoKeys";
const keysUrl = "https://cloudkms.googleapis.com/v1/" + keysPath;
const packageName = "org.example.android";
const playUrl = "https://playintegrity.googleapis.com/v1/" + packageName + ":decodeIntegrityToken";
const signer = Buffer.alloc(32, 7).toString("base64url");
export const policy = { v: 1, iss, packageName, signers: [signer] };

const provider = "projects/123/locations/global/workloadIdentityPools/verifier/providers/test";
const decoder = "decoder@verify-test.iam.gserviceaccount.com";
const scopePrefix = "https://www.googleapis.com/auth/";
const tokenType = "urn:ietf:params:oauth:token-type:access_token";

// Synthetic, leaf-first chain bytes identify each simulated mTLS binding.
export function testGoogleIdentities(profile) {
  const common = { profile, keyRing, provider };
  if (profile === "native") return { core: { ...common, decoder }, rotation: common };
  return {
    core: { ...common, decoder, certificateId: "core", chain: ["AQID", "BAU="] },
    rotation: { ...common, certificateId: "rotation", chain: ["BwgJ", "BAU="] },
  };
}

// Only the STS request travels through mTLS. Subsequent requests must use a
// fresh credential issued to the correct Worker for the exact operation.
function simulateFederation(exchanges, now) {
  const rolesByToken = new Map();
  function issueAccessToken(role) {
    const token = crypto.randomUUID();
    rolesByToken.set("Bearer " + token, role);
    exchanges.push(role);
    return token;
  }

  return async request => {
    const identity = request.headers.get("X-Test-Binding");
    const auth = request.headers.get("Authorization");
    if (identity === "core" || identity === "rotation") {
      if (auth || request.method !== "POST" || request.url !== "https://sts.mtls.googleapis.com/v1/token") return;
      const body = await request.json();
      if (body.audience !== "//iam.googleapis.com/" + provider ||
          body.grant_type !== "urn:ietf:params:oauth:grant-type:token-exchange" ||
          body.subject_token_type !== "urn:ietf:params:oauth:token-type:mtls" ||
          body.requested_token_type !== tokenType ||
          body.subject_token !== JSON.stringify(testGoogleIdentities("x509")[identity].chain)) return;
      const role = identity === "rotation" ? "admin" : body.scope === scopePrefix + "iam" ? "iam" : "sign";
      if (body.scope !== scopePrefix + (role === "iam" ? "iam" : "cloudkms")) return;
      return Response.json({
        access_token: issueAccessToken(role), issued_token_type: tokenType, token_type: "Bearer", expires_in: 300,
      });
    }

    const role = rolesByToken.get(auth);
    if (identity || !role) return;
    // One ensure can read, create and verify the named key with the same credential.
    if (role !== "admin" || request.url.includes("/cryptoKeyVersions/")) rolesByToken.delete(auth);
    if (role !== "iam") return role;
    const iamBaseUrl = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/";
    if (request.method !== "POST" || request.url !== iamBaseUrl + decoder + ":generateAccessToken") return;
    const body = await request.json();
    if (body.scope?.length !== 1 || body.scope[0] !== scopePrefix + "playintegrity" || body.lifetime !== "300s") return;
    return Response.json({ accessToken: issueAccessToken("play"), expireTime: new Date(now() + 300_000).toISOString() });
  };
}

// Host-side transport only. An unexpected operation always fails locally.
export function createFakeGoogle(profile = "native", { now = Date.now, pendingVersion, loseCreateResponse } = {}) {
  const exchanges = [];
  const authorize = profile === "x509" ? simulateFederation(exchanges, now) : null;
  const keys = new Map();
  const disabled = [];
  const calls = [];
  const evidence = new Map();
  const routes = new Map([
    ["play POST " + playUrl, decode],
  ]);

  function reply(op, value) {
    calls.push(op);
    return Response.json(value);
  }

  function registerPlayEvidence({ playToken, requestHash }, failureMarker) {
    evidence.set(playToken, { requestHash, failureMarker });
  }

  async function decode(request) {
    const { integrityToken } = await request.json();
    const entry = evidence.get(integrityToken);
    if (!entry) return;
    evidence.delete(integrityToken);
    const { requestHash, failureMarker } = entry;
    if (failureMarker) {
      calls.push("play");
      const error = { message: failureMarker, token: integrityToken, auth: request.headers.get("Authorization") };
      return Response.json({ error }, { status: 503 });
    }
    return reply("play", {
      tokenPayloadExternal: {
        requestDetails: { requestPackageName: packageName, requestHash, timestampMillis: String(now()) },
        appIntegrity: {
          packageName, versionCode: "42", appRecognitionVerdict: "PLAY_RECOGNIZED",
          certificateSha256Digest: [signer],
        },
        accountDetails: { appLicensingVerdict: "UNLICENSED" },
        deviceIntegrity: { deviceAttributes: { sdkVersion: 35 }, future: [true, null] },
      },
    });
  }

  let firstPub;
  async function keyRequest(request) {
    const suffix = request.url.slice(keysUrl.length);
    const read = request.method === "GET" && /^\/sign-([0-9a-f-]{36})-([1-9]\d*)$/.exec(suffix);
    if (read) {
      const key = keys.get(read[1] + "." + read[2]);
      calls.push("key-" + read[2]);
      return key ? Response.json(key) : new Response(null, { status: 404 });
    }
    const create = request.method === "POST" && /^\?cryptoKeyId=sign-([0-9a-f-]{36})-([1-9]\d*)$/.exec(suffix);
    if (!create) return;
    const [, generation, id] = create;
    const kid = generation + "." + id;
    const body = await request.json();
    const reservation = body.labels?.["verifier-reservation"];
    if (!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(reservation)) return;
    const metadata = {
      purpose: "ASYMMETRIC_SIGN",
      versionTemplate: { algorithm: "PQ_SIGN_ML_DSA_44", protectionLevel: "SOFTWARE" },
      labels: { "verifier-generation": generation, "verifier-reservation": reservation },
    };
    if (!isDeepStrictEqual(body, metadata)) return;
    calls.push("create-" + id);
    if (keys.has(kid)) return new Response(null, { status: 409 });
    const key = { name: keysPath + "/sign-" + generation + "-" + id, ...metadata };
    keys.set(kid, key);
    const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-44");
    const pub = Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url");
    firstPub ??= pub.toString("base64url");
    const name = key.name + "/cryptoKeyVersions/1";
    const url = "https://cloudkms.googleapis.com/v1/" + name;
    const version = {
      name, algorithm: "PQ_SIGN_ML_DSA_44", state: Number(id) === pendingVersion ? "PENDING_GENERATION" : "ENABLED",
      protectionLevel: "SOFTWARE", createTime: new Date(now()).toISOString(),
    };

    routes.set("admin GET " + url, () => {
      const response = reply("get-" + id, version);
      if (version.state === "PENDING_GENERATION") version.state = "ENABLED";
      return response;
    });
    routes.set("admin GET " + url + "/publicKey?publicKeyFormat=NIST_PQC", () => reply("publicKey", {
      ...version, publicKeyFormat: "NIST_PQC",
      publicKey: { data: pub.toString("base64"), crc32cChecksum: crc32c(pub) },
    }));
    routes.set("admin PATCH " + url + "?updateMask=state", async request => {
      if ((await request.json()).state !== "DISABLED") return;
      version.state = "DISABLED";
      disabled.push(kid);
      return reply("disable-" + id, version);
    });
    routes.set("sign POST " + url + ":asymmetricSign", async request => {
      if (version.state !== "ENABLED") return;
      const { data, dataCrc32c } = await request.json();
      const input = Buffer.from(data, "base64");
      const signature = sign(null, input, privateKey);
      const isReadinessCheck = input.toString() === "ssv1.readiness\n" + iss + "\n" + kid;
      return reply(isReadinessCheck ? "readiness" : "sign", {
        name, protectionLevel: "SOFTWARE", verifiedDataCrc32c: dataCrc32c === crc32c(input),
        signature: signature.toString("base64"), signatureCrc32c: crc32c(signature),
      });
    });
    // Simulate a committed write whose successful response never reached Rotation.
    return Number(id) === loseCreateResponse ? new Response(null, { status: 503 }) : Response.json(key);
  }

  async function fetch(request) {
    const role = authorize ? await authorize(request) : request.headers.get("X-Test-Binding");
    if (role instanceof Response) return role;
    const handler = routes.get(role + " " + request.method + " " + request.url);
    const response = handler ? await handler(request)
      : role === "admin" && request.url.startsWith(keysUrl) && await keyRequest(request);
    if (response) return response;
    calls.push("unexpected");
    return new Response(null, { status: 503 });
  }
  return {
    fetch, calls, exchanges, registerPlayEvidence, disabled,
    get pub() { return firstPub; },
    get kids() { return [...keys.keys()]; },
  };
}
