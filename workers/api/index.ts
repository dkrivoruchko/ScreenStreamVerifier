import type { InferEnv, UnwrapConfig } from "cf/config";
import type { Issue } from "../core/index.ts";
import type { ApiFailureStage } from "../shared/log.ts";
import {
  hasExactFields, isCompactJwsText, isIssuerOrigin, isPositiveInteger, MAX_BODY_BYTES, MAX_TOKEN_TTL_SECONDS,
} from "../shared/v1.ts";
import type config from "../../cloudflare.config.ts";

// A binding by Worker name alone infers a Fetcher without its named RPC methods.
type Env = InferEnv<UnwrapConfig<ReturnType<typeof config>["worker"]>> & { ISSUE: Service<Issue> };

const API_TIMEOUT_MS = 20_000;

const errorStatus = {
  bad_request: 400, denied: 403, not_found: 404, method: 405,
  too_large: 413, media: 415, throttled: 429, unavailable: 503,
};

function errorResponse(code: keyof typeof errorStatus) {
  const headers = new Headers({ "Cache-Control": "no-store" });
  if (code === "method") headers.set("Allow", "POST");
  return Response.json({ v: 1, code }, { status: errorStatus[code], headers });
}

/** Only the v1 issuance result may cross the public boundary. */
function issuanceResponse(result: unknown) {
  if (hasExactFields(result, ["code"])) {
    const { code } = result;
    // Core owns diagnostics for valid issuance decisions.
    if (code === "bad_request" || code === "too_large" || code === "denied" || code === "unavailable") {
      return errorResponse(code);
    }
    return;
  }

  if (!hasExactFields(result, ["code", "credential", "expiresIn"])) return;
  const { code, credential, expiresIn } = result;
  if (code !== "issued" || !isCompactJwsText(credential) ||
      !isPositiveInteger(expiresIn) || expiresIn > MAX_TOKEN_TTL_SECONDS) {
    return;
  }
  return Response.json({ v: 1, code, credential, expiresIn }, { headers: { "Cache-Control": "no-store" } });
}

const tls12Ciphers = new Set([
  "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305",
  "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305",
]);
const tls13Ciphers = new Set(["AEAD-AES128-GCM-SHA256", "AEAD-AES256-GCM-SHA384", "AEAD-CHACHA20-POLY1305-SHA256"]);

/**
 * Trust only Cloudflare's handshake metadata. TLS 1.2 suites identify the key exchange,
 * but TLS 1.3 requires a separate group check. An unreported group defers issuance.
 */
function checkTls(cf?: IncomingRequestCfProperties) {
  if (cf?.tlsVersion === "TLSv1.2") return tls12Ciphers.has(cf.tlsCipher) ? "allowed" : "denied";
  if (cf?.tlsVersion !== "TLSv1.3" || !tls13Ciphers.has(cf.tlsCipher)) return "denied";
  const group = cf.tlsClientKeyExchangeGroup;
  if (group === undefined || group === "" || group === "UNK") return "unavailable";
  return group === "X25519MLKEM768" || group === "P-384" || group === "X25519" || group === "P-256"
    ? "allowed" : "denied";
}

type ApiDeadline = { expired: boolean; reader?: ReadableStreamDefaultReader<Uint8Array> };

/**
 * Preserve the original bytes for Core's canonical encoding check. Parsing JSON here
 * could erase duplicate members or change the encoding of the client public key.
 */
async function readRequestBody(request: Request, deadline: ApiDeadline) {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null && !/^[0-9]+$/.test(contentLength)) return "bad_request";
  const declaredBytes = contentLength === null ? null : Number(contentLength);
  if (declaredBytes !== null && declaredBytes > MAX_BODY_BYTES) return "too_large";
  if (!request.body) return declaredBytes ? "bad_request" : new Uint8Array();

  const bytes = new Uint8Array(declaredBytes ?? MAX_BODY_BYTES);
  let bytesRead = 0;
  const reader = request.body.getReader();
  deadline.reader = reader;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const end = bytesRead + value.byteLength;
      if (end > MAX_BODY_BYTES) {
        void reader.cancel().catch(() => undefined);
        return "too_large";
      }
      // A false short length is a bad request, but a later overflow still takes priority.
      if (end <= bytes.length) bytes.set(value, bytesRead);
      bytesRead = end;
    }
  } finally {
    deadline.reader = undefined;
    reader.releaseLock();
  }
  if (declaredBytes !== null && bytesRead !== declaredBytes) return "bad_request";
  return bytesRead === bytes.length ? bytes : bytes.slice(0, bytesRead);
}

// Some failures precede rate limiting. Retain one cooldown timestamp per stage per isolate.
const nextReportAt = new Map<ApiFailureStage, number>();

/**
 * Accept issuance requests only at the configured issuer. After checking TLS, keep
 * the HTTP checks in order so overlapping errors have a predictable response.
 * Apply the issuer's rate limit before reading any Play evidence.
 */
export default {
  async fetch(request, env, ctx) {
    const deadlineMs = Date.now() + API_TIMEOUT_MS;
    function unavailable(stage: ApiFailureStage) {
      const now = Date.now();
      if (now >= (nextReportAt.get(stage) ?? 0)) {
        nextReportAt.set(stage, now + 60_000);
        try {
          ctx.waitUntil(env.ISSUE.reportApiFailure(stage).catch(() => undefined));
        } catch {
          // A missing binding or older Core can also prevent the diagnostic RPC.
        }
      }
      return errorResponse("unavailable");
    }
    if (!isIssuerOrigin(env.ISSUER)) return unavailable("config");
    const tls = checkTls(request.cf);
    if (!request.url.startsWith("https://") || tls === "denied") return errorResponse("denied");
    if (tls === "unavailable") return unavailable("tls");
    // URL.search cannot distinguish an empty query from no query.
    const [target, query] = request.url.split("?", 2);
    if (target !== env.ISSUER + "/v1/verifier") return errorResponse("not_found");
    if (request.method !== "POST") return errorResponse("method");
    if (query !== undefined) return errorResponse("bad_request");
    if (request.headers.get("Content-Type")?.toLowerCase() !== "application/json" ||
        request.headers.has("Content-Encoding")) return errorResponse("media");

    let stage: ApiFailureStage = "limiter";
    const deadline: ApiDeadline = { expired: false };
    function checkDeadline() {
      if (deadline.expired || Date.now() >= deadlineMs) throw new Error("API deadline exceeded");
    }
    async function forward() {
      const { success } = await env.RATE_LIMIT.limit({ key: env.ISSUER });
      checkDeadline();
      if (success === false) return errorResponse("throttled");
      if (success !== true) return unavailable(stage);

      stage = "body";
      const body = await readRequestBody(request, deadline);
      // A completed read can resume before the timer callback at the deadline.
      checkDeadline();
      if (typeof body === "string") return errorResponse(body);
      // A failed RPC may already have sent the Play token to Google. Never retry it.
      stage = "rpc";
      const result = await env.ISSUE.issue(body);
      checkDeadline();
      stage = "core_response";
      return issuanceResponse(result) ?? unavailable(stage);
    }

    // Race once for the entire request. A late limiter or read must never start an RPC.
    const { promise: timeout, reject } = Promise.withResolvers<never>();
    const timer = setTimeout(() => {
      deadline.expired = true;
      reject(new Error("API deadline exceeded"));
      void deadline.reader?.cancel().catch(() => undefined);
    }, deadlineMs - Date.now());
    try {
      return await Promise.race([forward(), timeout]);
    } catch {
      return unavailable(stage);
    } finally {
      clearTimeout(timer);
    }
  },
} satisfies ExportedHandler<Env>;
