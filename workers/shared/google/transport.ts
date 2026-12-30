import { VerifierError } from "../log.ts";
import { isJsonObject } from "../v1.ts";

type GoogleService = "sts" | "iam" | "play" | "kms";
export type GoogleTransport = Pick<Fetcher, "fetch">;
export type JsonObject = Record<string, unknown>;

// Only a local bearer transport can raise these markers before sending a request.
// Do not read arbitrary properties of exceptions from network or credential bindings.
export const expiredCredential = { sts: Symbol("sts"), iam: Symbol("iam") };
export const googleErrorMessage = "Google dependency unavailable";

const okStatus = 200;

export function requireGoogle(condition: unknown): asserts condition {
  if (!condition) throw new Error(googleErrorMessage);
}

/** Convert Google's UTC timestamp to Unix milliseconds, rejecting dates that JavaScript normalizes. */
export function parseTimestampMs(value: unknown): number {
  requireGoogle(typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3}(?:\d{3}){0,2})?Z$/.test(value));
  const ms = Date.parse(value);
  requireGoogle(Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 19) === value.slice(0, 19));
  return ms;
}

async function readJsonResponse(response: Response, signal: AbortSignal) {
  requireGoogle(response.status === okStatus && !response.redirected && response.body);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  let bytesRead = 0;
  for await (const chunk of response.body) {
    bytesRead += chunk.byteLength;
    requireGoogle(!signal.aborted && bytesRead <= 256 * 1024);
    text += decoder.decode(chunk, { stream: true });
  }
  text += decoder.decode();
  const result: unknown = JSON.parse(text);
  requireGoogle(isJsonObject(result) && !("error" in result));
  return result;
}

export async function requestGoogleJson<T>(
  service: GoogleService, transport: GoogleTransport, url: string, deadlineMs: number,
  parse: (result: JsonObject) => T, body?: JsonObject, method?: "PATCH",
): Promise<T> {
  // Finish transport and deadline checks before classifying invalid fields in a successful response.
  const result = await requestGoogle(service, transport, url, deadlineMs, body, method);
  try {
    return parse(result);
  } catch {
    throw new VerifierError(service, googleErrorMessage, "response", okStatus);
  }
}

/**
 * Make one request to an adapter-selected Google URL. Never follow redirects
 * or retry a failed call. A timeout can leave a write's outcome unknown.
 * The eight-second limit and the caller's absolute deadline in Unix milliseconds
 * both cover reading the response body.
 */
async function requestGoogle(
  service: GoogleService, transport: GoogleTransport, url: string, deadlineMs: number,
  body?: JsonObject, method?: "PATCH",
): Promise<JsonObject> {
  const now = Date.now();
  requireGoogle(Number.isSafeInteger(deadlineMs));
  const requestDeadlineMs = Math.min(now + 8000, deadlineMs);
  if (requestDeadlineMs <= now) throw new VerifierError(service, googleErrorMessage, "timeout");
  const controller = new AbortController();
  const { signal } = controller;
  let status: number | undefined;
  const timer = setTimeout(() => controller.abort(), requestDeadlineMs - now);
  try {
    const timeout = new Promise<never>((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    });
    async function request() {
      const response = await transport.fetch(url, {
        method: method ?? (body ? "POST" : "GET"), redirect: "manual", signal, cache: "no-store",
        ...(body && { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
      });
      status = response.status;
      return readJsonResponse(response, signal);
    }
    // Bound the wait even if a binding ignores abort during credential exchange.
    const result = await Promise.race([request(), timeout]);
    requireGoogle(Date.now() < requestDeadlineMs);
    return result;
  } catch (error) {
    const timedOut = signal.aborted || Date.now() >= requestDeadlineMs;
    controller.abort();
    // Binding exceptions, HTTP bodies and JSON parse errors can contain secrets.
    if (error === expiredCredential.sts || error === expiredCredential.iam) {
      throw new VerifierError(error === expiredCredential.sts ? "sts" : "iam", googleErrorMessage, "credential_expired");
    }
    if (timedOut) throw new VerifierError(service, googleErrorMessage, "timeout", status);
    if (status === undefined) throw new VerifierError(service, googleErrorMessage, "transport");
    if (status === okStatus) throw new VerifierError(service, googleErrorMessage, "response", status);
    throw new VerifierError(service, googleErrorMessage, "http", status);
  } finally {
    clearTimeout(timer);
  }
}
