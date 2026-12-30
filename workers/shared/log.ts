const events = [
  "api_failed", "issue_denied", "issue_failed", "readiness_failed", "admission_unavailable", "status_unavailable",
  "rotation_failed",
] as const;
const operations = [
  "ensure", "get", "retired", "confirm", "disable",
  "publicKey", "readiness",
] as const;
export const apiFailureStages = ["config", "tls", "limiter", "body", "rpc", "core_response"] as const;
export type ApiFailureStage = typeof apiFailureStages[number];
const stages = [
  ...apiFailureStages, "policy", "proof", "testing", "app_unevaluated", "evidence", "package", "signer",
  "stopped", "snapshot", "signing_window",
  "request", "play", "sts", "iam", "token_size", "kms", "signature_verify", "deadline", "candidate",
  "admission", "status", "journal", "readiness",
] as const;
export type Stage = typeof stages[number];
type FailureKind = "http" | "transport" | "response" | "timeout" | "credential_expired";

/** Carry only a classification across internal catch boundaries. Never attach a cause or a response. */
export class VerifierError extends Error {
  readonly stage: Stage;
  readonly kind?: FailureKind;
  readonly status?: number;

  constructor(stage: Stage, message: string, kind?: FailureKind, status?: number) {
    super(message);
    this.stage = stage;
    this.kind = kind;
    this.status = status;
  }
}

// Rebuild each record from allowed scalars. Even a caught binding error can contain credentials.
export function logFailure(
  enabled: boolean, event: typeof events[number], fallback: Stage, error?: unknown, operation?: typeof operations[number],
) {
  if (enabled !== true) return;
  try {
    const failure = error instanceof VerifierError ? error : undefined;
    // The overall timer only knows the deadline. The caller knows which operation was waiting.
    const stage = failure && failure.stage !== "deadline" ? failure.stage : fallback;
    const { kind, status } = failure ?? {};
    if (!events.includes(event) || !stages.includes(stage)) return;
    const record: Record<string, string | number> = { event, stage };
    if (operation && operations.includes(operation)) record.operation = operation;
    if (kind === "http" || kind === "response" || kind === "timeout") {
      record.kind = kind;
      if (typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599) record.status = status;
    } else if (kind === "transport" || kind === "credential_expired") {
      record.kind = kind;
    }
    if (stage === "stopped" && !record.kind) console.info(record);
    else console.error(record);
  } catch {
    // Diagnostics must never change a decision or cause a retry.
  }
}
