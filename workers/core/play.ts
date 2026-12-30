import { isJsonObject } from "../shared/v1.ts";

/** The configured package also becomes a path segment in the Play decode URL. */
export function isPlayPackageName(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z]\w*(?:\.[A-Za-z]\w*)+$/.test(value);
}

export interface PlayIntegrityClaims {
  appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED" | "UNRECOGNIZED_VERSION" };
  accountDetails: { appLicensingVerdict: string };
  deviceIntegrity: Record<string, unknown> & { deviceRecognitionVerdict?: string[] };
}

/** Pick only the two verdicts and the complete device object, both at issuance and admission. */
export function readPlayClaims(value: unknown): PlayIntegrityClaims | null {
  if (!isJsonObject(value)) return null;
  const { appIntegrity, accountDetails, deviceIntegrity } = value;
  if (!isJsonObject(appIntegrity) || !isJsonObject(accountDetails) || !isJsonObject(deviceIntegrity)) return null;
  const { appRecognitionVerdict } = appIntegrity;
  const { appLicensingVerdict } = accountDetails;
  const labels = deviceIntegrity.deviceRecognitionVerdict;
  if (appRecognitionVerdict !== "PLAY_RECOGNIZED" && appRecognitionVerdict !== "UNRECOGNIZED_VERSION") return null;
  if (typeof appLicensingVerdict !== "string" || !appLicensingVerdict) return null;
  if (labels !== undefined && (!Array.isArray(labels) || !labels.every(label => typeof label === "string"))) return null;
  return { appIntegrity: { appRecognitionVerdict }, accountDetails: { appLicensingVerdict }, deviceIntegrity };
}
