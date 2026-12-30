import { defineConfig } from "cf/config";
import { ConfigError, readConfig } from "./workers/config.ts";
import * as entrypoint from "./workers/api/index.ts" with { type: "cf-worker" };

export default defineConfig(({ mode, isPreview }) => ({
  accountId: mode === "dev" || mode === "prod" ? process.env.RELEASE_CLOUDFLARE_ACCOUNT_ID : undefined,
  // Account-only cf commands resolve the project without evaluating the Worker.
  worker() {
    if (isPreview) throw new ConfigError("Previews are disabled");
    return { ...readConfig(mode).api, entrypoint };
  },
}));
