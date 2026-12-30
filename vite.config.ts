import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";
import { readConfig } from "./workers/config.ts";

export default defineConfig(({ mode }) => {
  const { core, rotation } = readConfig(mode);
  return {
    // The plugin enables source maps with observability, and cf uploads every map it finds.
    build: { sourcemap: false },
    plugins: [cloudflare({
      auxiliaryWorkers: [
        { config: { ...core, entrypoint: "./workers/core/index.ts" } },
        { config: { ...rotation, entrypoint: "./workers/rotation/index.ts" } },
      ],
      remoteBindings: false,
      persistState: false,
      types: { generate: false },
    })],
  };
});
