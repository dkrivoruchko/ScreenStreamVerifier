import assert from "node:assert/strict";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { ConfigError } from "../workers/config.ts";

export function readSettingsFile(file) {
  // Check the opened file itself. O_NONBLOCK also prevents a FIFO from hanging the build.
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let text;
  try {
    const stat = fstatSync(fd);
    assert.ok(stat.isFile() && !(stat.mode & 0o077));
    text = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(fd));
  } finally {
    closeSync(fd);
  }

  const variables = {};
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    // Keep base64 padding after the first equals sign. Never evaluate shell syntax.
    const match = /^([A-Z][A-Z0-9_]*)=([^\s\0]+)$/.exec(line);
    if (!match) throw new ConfigError(`Invalid setting on line ${index + 1}`);
    const key = "RELEASE_" + match[1];
    if (Object.hasOwn(variables, key)) throw new ConfigError(`Duplicate setting on line ${index + 1}`);
    variables[key] = match[2];
  }
  return variables;
}
