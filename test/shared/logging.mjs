import assert from "node:assert/strict";

export function observability(enabled) {
  const common = { enabled, issues: { enabled: false }, traces: { enabled: false }, redactQueryString: true };
  if (!enabled) return { ...common, logs: { enabled: false, invocationLogs: false } };
  return { ...common, logs: { enabled: true, headSamplingRate: 1, invocationLogs: false, persist: true } };
}

export function assertLogging(worker, enabled) {
  assert.deepEqual(worker.env.LOG_EVENTS, { type: "json", value: enabled });
  assert.deepEqual(worker.observability, observability(enabled));
  assert.equal(worker.logpush, undefined);
  assert.equal(worker.tailConsumers, undefined);
  assert.equal(worker.experimental?.streamingTailConsumers, undefined);
  assert.equal(worker.unsafe?.metadata, undefined);
}
