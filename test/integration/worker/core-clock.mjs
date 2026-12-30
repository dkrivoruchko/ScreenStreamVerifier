import { WorkerEntrypoint } from "cloudflare:workers";
export { default, Admission, Issue, Readiness } from "./index.js";

export class Clock extends WorkerEntrypoint {
  set(nowMs) { Date.now = () => nowMs; }
}
