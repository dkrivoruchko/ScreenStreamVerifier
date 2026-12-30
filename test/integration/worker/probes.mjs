import { WorkerEntrypoint } from "cloudflare:workers";
import { checkWebCrypto } from "./crypto.mjs";

export default class Probes extends WorkerEntrypoint {
  async fetch(request) {
    if (new URL(request.url).pathname === "/readiness") {
      return Response.json(await this.env.READINESS.readiness(await request.json()));
    }
    const pendingStatus = this.env.ADMISSION.status(await request.json());
    await fetch("https://joined.invalid/");
    return Response.json({ code: (await pendingStatus).code });
  }

  crypto() {
    return checkWebCrypto();
  }
}

export class Capture extends WorkerEntrypoint {
  async issue(bytes) {
    const response = await fetch("https://capture.invalid/", { method: "POST", body: bytes });
    return response.json();
  }
}

// The test server forwards fetch to the host's offline transport.
export class FakeGoogle extends WorkerEntrypoint {
  fetch(request) {
    const headers = new Headers(request.headers);
    headers.set("X-Test-Binding", this.ctx.props.role);
    return fetch(request, { headers, redirect: "manual" });
  }
}

// Delay the reply without replacing the rotation Worker or its SQLite state.
export class SnapshotProbe extends WorkerEntrypoint {
  async snapshot() {
    const state = await this.env.SNAPSHOT.snapshot();
    await fetch("https://snapshot.invalid/");
    return state;
  }
}
