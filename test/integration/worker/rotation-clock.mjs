import { RotationWorkflow as Workflow, RotationState as State } from "./index.js";
export { default, Snapshot } from "./index.js";

// Drive SQLite failure cases through a test-only entrypoint on the real object.
export class RotationState extends State {
  async update(event, ring, instanceId) {
    const result = super.update(event, ring, instanceId);
    const { kv } = this.ctx.storage;
    const attempts = kv.get("attempts");
    if (attempts && event.command) {
      attempts.push(event.command.kind);
      kv.put("attempts", attempts);
      if (event.command.kind === "clear" && result.status === "published") {
        // Lose the RPC reply only after the clear transaction is durable.
        await this.ctx.storage.sync();
        throw new Error("Lost clear reply");
      }
    }
    return result;
  }

  journalFixture(action, text) {
    const { sql, kv } = this.ctx.storage;
    if (action === "lose-clear-reply") return kv.put("attempts", []);
    if (action === "attempts") return kv.get("attempts");
    if (action === "archive") return sql.exec("SELECT journal FROM invalid_journals").toArray();
    if (action === "drop") sql.exec("DELETE FROM issuer");
    else sql.exec("UPDATE issuer SET journal = ? WHERE id = 1", text);
  }
}

// Supply clock and event inputs the test runner cannot pass to Workflows.
export class RotationWorkflow extends Workflow {
  run(event, step) {
    if (event.payload.kind === "journal-fixture") {
      const { action, text } = event.payload;
      return this.env.STATE.getByName("signing-keys:" + this.env.ISSUER).journalFixture(action, text);
    }
    if (event.payload.kind === "clock-tick") {
      const scheduledTime = event.payload.scheduledTime ?? Date.now();
      Date.now = () => scheduledTime;
      const schedule = { cron: "0 * * * *", scheduledTime };
      // A conflicting payload proves that a schedule cannot run an operator command.
      const payload = { kind: "stop", iss: this.env.ISSUER };
      event = { ...event, timestamp: new Date(scheduledTime), schedule, payload };
    } else if (event.payload.kind === "workflow-redelivery") {
      const { instanceId, timestamp, command } = event.payload;
      event = { ...event, instanceId, timestamp: new Date(timestamp), payload: command };
    }
    return super.run(event, step);
  }
}
