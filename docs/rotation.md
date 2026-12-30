# Initialize, rotate and recover an issuer

Only Rotation creates signing keys in the issuer's dedicated `GOOGLE_KMS_KEY_RING`. Each [key ID](../contracts/v1/04-rotation.md) `E.N` maps to `cryptoKeys/sign-E-N/cryptoKeyVersions/1`. Never delete a key or re-enable a retired or revoked key.

**On this page**

- [Choose an operation](#choose-an-operation)
- [Publication and reads](#publication-and-reads)
- [Handover](#handover)
- [Uncertain key creation](#uncertain-key-creation)
- [Stop and recovery](#stop-and-recovery)
  - [Initialize an issuer](#initialize-an-issuer)
  - [Recover and resume](#recover-and-resume)
  - [Interrupted resume](#interrupted-resume)
  - [Journal loss](#journal-loss)

## Choose an operation

| Situation | Procedure | Effect on access |
| --- | --- | --- |
| New issuer | [Initialize with Core stopped](#initialize-an-issuer) | Open access after the first key is ready. |
| Routine rotation or early switch | [Handover](#handover) | Preserve unexpired tokens and grants. |
| Incomplete KMS request | [Check the reserved key](#uncertain-key-creation) | Keep the current signing windows and cutoffs pending publication. |
| Suspected compromise | [Activate both stops](emergency-stop.md) | Block issuance, admission and grant checks once Core sees a stop. |
| Cleared incident, lost journal or known rollback | [Recover and resume](#recover-and-resume) | Revoke older tokens and grants. |

From the repository root, use the operator CLI to view live Core controls and a summary of the Rotation journal. Replace `DEV`, `ACCOUNT_ID` and the origin with the verified target, full account ID and exact `ISSUER_ORIGIN`. Use the [same setup, profile and Workflow permissions as for a remote stop](emergency-stop.md#set-the-remote-stop). Status also requires permission to read Core deployments and versions. Confirm the target when prompted for changes.

```sh
npm run operator -- status DEV ACCOUNT_ID "https://auth.dev.example.org"
```

The [operator CLI](../scripts/stop.mjs) passes `JSON.stringify({ instance_id: id, params })` to [`cf workflows instances create WORKFLOW --body`](https://developers.cloudflare.com/cf/known-issues/#text-and-json-arguments). The command object goes in `params`. Verify delivery with a read-only `{"kind":"inspect"}` in DEV before making changes. Expect `seq` and `ledger.snapshot` for an existing journal. A `missing` result means there is no saved state. Every mutation requires the exact configured `iss`. Inspect after each mutation and verify the issuer.

If the generation or sequence changed, `recover` and `clear` return `conflict`. Inspect again before acting. Invalid commands and unreadable journals end the [Workflow step without retries](https://developers.cloudflare.com/workflows/build/sleeping-and-retrying/#force-a-workflow-instance-to-fail). A stop can still replace an unreadable journal. A transport error can trigger a retry even when a change already committed.

## Publication and reads

1. Rotation reserves the next version above `ledger.highest` before contacting KMS. It updates the journal and snapshot in one [Durable Object transaction](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#transactionsync). External work runs between transactions. Each result or poll must still match the current ticket, generation, sequence, stop state and ring within the 60-second lease.
2. Rotation sends `{iss, kid, pub}` to Core for [readiness](configuration.md#private-interfaces). Core checks the issuer, asks KMS to sign [`L("ssv1.readiness", iss, kid)`](../contracts/v1/01-verification-token.md#byte-conventions), verifies against `pub` and returns `pass` or `fail`. It needs no snapshot, Android policy or Play request. Only a pass permits publication.
3. Each publication increments `seq` within the generation. The last safe integer is reserved for a stop. Further stops there leave the issuer stopped. Core reads the complete snapshot without calling Google. A missing or unreadable journal, or a ring mismatch while running, blocks the read.

The [snapshot parser](../workers/shared/v1.ts) requires exactly `{v: 1, iss, seq, stop, generation, keys}`. The sequence is nonnegative, `stop` is Boolean and `generation` is a lowercase UUIDv4. The list holds up to three `{version, pub, start, end}` records in strictly increasing positive version order. Only a stopped snapshot may have an empty list. Numbers are safe integers. Each `pub` encodes 1,312 raw ML-DSA-44 bytes as unpadded base64url.

Each isolate caches the snapshot separately per [set of bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/). Concurrent misses share one read with an 8-second deadline. After a failed read, Core waits 250 ms before retrying on demand. The [handover lead](../contracts/v1/04-rotation.md#handover) exceeds the cache lifetime by 60 seconds. This margin assumes clock skew stays below that difference. If a new version is still unknown, defer the action.

## Handover

[Hourly runs](../workers/config.ts) handle routine rotation. They never initialize an issuer, advance recovery or clear a stop.

| Time | Action |
| --- | --- |
| While a signing window is open | Recheck the active key hourly until its cutoff, including after publishing a successor. |
| From day 87 | Prepare a successor for day 90. Set its start to the later of the previous cutoff and `ceil(commit time in Unix seconds) + 120`. Late preparation pauses issuance between windows. |
| Final 24 hours before the switch | Check the successor as well as the active key each hour. Publication already checks the successor. |
| At the cutoff | Core stops signing with the old key even if KMS still allows signing. The successor starts its own 90-day cycle when its window opens. |
| First hourly check at or after the cutoff | Request KMS disablement. Keep retrying until retirement is confirmed, independently of public key removal. |
| At or after `end + 3660` seconds | On the next successful rotation check, remove the old public key if a successor is published. This covers the [maximum token lifetime](../contracts/v1/01-verification-token.md#lifetime) plus 60 seconds. |

A failed recheck reports `operator`. It leaves published windows intact, including any successor published during the same run. Check the [rotation alerts](observability.md#rotation-alerts).

To switch early, inspect the snapshot first. Wait until it lists a successor with a future signing window. The `manual` command cannot create a key.

Submit the current `seq`, the full `kid` of the key being replaced and the earlier switch time `at` in Unix seconds. Allow at least 120 seconds from the commit after readiness succeeds.

```json
{"kind":"manual","iss":"https://auth.dev.example.org","seq":27,"kid":"11111111-1111-4111-8111-111111111111.12","at":1800000000}
```

Inspect both windows before retrying. If the switch succeeded but the response was lost, replaying the old `seq` returns `conflict`. A command queued before a generation failure, a failed readiness check or insufficient lead time leaves both windows intact.

For delayed retirements, check the due time (`at`, in Unix seconds), ring, generation and version in `ledger.pendingDisable`. If a published signing key is lost, [activate both stops](emergency-stop.md) and [recover](#recover-and-resume).

## Uncertain key creation

Use `ledger.snapshot.generation` and `ledger.operation.version` to locate `sign-E-N` and version `1`. Check both KMS labels before retiring a key. `verifier-generation` must equal `E` and `verifier-reservation` must equal the reservation UUID saved before creation.

After a timeout Rotation looks up that name and retries creation only if missing. A name conflict triggers another lookup. Rotation checks both labels, name, purpose, algorithm, protection level and initial version. It polls [pending generation](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions#cryptokeyversionstate) after delays of 1, 2 and 4 seconds. Publication requires an enabled version.

| Journal state | Next action |
| --- | --- |
| Repeated `retry` for creation or readiness | Check the exact KMS resource, Google access and Core readiness. Let the routine check retry, or repeat the pending recovery while stopped. |
| `ledger.operation.failedAt` | Check the KMS generation failure and [operator alerts](observability.md#rotation-alerts). Routine rotation waits at least 24 hours before reserving a new ID automatically. Repeated failures can create one key per day and interrupt issuance at the cutoff. For recovery, stop again, inspect, and then recover in a new generation. |
| `ledger.operation.blocked` | Investigate the KMS resource or metadata conflict. Stop the issuer to end the blocked attempt, then recover after reconciliation. |

After reconciled recovery, a KMS `404` while checking an interrupted reservation that was never published delays its next retirement check by at least one day. Rotation retains the reservation so it can disable a key created late. Investigate other retirement failures.

## Stop and recovery

[Activate both stops](emergency-stop.md) and keep them active through containment. Allow downtime until recovery and resume finish. A successful recovery preserves the issuer and address. It revokes previous generations' tokens and grants. Services must require a new admission for subsequent protected actions. Operations already in progress continue.

Rotation records the remote stop without waiting for KMS. A new stop cancels pending publication and invalidates any previous recovery authorization. With an intact journal, redelivery of the same stop returns its original receipt. Scheduled retirement pauses while stopped. Rotation tracks interrupted reservations for later retirement, even if creation finishes after recovery.

### Initialize an issuer

1. Confirm the target has no existing Workers, Workflow or journal and the dedicated [KMS key ring](configuration.md#google-access) is empty. Omit `ISSUER_GENERATION` from the settings. [Build](deployment.md#build-a-release) with Core `stopped`. [Deploy stopped Core first](deployment.md#deploy-one-worker) with `--bootstrap` and verify its local stop.
2. Deploy Rotation from the same release with `--bootstrap`. Verify the `READINESS` binding and grant each Worker its [Google permissions](configuration.md#google-permissions).
3. Set the [remote stop](emergency-stop.md#set-the-remote-stop). Check that this is the intended issuer and ring. Investigate unexpected keys before proceeding. [Recover and resume](#recover-and-resume) to publish and enable the first key.
4. [Check the target and domain](deployment.md#check-an-existing-issuer-before-deployment) and deploy the API from the matching release.

### Recover and resume

1. Confirm both stops and reconcile outstanding Workflow requests, including delayed stops. Compare the KMS inventory with the journal. Include any interrupted reservation and `ledger.pendingDisable`. Disable affected or untracked signing versions separately and check for keys created late. If the journal is missing, unreadable or rolled back, follow [journal loss](#journal-loss) first.
2. Keep the current trusted ring. If a replacement is needed but `ledger.keyRing` is absent, do not use `--replace-ring`. Keep both stops active and arrange a separate review.

   A replacement requires separate approval. If approved, cancel any recovery on the former ring with a [fresh remote stop](emergency-stop.md#set-the-remote-stop). Verify that `ledger.operation` and `ledger.recovered` are absent. Under both stops, [deploy](deployment.md#deploy-one-worker) stopped Core with its existing generation and the new ring, then Rotation with that ring. Pass `--replace-ring` to both deployments. Reconcile the former ring separately. Rotation retains but skips retirements from other rings.
3. After containment and reconciliation, run the following command. Check the displayed journal generation, sequence and recovery ring against your reconciliation before confirming. The command rechecks the stopped Core versions and submits the exact values you confirmed. If a new stop intervened, reconcile again.

   ```sh
   npm run operator -- recover DEV ACCOUNT_ID "https://auth.dev.example.org" --reconciled
   ```

4. Rotation atomically reserves `E.1` in a new generation and publishes an empty stopped snapshot at `seq = 1`. After readiness, expect `ISSUER_GENERATION=E` with both stops still active. If interrupted, inspect the instance ID and [check the reservation](#uncertain-key-creation). Repeat the command on the same ring to resume that reservation or report completion. If the ring changed, follow step 2. A fresh stop abandons the attempt.
5. Set `ISSUER_GENERATION` to the exact UUID printed by recovery. [Build a running release](deployment.md#build-a-release). Keep a matching `stopped` release for emergencies. Do not deploy the stopped release to change the generation.
6. Assign a single operator to Core changes. A concurrent deployment can overwrite a local stop. The command below deploys running Core under the remote stop. It verifies the issuer, new generation, ring, local stop and `SNAPSHOT` binding on every active Core version. Rotation clears the remote stop last, requiring `coreRunning: true`, the expected generation, sequence and ring, and an open signing window for the recovered key.

   Before running or retrying `resume`, [verify manually that Core has no streaming tail consumers](deployment.md#deploy-one-worker).

   ```sh
   npm run operator -- resume DEV ACCOUNT_ID "https://auth.dev.example.org" "RUNNING_RELEASE_DIR"
   ```

7. Check [status](#choose-an-operation) and Cloudflare **Deployments**. Confirm that both stops are clear and the intended Core serves all traffic with the correct generation, ring and bindings. Core can cache a stopped snapshot for up to a minute. This does not bound deployment propagation.

### Interrupted resume

Inspect the journal, every active Core version and any printed Clear ID before retrying. Resolve outstanding commands first. A lost response does not mean the command failed.

1. If both stops are clear and the expected generation is running, verify the result in step 7. Do not repeat `resume`.
2. If the same recovery is still stopped with `ledger.recovered = 1` and its signing window open, confirm no new incident or local stop intervened. Repeat `resume` with the verified release. It skips deployment if every active version already runs the new generation.
3. If Core is stopped on the new generation, either stop was renewed or state is uncertain, [set both stops](emergency-stop.md), reconcile and recover again. Never clear a new stop by retrying an old recovery.

### Journal loss

Keep Core stopped. Set a fresh remote stop even if an old request returned `stopped`. Rotation archives an unreadable record, including an incompatible schema, and creates fresh stopped state for an absent or unreadable journal. It cannot reconstruct missing retirements. Check outstanding requests and KMS independently. If the prior ring or journal cannot be verified, arrange a separate recovery review. Never use `--bootstrap` for an existing issuer or estimate a version or sequence from the clock or KMS inventory.

[Restoring storage](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api) rolls back stop receipts along with the journal. A hidden rollback within the pinned generation can undo a remote stop. Rolling back both Core and the journal can restore an old generation and reauthorize its grants. Treat any known rollback as an incident.
