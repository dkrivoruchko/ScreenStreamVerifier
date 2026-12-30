# Deploy Verifier

For suspected compromise, [activate both stops](emergency-stop.md) immediately. For a new issuer, follow [initialization](rotation.md#initialize-an-issuer). Never use bootstrap to reset an existing issuer.

**On this page**

- [Build a release](#build-a-release)
- [Check an existing issuer before deployment](#check-an-existing-issuer-before-deployment)
- [Deploy one Worker](#deploy-one-worker)
- [Recover from a failed deployment](#recover-from-a-failed-deployment)
- [Retire an issuer](#retire-an-issuer)

## Build a release

1. [Run the local checks](development.md#run-the-checks). Prepare the issuer's [private settings file](configuration.md#private-settings-file).
2. Choose the [target and Core state](configuration.md#operator-controls). Only the explicit target selects DEV or PROD. From the repository root, run the [offline build](../scripts/build-release.mjs).

   ```sh
   npm run --silent build:release -- DEV stopped "SETTINGS_FILE"
   ```

3. Move the release directory printed by the build to permanent, owner-only storage outside Git. Keep its permissions and contents unchanged. Once you have a generation, build both `running` and `stopped` from the same revision and settings. Keep the matching stopped release for emergencies. Use the deploy script from that revision.

The build compares all three manifests with the computed configuration and runs three deployment dry runs. Inspect the account and mode in `.cloudflare/output/v1/config.json`. In `workers/`, check each `worker.config.json` for the issuer, name, domain, bindings and logging. The API uses `default/`. The checksum detects accidental changes. Only deploy trusted build output.

## Check an existing issuer before deployment

1. Assign one operator. Verify the full account ID independently. Record active versions, traffic shares, bindings, DNS, routes and [logging](observability.md#verify-logging-and-privacy) outside Git. Keep the last verified release.
2. [Inspect DEV](rotation.md#choose-an-operation) before the first rollout. Check the target's journal, pending work and KMS inventory. Confirm one Rotation writer per dedicated ring. Match the exact origin, generation, stops, ring and journal namespace against every active version. Preserve them on routine releases.
3. If evidence is incomplete or the journal format is incompatible, stop the rollout. Never let a new Worker treat existing state as empty. Any incompatible conversion requires a separate plan under both stops that preserves outstanding retirements, reconciles KMS and updates the operator tools together.
4. Before deploying API, verify domain ownership, DNS, routes and the rate limit namespace. Dedicate the [whole hostname](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/#request-matching-behaviour) to API.

## Deploy one Worker

Use a private interactive terminal outside CI without redirects. If needed, sign in with `./node_modules/.bin/cf auth login --use-keyring`. The default profile needs deployment access and permission to read the relevant Workers, versions, deployments and Workflow. For `--bootstrap`, it must also list every Worker and Workflow in the account. For Rotation deployments and any `--replace-ring` operation, the profile must be able to [create](https://developers.cloudflare.com/api/workflows/instances/methods/create/) and [read](https://developers.cloudflare.com/api/workflows/instances/methods/get/) Workflow instances for `inspect`. **Workers Scripts Write** or **Workers Admin** covers both operations.

Replace the target, role, account ID and release path.

```sh
npm run deploy:release -- DEV rotation ACCOUNT_ID "RELEASE_DIR"
```

1. For a routine release, deploy changed roles in order, `rotation`, `core`, then `api`. Check that [bindings](configuration.md#private-interfaces) work with the other active Workers before each step.
2. For [initialization](rotation.md#initialize-an-issuer) only, append `--bootstrap` first for stopped Core without a generation, then for Rotation from that release. The command checks complete Worker and Workflow inventories. Only the matching initial Core may exist at the second step. Confirm independently that no journal exists, the dedicated ring is empty and no other writer can create keys.
3. Keep a trusted ring. For an explicitly approved [ring replacement](rotation.md#recover-and-resume), append `--replace-ring` first for stopped Core, then for Rotation under both stops. Ordinary deployment cannot change Core's generation or clear a stop. Use `operator resume` after recovery.

**Before invoking `operator resume`, verify manually that Core has no streaming tail consumers.** The command can clear the remote stop without pausing for inspection. A missing `streaming_tail_consumers` field is inconclusive.

Decline unexpected changes. A failed upload may still affect live settings. After each attempt the [script](../scripts/deploy-release.mjs) reads back [active versions](https://developers.cloudflare.com/api/workers/versions/methods/get/), code, compatibility date and flags, traffic, bindings and [Worker settings](https://developers.cloudflare.com/api/workers/methods/get/).

For Rotation, the script also checks the [Workflow](https://developers.cloudflare.com/api/workflows/methods/get/) and its schedule. If Cloudflare omits `script_deleted`, the script runs a fresh `inspect`. It requires a valid journal for the expected issuer, except during Rotation `--bootstrap`, when it requires `missing` with sequence zero. An explicit `script_deleted` must be `false`.

Stop on any error. Independently confirm both stops, DNS, routes, Google credential bindings and IAM, and [log privacy](observability.md#verify-logging-and-privacy) before admitting traffic. If `streaming_tail_consumers` is absent from the response, verify manually that no streaming tail consumers are configured. Never retry a deployment blindly.

## Recover from a failed deployment

Inspect live state before continuing. Resume interrupted initialization at the first incomplete step only after confirming what exists. Never repeat a completed bootstrap. If the old deployment still serves traffic, correct any unexpected settings. Otherwise rebuild a compatible revision with verified current settings. A [Worker rollback](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/#limits) cannot restore the journal or KMS. Never restore old controls.

If a ring replacement stops after Core has moved but Rotation has not, **keep both stops active**. The replacement command cannot move Core back. Confirm the old journal, both Workers’ bindings and the approved new ring before continuing with Rotation. If they no longer match the approved plan, reconcile them separately before recovery.

## Retire an issuer

1. Suspend protected actions in relying services. Confirm [both stops](emergency-stop.md). Remove consumer bindings and the API domain, disable scheduling and reconcile outstanding Workflow instances.
2. Save the journal privately. Revoke issuer-specific access, reconcile late KMS creations and disable signing versions. Check other issuers remain unchanged.
3. Require separate approval for destructive steps. Remove API, Rotation and Core in that order without [force](https://developers.cloudflare.com/api/workers/methods/delete/). Deleting [Durable Object storage](https://developers.cloudflare.com/durable-objects/reference/durable-objects-migrations/#delete-a-durable-object-class) destroys the journal. Verify Workflow removal separately. Review [key destruction](https://docs.cloud.google.com/kms/docs/destroy-restore) independently. [Disabled versions still incur charges](https://cloud.google.com/kms/pricing).
