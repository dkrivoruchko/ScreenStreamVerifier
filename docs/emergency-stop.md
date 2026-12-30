# Emergency stop

**Start both stops and contain the compromise in parallel.** If Cloudflare is unavailable or containment is uncertain, suspend protected actions in relying services. Revoke exposed access and disable affected KMS signing versions. Verification of previously issued tokens can continue until the verifier enforces a stop or a new generation.

**On this page**

- [During an incident](#during-an-incident)
  - [Set the remote stop](#set-the-remote-stop)
  - [Stop Core independently](#stop-core-independently)
- [If the remote stop is unconfirmed](#if-the-remote-stop-is-unconfirmed)
- [Before recovery](#before-recovery)

## During an incident

### Set the remote stop

With the [operator dependencies](development.md#run-the-checks) installed, run the CLI from the repository root with the verified target, full account ID and exact `ISSUER_ORIGIN`. Sign in with `./node_modules/.bin/cf auth login --use-keyring` if needed. The default profile must be able to read instances of the [target Workflow](configuration.md#operator-controls). Every operator command, including `status`, [creates a Workflow instance](https://developers.cloudflare.com/api/workflows/instances/methods/create/). This requires **Workers Scripts Write** or **Workers Admin**. Protect this profile as a deployment credential.

```sh
npm run operator -- stop DEV ACCOUNT_ID "https://auth.dev.example.org"
```

1. Check the displayed account suffix, Workflow and issuer. Type the target name to confirm. Save the stop ID privately.
2. Look for **Remote stop confirmed** with the current generation and sequence number. Verify the local stop separately.

Pass a [verified stopped Core release directory](deployment.md#deploy-one-worker) as the last argument to start both stops with one confirmation. The local deploy requires access to read and deploy Core and a release matching the live issuer, active Core generation and KMS ring. Verify each stop separately even when starting them together.

```sh
npm run operator -- stop DEV ACCOUNT_ID "https://auth.dev.example.org" "STOPPED_RELEASE_DIR"
```

The standalone [stop script](../scripts/stop.mjs) works from a private directory with the project's [Node.js version](development.md) and the [pinned `cf` CLI](../package.json) on `PATH`. It uses the same target, account and issuer arguments. After `npm ci`, run `export PATH="$PWD/node_modules/.bin:$PATH"` from the repository root to use the local CLI.

```sh
node scripts/stop.mjs DEV ACCOUNT_ID "https://auth.dev.example.org"
```

### Stop Core independently

Use the verified stopped release if it still matches the live controls. Otherwise, [build with Core stopped](deployment.md#build-a-release) from verified current settings and [deploy only Core](deployment.md#deploy-one-worker). Preserve the live issuer, active generation and KMS ring.

```sh
npm run --silent build:release -- DEV stopped "SETTINGS_FILE"
npm run deploy:release -- DEV core ACCOUNT_ID "RELEASE_DIR"
```

If settings are missing or stale, or deployment checks fail, use independent Cloudflare access to set the stop in Core's current configuration. Verify `CORE_CONTROLS.stop=true` on every active version and check that the issuer and generation were preserved.

Once Core sees either stop, issuance, admission and grant checks return `unavailable`. Readiness still works. [Snapshot caching](../contracts/v1/04-rotation.md#trusted-state), deployment propagation and in-flight calls can delay enforcement. The remote stop pauses scheduled retirement. Use independent KMS access to disable affected versions. [`DISABLED`](https://docs.cloud.google.com/kms/docs/consistency) does not prove signing has stopped. Rotation disables retired versions. Destruction requires a separate operator action.

## If the remote stop is unconfirmed

1. Continue containment. Verify the account, target and stop ID. Restore Cloudflare access if needed. Repeat the original command using `--check STOP_ID` to inspect the existing request.

   ```sh
   npm run operator -- stop DEV ACCOUNT_ID "https://auth.dev.example.org" --check STOP_ID
   ```

2. If confirmation fails, look up that ID in the target Workflow and check queued, running and waiting instances. If the result was `stopped` and inspection failed, verify the issuer and repeat `--check`.
3. Before sending a fresh stop, review pending instances even if the original ID is missing. Track every ID because a delayed stop can interrupt recovery.

## Before recovery

Keep both stops active through containment. Restrict access to logs and Workflow output. Reconcile pending requests and reserved KMS keys with the journal. [Recover and resume](rotation.md#recover-and-resume) to publish a new `kid` and revoke older tokens and grants. Start Core on the new generation under the remote stop. Clear that stop only after verifying every active Core version.
