# Diagnose Verifier failures

If you suspect a compromise, [activate both stops](emergency-stop.md) immediately. Do not wait for logs. For other failures, identify the issuer, Worker and time range first.

**On this page**

- [Start with the symptom](#start-with-the-symptom)
- [Query private events](#query-private-events)
- [Rotation alerts](#rotation-alerts)
- [API failures](#api-failures)
- [Issuance denials](#issuance-denials)
- [Check Google dependencies](#check-google-dependencies)
- [Verify logging and privacy](#verify-logging-and-privacy)

## Start with the symptom

| Symptom | What to check |
| --- | --- |
| Issuance fails | Compare [HTTP responses](../contracts/v1/02-issuance.md#responses) with API [status code metrics](https://developers.cloudflare.com/workers/observability/metrics-and-analytics/). A handled 503 can count as a successful invocation. Check Core's `issue_failed` and [`api_failed`](#api-failures) events for a 503 and [issuance denials](#issuance-denials) for 403 `denied`. |
| Request blocked before the API | Filter [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) by hostname and time. Check matching rules and actions. Events can be sampled. |
| The service rejects a challenge before verification | Check the [session, expiry and service fields](../contracts/v1/03-admission.md#verify) locally. Core receives no call and records no event. |
| Admission or a grant check returns `unavailable` | Defer the action. Check Core's `admission_unavailable` or `status_unavailable`. For stage `admission`, check the service's trusted `iss` and the [exact RPC fields](configuration.md#private-interfaces). For stage `status`, validate the [saved `{iss, kid}`](../contracts/v1/03-admission.md#check-a-grant) privately. For `stopped` or `snapshot`, check [both stops and snapshot freshness](../contracts/v1/04-rotation.md#trusted-state). A key version above the published maximum also gives `snapshot` while unknown. With no event, check the [service binding](configuration.md#private-interfaces). |
| Signing key late or rotation failed | Check Rotation's `rotation_check` and `rotation_failed`, then Core's `readiness_failed`. Inspect the Workflow instance. Submit a separate [inspect command](rotation.md#choose-an-operation) and compare the snapshot, reserved key ID and corresponding KMS key. |

## Query private events

In Cloudflare [Query Builder](https://developers.cloudflare.com/workers/observability/query-builder/), select the issuer's Core or Rotation Worker, time range and **Count**. Filter and group by the fields below.

| Question | Filter | Group by |
| --- | --- | --- |
| Which API checks failed internally? | `event = api_failed` | `stage` |
| Why did Core [deny issuance](#issuance-denials)? | `event = issue_denied` | `stage` |
| Where is issuance failing? | `event = issue_failed` | `stage`, then `kind` |
| What did Play return? | `event = issue_failed`, `stage = play`, `kind = http` | `status` |
| Which rotation operations failed? | `event = rotation_failed` | `stage` and `operation` when present |
| What happened at scheduled checks? | `event = rotation_check`, `trigger = scheduled` | `outcome` |

For example, this [Core event](../workers/shared/log.ts) records an upstream HTTP 503. The public API maps several different failures to the same response.

```json
{"event":"issue_failed","stage":"play","kind":"http","status":503}
```

Each Verifier failure record has `event` and `stage`. Optional `kind` distinguishes an HTTP error, transport failure, unusable response, timeout or expired credential. When present, `status` is the upstream HTTP status. A 200 can accompany an unusable response. For `kind = timeout`, `stage` identifies the operation in progress when the timer expired. Its result is uncertain. Never resend a Play token. Let Rotation look up the reserved key after a timeout.

[Rotation checks](../workers/rotation/workflow-step.ts) report a trigger (`scheduled` or `manual`) and outcome. A Workflow can finish successfully with `retry` or `operator`. Inspect the journal and follow [rotation and recovery](rotation.md#uncertain-key-creation). An event alone cannot confirm publication, a stop or recovery.

## Rotation alerts

Scheduled checks test the current signing key every hour until its signing window closes. They also test the successor during the final 24 hours before its window opens. A failure of either check reports `operator`, even for a transient KMS error. Publication may have succeeded before the current key failed its check. Inspect the journal before taking action. Readiness skips Play Integrity and Android policy.

Verify the issuer's [Workers Logs monitors](https://developers.cloudflare.com/workers/observability/logs/workers-logs/#alert-on-warning-queries-with-monitors) against the following structured fields. Preview both filters and verify notification delivery separately.

1. **Operator action.** Match `event = rotation_check` with `outcome = operator`. A terminal generation failure reports this outcome immediately and at each hourly check during the wait for a new reservation.
2. **Missing scheduled success.** Check for the absence of `event = rotation_check` with `trigger = scheduled` and `outcome` equal to `idle` or `published`. Repeated `retry` results during a Google outage do not count as success. Check the Workflow schedule and log delivery as well as Google access.

Preview an interval with no successful checks. The query must return a numeric zero for that interval. A query returning [no rows produces no signal](https://developers.cloudflare.com/notifications/monitors/), so it cannot trigger an alert. An empty inbox does not confirm success.

## API failures

The API sends only a stage to Core through the private `Issue.reportApiFailure(stage)` method. Core can log `api_failed` even when issuance is stopped. Check the issuer setting (`config`), [unreported TLS 1.3 group](../contracts/v1/README.md#transport) (`tls`), rate limiter binding (`limiter`), request stream (`body`), Issue binding (`rpc`) or unexpected Core reply (`core_response`). An API timeout reports the stage where the wait ended. A valid Core decision received in time never triggers this report.

Use HTTP metrics for counts. Each API isolate attempts at most one report per stage per minute. A broken binding or unreachable Core can prevent reporting. The API returns 503 without waiting for the report and never repeats issuance.

## Issuance denials

For a final `denied` decision, Core emits one `issue_denied` event with the first applicable stage below. The public response remains HTTP 403. A TLS denial at the API never reaches Core.

| Stage | What to check |
| --- | --- |
| `proof` | Check the [issuance signature](../contracts/v1/02-issuance.md#sign-the-request) and the issuer ID, request ID, client key and Play token it binds. Core checks it before Play decoding. |
| `request` | Missing or malformed request details, a missing or mismatched hash, or an invalid timestamp or one outside the [age limits](../contracts/v1/02-issuance.md#limits). |
| `testing` | A Play test response or malformed testing details. |
| `app_unevaluated` | Play explicitly left app integrity unevaluated. This takes precedence over missing app identity fields or device evidence. |
| `evidence` | Missing or malformed package names in either field, other unusable evidence, or an unusable token lifetime. |
| `package` | Compare the installed package with the [issuer policy](configuration.md#android-policy). Either package field can disagree. |
| `signer` | Check every installed signing certificate against the trusted fingerprints. |

These stages omit payload values. A mismatch cannot establish which side is misconfigured. Subrequest counts alone cannot identify the failing check.

## Check Google dependencies

Compare the affected interval with the issuer project's [Google API metrics](https://docs.cloud.google.com/apis/docs/monitoring). Look for changes in request counts, response codes and latency.

1. **Native federation.** Core calls Play and KMS through separate credential bindings. Credential exchange happens inside the binding. A transport failure alone cannot identify the failing authentication step.
2. **X.509 federation.** Check `sts` for mutual TLS token exchange and `iam` for decoder impersonation. Core uses a separate exchange for KMS. Check certificate expiry and the [identity grants](configuration.md#google-permissions) for the affected Worker. When the overall issuance deadline expires, `play` or `kms` may include an unfinished X.509 credential exchange.
3. **Both profiles.** Check `play` for decoding and `kms` for signing or key management. Admission and grant checks use the issuer snapshot without calling Google.

## Verify logging and privacy

The [Worker configuration](../workers/config.ts) sets these defaults. **Check live settings before and after every deployment attempt.** `cf` can activate a version before applying the Worker's logging settings. The [deployment script](deployment.md#deploy-one-worker) checks settings after each attempt. A failed readback requires independent inspection.

| Build and Worker | `LOG_EVENTS` | Persistent [Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/) |
| --- | --- | --- |
| Local build, all Workers | `false` | Off |
| DEV and PROD API | `false` | Off |
| DEV and PROD Core, including stopped Core, and Rotation | `true` | On, sampling rate 1 |

The [event logger](../workers/shared/log.ts) records classifications without request bodies, tokens, proofs, Google responses or raw errors. Cloudflare can still attach metadata and record uncaught exceptions. Restrict access to logs and Workflow output. Never paste credentials or evidence into a query.

1. Compare staged and [live Worker settings](https://developers.cloudflare.com/api/workers/methods/get/) with the table. Check both `observability.enabled` and `observability.logs.enabled`. Verify `LOG_EVENTS` on every [active version](https://developers.cloudflare.com/api/workers/versions/methods/get/).
2. Verify traces, Issues and Logpush are off. Confirm there are no export destinations or tail consumers, including streaming tail consumers. For logs and traces, [Cloudflare defaults omitted `destinations` to an empty list](https://developers.cloudflare.com/api/workers/methods/get/). If present, each list must be `[]`. If Cloudflare omits `streaming_tail_consumers`, verify their absence manually.
3. Require invocation logs off and query string redaction on in every staged release and on live Core and Rotation. A missing field does not confirm redaction.
4. When the staged API disables observability, require live `enabled`, `logs.enabled` and `traces.enabled` to be `false`, Issues and Logpush to be off, and all destinations and tail consumers to be empty. Only then accept either the staged pair `invocation_logs=false`, `redact_query_string=true` or Cloudflare's default pair `true`, `false`. Reject missing, null or mixed values.
5. **Withhold real traffic if settings differ or cannot be verified.** If sensitive data appears, restrict access and follow the [incident procedure](emergency-stop.md).

Sampling rate 1 requests all eligible logs without guaranteeing delivery. Missing events do not prove success. Deployment does not create WAF rules, external monitors or alerts.
