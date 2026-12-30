# Build and test Verifier

Use npm and Node.js with ML-DSA and [`raw-seed` import](https://nodejs.org/docs/latest-v24.x/api/crypto.html#cryptocreateprivatekeykey). On the Node.js 24 line, use 24.15.0 or later. The tests run locally with synthetic evidence and simulated Google services. They need no cloud credentials.

**On this page**

- [Run the checks](#run-the-checks)
- [Find the code and tests](#find-the-code-and-tests)
- [Follow a request](#follow-a-request)
- [Inspect a build](#inspect-a-build)

## Run the checks

From the repository root, run

```sh
npm ci
npm run typecheck
npm test
```

Expect no type errors and all tests to pass. [`npm test`](../package.json) builds all three Workers before running unit and integration tests. Run the full command after changing Worker code. Directly running a test against an old bundle can hide a regression.

The [default local build](../workers/config.ts) starts with Core stopped and no issuer, public route or Google access. An issuance request to the unconfigured API returns HTTP 503 `unavailable`. The [integration tests](../test/integration/runtime.test.mjs) supply their own configuration for successful issuance, admission and key rotation.

## Find the code and tests

| Change | Implementation | Checks |
| --- | --- | --- |
| Check HTTP requests and bound the body | [API](../workers/api/index.ts) | [Edge cases](../test/api/edge.test.mjs) |
| Verify request bytes, Play evidence and proofs | [Wire format](../workers/core/wire.ts) · [Policy](../workers/core/policy.ts) · [Tokens](../workers/core/token.ts) · [Admission](../workers/core/admission.ts) | [Protocol](../test/protocol/) · [Core](../test/core/) |
| Change a limit or snapshot field | [Shared v1 types and checks](../workers/shared/v1.ts) · [Trust cache](../workers/core/trust.ts) | [Trust checks](../test/core/trust.test.mjs) · [Handover](../test/rotation/handover.test.mjs) |
| Change Google access | [Bindings](../workers/google-bindings.ts) · [Core client](../workers/core/google.ts) · [Rotation client](../workers/rotation/google.ts) · [Transport](../workers/shared/google/) | [Google transports](../test/google/transports.test.mjs) |
| Rotate or recover a key | [Journal](../workers/rotation/journal.ts) · [Workflow step](../workers/rotation/workflow-step.ts) | [Rotation](../test/rotation/) |
| Configure, deploy or stop an issuer | [Worker configuration](../workers/config.ts) · [Scripts](../scripts/) | [Settings](../test/integration/settings.test.mjs) · [Operations](../test/operations/) |

## Follow a request

1. **API** forwards the original body to [Core](../workers/core/issue.ts). Parsing and rebuilding JSON at the edge could erase duplicate members or change signed bytes. Core owns canonical encoding, signatures and claims.
2. **Core** pins one signing version. The [four eligibility rechecks](../contracts/v1/02-issuance.md#core-checks) normally reuse one fresh snapshot. Core rechecks immediately before the KMS fetch, after any X.509 credential exchange. Native federation can exchange credentials inside the fetch. A shorter signing window or a stop can invalidate an in-flight result. Never repeat a signing request to complete a handover.
3. **Rotation** keeps the journal in one Durable Object per issuer. The Workflow calls KMS between transactions. The journal reserves a key ID before the first call. After a timeout, the Workflow looks up the same key by name.

Compare both [protocol vectors](../contracts/v1/README.md#test-vectors) after encoding changes. The [admission harness](../test/integration/admission-service.mjs) checks that a wrong `resource.id` string or type causes zero Core calls. A matching payload with a tampered signature reaches Core and returns `denied`. A valid proof yields `ok` and the grant check returns `active`. Test [commit deadlines](../contracts/v1/03-admission.md#commit-a-grant), concurrent use and late replies in the service that owns storage.

For an optional offline check, enable synthetic sample output from one Android instrumentation test. Pipe raw instrumentation output to `node test/protocol/verify-device.mjs`. Report five `verifierSample` status values, each `base64url(POST bytes) + "." + proof`, without padding. Use the issuer ID and `nestedFields` from the [ES256 vector](../test/protocol/vectors/ES256.json), Play token `synthetic` and credential `YQ.Yg.Yw`. A fresh `chal` is allowed. The [local verifier](../test/protocol/verify-device.mjs) requires a successful run with five distinct request IDs and checks both client signatures. The mock credential cannot establish admission. Never send real tokens or evidence.

## Inspect a build

One build produces three independently deployable bundles. [Cloudflare](../cloudflare.config.ts) defines the API entry point. The [Vite configuration](../vite.config.ts) adds Core and Rotation as [auxiliary Workers](https://developers.cloudflare.com/workers/vite-plugin/reference/api/) and disables source maps. The [release build](deployment.md#build-a-release) checks each bundle with a separate deployment dry run.

Use a fresh build to compare outputs. Check the modules and bindings for each role. Bundle size alone cannot predict CPU time or network latency. See [diagnostics](observability.md#check-google-dependencies) for the calls each federation profile makes.
