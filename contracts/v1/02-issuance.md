# Issue a Verification Token

Android requests a [Verification Token](01-verification-token.md) bound to the client public key. The public API accepts one signed request per attempt. Core checks that Google Play evaluated the same request before it asks Google Cloud Key Management Service (KMS) to sign.

**On this page**

- [Acquisition and renewal](#acquisition-and-renewal)
- [Public request](#public-request)
- [Sign the request](#sign-the-request)
- [API checks](#api-checks)
- [Core checks](#core-checks)
- [Play policy](#play-policy)
- [Responses](#responses)
- [Limits](#limits)

```mermaid
sequenceDiagram
    participant A as Android
    participant P as Play Integrity
    participant B as API
    participant C as Core
    participant K as Cloud KMS
    A->>P: Request hash
    P-->>A: Play token
    A->>B: Signed POST /v1/verifier
    B->>C: Forward request
    C->>C: Check client signature
    C->>P: Decode Play token
    P-->>C: Play verdict
    C->>C: Apply policy
    C->>K: Sign JWT
    K-->>C: Signature
    C->>C: Verify signature locally
    C-->>B: Verification Token
    B-->>A: 200 issued
```

## Acquisition and renewal

Before requesting a [challenge](03-admission.md#proof), reuse a valid Verification Token or obtain one from the issuer. Renewal uses the same [public request](#public-request) as initial issuance.

Allow at most three automatic retries per issuance with increasing delays. Share that budget across temporary Play failures, transport failures, HTTP 429 and HTTP 5xx. Every POST requires a fresh request ID, Play token and signature. Never retry HTTP 403 automatically. Only a valid [403 `denied` response](#responses) means denial.

For an explicit service request, limit the wait for a token to the caller's remaining time budget. If the wait times out, defer the request without obtaining a challenge. Shared issuance continues. A later caller can join it or reuse the cached token.

Android measures elapsed time from the Play token request, including sleep. At 100 seconds or more, discard the evidence before sending the POST and retry only within the existing retry budget. This reserves 20 seconds for the POST within the [Play age limit](#limits). Core checks freshness after decoding, so evidence can still expire in transit.

A token binds the evidence to one [client public key](01-verification-token.md#client-public-key). Replacing the client key pair changes the public key thumbprint and requires a new token. No v1 response requests key replacement. Discarding the token or deleting the client key pair locally cannot revoke the token or a [service grant](03-admission.md#check-a-grant).

Android may read token claims for local decisions. Only the service can authorize server operations.

## Public request

For each attempt, send one [HTTPS](README.md#transport) `POST` to `<iss>/v1/verifier`. Include the [configured issuer ID](README.md#issuers) in the signed input. Omit `iss` from the body.

Set `Content-Type: application/json` without parameters. Send uncompressed [compact JSON](01-verification-token.md#byte-conventions) without business data. Omit `Content-Encoding` and the query string, including an empty `?`.

| Member in wire order | Value |
| --- | --- |
| `v` | JSON integer `1` |
| `requestId` | For each attempt, generate 16 cryptographically random bytes and encode them with `B` to get a fresh request ID. |
| `key` | The [client public key object](01-verification-token.md#client-public-key) |
| `playToken` | The opaque token from Play Integrity, a string of ASCII bytes `0x21` through `0x7E` excluding double quote and backslash |
| `sig` | The encoded signature that Android computes below |

## Sign the request

1. Derive `alg` from `key` (`ES256` for P-256, `ML-DSA-65` for the supported AKP key). Compute the thumbprint and [Play Integrity Standard](https://developer.android.com/google/play/integrity/standard) request hash using the [byte conventions](01-verification-token.md#byte-conventions). Include `alg` and `jkt` in `C`, never as top-level POST members.

   ```text
   jkt         = H256(J(key))
   C           = L("ssv1.issue", iss, requestId, alg, jkt)
   requestHash = H384(C)
   ```

2. Pass `requestHash` to Play Integrity. When Play returns `playToken`, sign `P` directly with the client private key, without a JSON Web Signature (JWS) wrapper.

   ```text
   P   = L("ssv1.issue-proof", requestHash, H384(playToken))
   sig = B(Sign(P))
   ```

Compare the exact signing inputs and POST body with the [test vectors](README.md#test-vectors).

## API checks

The API returns the first error. It checks issuer configuration, [HTTPS and TLS](README.md#transport), exact origin and path, method, query, media type and encoding, rate limit and body size, in that order. It enforces the [body limit](#limits) as bytes arrive, even without a `Content-Length` header.

The API forwards the original bytes once so Core can detect duplicate members and noncanonical JSON. One [deadline](#limits) covers the limiter, body read and wait for Core. At the deadline, cancel any pending body read and return HTTP 503 `unavailable`. Never start issuance after the deadline. An RPC already in progress may finish later. Android's timeout starts earlier, so the client may never receive the 503.

Before returning `issued`, the API checks that `credential` fits the [token limit](#limits) and has three nonempty segments of base64url characters separated by periods. An invalid Core reply returns [HTTP 503](#responses).

## Core checks

Core validates its [local controls](04-rotation.md#trusted-state), checks the local stop and validates the issuer's [`POLICY` binding](../../docs/configuration.md#android-policy). It then runs these checks in order.

1. Require [fresh trusted state](04-rotation.md#trusted-state), both stops clear and an open signing window in the configured generation. Pin the full key ID and public key for the attempt.
2. Compare `J(body)` with the original bytes. Validate the public key and derive `alg` and `jkt`. Use Core's configured issuer ID to recompute `requestHash`, rebuild `P` with `H384(playToken)` and verify `sig` before calling Play. A signature for another issuer returns `denied`.
3. Ask Google to decode `playToken` once. Apply the [Play policy](#play-policy).
4. [Build the token](01-verification-token.md#how-core-builds-the-token). If [`exp ≤ iat`](01-verification-token.md#lifetime), return `denied` without signing. If the [full compact token](01-verification-token.md#compact-signatures) would exceed 8 KiB, return `unavailable` without truncating or signing.
5. Recheck eligibility before preparing the signing request and immediately before sending it to Google Cloud KMS. Request one signature. Recheck eligibility when it arrives and again after verifying it locally with the pinned public key.

Each recheck requires the conditions in step 1, the same key ID and public key, `iat` inside the current window and `iat ≤ now < exp`. If a recheck or signature verification fails, discard the result and return `unavailable`, even if a successor is ready.

Play Integrity Standard may reuse underlying signals. Core can issue another token for the same client key pair within the original lifetime bound. Each [admission](03-admission.md#proof) requires a fresh proof.

## Play policy

Missing, malformed or disallowed evidence in a [decoded verdict](https://developer.android.com/google/play/integrity/verdicts) returns [HTTP 403 `denied`](#responses). An undecodable Google response returns HTTP 503 `unavailable`. Core uses JavaScript `JSON.parse` on Google's response. If a member name occurs more than once, its last value is used for policy checks and token creation.

| Check | Required behavior |
| --- | --- |
| Request | `requestDetails.requestHash` must match exactly. `requestDetails.timestampMillis` must be a decimal digit string representing a safe integer within the [age limits](#limits). |
| Package | Match both `requestDetails.requestPackageName` and `appIntegrity.packageName` to the configured package. |
| Test responses | If present, `testingDetails` must be an object and `isTestingResponse` must be `false` when supplied. Reject [test responses](https://developer.android.com/google/play/integrity/additional-tools). |
| Version | Ignore `appIntegrity.versionCode`. Never copy it into the token. |
| App signers | Require a nonempty `appIntegrity.certificateSha256Digest` array. Every entry must be a valid SHA-256 certificate fingerprint in the issuer's trusted list. |
| Play evidence | Require the [recognition and licensing verdicts and device object](01-verification-token.md#fields-copied-from-google-play) in the specified form. |

Signed sideloads with `UNRECOGNIZED_VERSION` can pass the same checks as `PLAY_RECOGNIZED` apps. Licensing can include `UNKNOWN`, `UNEVALUATED` and future values. The [service](03-admission.md#commit-a-grant) interprets the licensing and device evidence.

**Signer rotation.** The same [trusted fingerprints](../../docs/configuration.md#android-policy) apply to every app version. Exclude upload-only keys. Add the new fingerprint before rotating an app signing key. Retain older fingerprints while they remain trusted. App signing keys rotate independently of the issuer key.

**Policy changes.** New rules apply at issuance. Removing an app signer does not invalidate tokens already issued under the previous rules. Those tokens can still be used for [admission](03-admission.md#verify) until they expire, at most one hour after the last issuance under the old rules. Services enforce changes to [existing grants](03-admission.md#check-a-grant) separately.

## Responses

The API adds integer `v` = `1` to Core's result and returns JSON with `Cache-Control: no-store`. Error responses contain only `v` and `code`. [HEAD responses](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2) carry no body. Success responses contain only `v`, `code`, the signed token string (`credential`) and its lifetime at issuance in seconds (`expiresIn = exp − iat`). This HTTP 200 example uses a placeholder for the [example token](01-verification-token.md#lifetime).

```json
{"v":1,"code":"issued","credential":"EXAMPLE_CREDENTIAL","expiresIn":3590}
```

| HTTP | String `code` | Meaning |
| --- | --- | --- |
| 200 | `issued` | Verification Token and remaining lifetime |
| 400 | `bad_request` | Query string, invalid or inconsistent `Content-Length`, or malformed request body |
| 403 | `denied` | The transport, proof, binding or evidence time is invalid, or policy rejects the request. |
| 404 | `not_found` | Wrong origin or path |
| 405 | `method` | Unsupported method. The response includes `Allow: POST`. |
| 413 | `too_large` | Incoming request data exceeds a size limit |
| 415 | `media` | Missing or unsupported `Content-Type`, or any `Content-Encoding` |
| 429 | `throttled` | Rate limit reached |
| 503 | `unavailable` | Issuance cannot finish safely. See [Core checks](#core-checks) and the causes below. |

Only HTTP 403 with the v1 error object `{"v":1,"code":"denied"}` establishes denial. A [Cloudflare WAF rule](https://developers.cloudflare.com/waf/custom-rules/create-dashboard/) may return a different 403 before the API runs. Defer on an invalid or incomplete reply. Apply the [retry rules](#acquisition-and-renewal) by HTTP status.

HTTP 503 also covers [unreported TLS 1.3 groups](README.md#transport), API timeouts, invalid or missing configuration, limiter failure, body read errors, unusable Core replies, [issuer stops](04-rotation.md#trusted-state), unusable signing state and dependency failures. Core returns `unavailable` for any timeout, uncertain dependency result or Play decode status other than HTTP 200. Never automatically replay an external call or resend a Play token.

## Limits

Apply each component limit as well as the total limit. One KiB is 1,024 bytes. The [admission package](03-admission.md#admission-package) has a separate total limit.

| Item | Bound |
| --- | --- |
| POST body | 32 KiB |
| Play token | 24 KiB |
| Client public key | 4 KiB |
| Verification Token | 8 KiB |
| Play request age in milliseconds | `-10000 ≤ nowMillis − requestDetails.timestampMillis ≤ 120000` |
| Request rate | Requests to the same issuer share the configured [approximate limit per Cloudflare location](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/). |
| API waits for issuance, including the limiter and body read | 20 s from HTTP handler entry |
| Core processes the entire issuance request | 15 s from RPC entry |
| Each external call during issuance | At most 8 s within the 15 s total |
