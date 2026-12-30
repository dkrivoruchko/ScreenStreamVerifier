# Admission and grants

At admission, a service checks that a proof matches its request. Core verifies the [Verification Token](01-verification-token.md) and the signature over the full proof. The service decides whether to grant access. It owns the grant, resource identifiers and session state.

**On this page**

- [Proof](#proof)
- [Admission package](#admission-package)
- [Verify](#verify)
  - [Core checks](#core-checks)
  - [Success](#success)
  - [Failure](#failure)
- [Commit a grant](#commit-a-grant)
- [Check a grant](#check-a-grant)

## Proof

1. Before requesting a challenge, Android [obtains or reuses a valid token](02-issuance.md#acquisition-and-renewal) and records the intended service, operation and context from local app state.
2. The service generates 32 fresh cryptographically random bytes for a single-use challenge. It saves the expected fields, session, relevant state and expiry (30 seconds from creation), then sends the challenge and service fields to Android.
3. The Android caller authenticates the service independently and compares the operation, service ID and context with local intent. **Do not sign** if authentication fails or any value differs. Build the service fields locally, including the challenge.
4. Android adds the reserved fields and signs a [compact JWS](01-verification-token.md#compact-signatures) with the same key pair and algorithm used at issuance.

| Object | Required members |
| --- | --- |
| Protected header | `alg` of the client key pair, then `typ` = `ssv-proof+jws` |
| Payload | `v` = integer `1`, `aud` = exact [configured issuer ID](README.md#issuers), `ath` = `H256(credential)` over the exact [token string](02-issuance.md#responses), plus the service's fields |

The service defines the other top-level names, nested schema and field order. Bind the challenge, service ID, operation and context to the proof. Follow the [byte conventions](01-verification-token.md#byte-conventions) at every depth. The top-level names `v`, `aud` and `ath` are reserved.

The Android client writes `v`, `aud`, the locally built service fields in order, then `ath`. In the [nested example](README.md#test-vectors), `resource.id` is the string `"9007199254740993"`. Preserve the exact decimal string. Converting it to a JavaScript number would change its value.

For Android, use well-formed Unicode and avoid digit-only member names at every depth. Use only canonical decimal integers from −9007199254740991 to 9007199254740991 for numbers. To support both algorithms, limit the complete UTF-8 payload to **2,792 bytes**, including `v`, `aud` and `ath`. ES256 alone allows 6,040 bytes. These limits reserve space for the encoded header, separators and [signature](01-verification-token.md#client-public-key) within the 8 KiB proof.

## Admission package

Enforce the [transport requirements](README.md#transport) before reading the package. Limit the complete package including the service's transport envelope to **24 KiB**. Enforce each component limit as well.

| Field | Value | Limit |
| --- | --- | --- |
| `credential` | Exact Verification Token string from issuance | [Token limit](02-issuance.md#limits) |
| `key` | Original `J(key)` bytes of the client's public key | [Client key limit](02-issuance.md#limits) |
| `proof` | Compact proof signed by Android | 8 KiB |

## Verify

After the bounded read, perform both checks **before calling Core**. Treat the proof as unverified.

1. Atomically check that the challenge belongs to the current session, is live and unused, and still applies to the current state. Consume it and retrieve the saved request. Only one competing request can succeed.
2. Read the service fields from the proof payload. Validate the schema and compare every field with the saved request, including nested names, types, values and array order. Reject malformed input, duplicate names, missing or extra fields and mismatches. For example, a number in place of the expected string ID fails locally.

On failure, stop without calling Core. Report a distinct local failure so Android keeps the token. Never restore a consumed challenge after a mismatch, timeout, cancellation or failed verification. A retry needs a new challenge.

### Core checks

On a match, send exactly the configured `iss` and this attempt's original `credential`, `key` and `proof` for [private verification](../../docs/configuration.md#private-interfaces). Do not reserialize them. The expected fields stay with the service.

Core returns the first applicable [failure code](#failure) in this order.

1. Require [trusted issuer state](04-rotation.md#trusted-state). Either stop or a lack of fresh trusted state yields `unavailable`.
2. Require exactly four RPC fields. Send `iss`, `credential` and `proof` as strings and the original `key` bytes as a `Uint8Array`. Return `unavailable` for missing or extra fields, wrong field types or a mismatched issuer ID.
3. Check the compact token format, [protected header](01-verification-token.md#claims-and-checks) including `kid`, and [canonical base64url](01-verification-token.md#byte-conventions) for all three token segments. Return `denied` on failure.
4. Resolve `kid` against the same trusted snapshot. A different generation yields `revoked`. A version above the highest published version in the snapshot yields `unavailable` while unknown. An absent older version yields `denied`. A key ID never triggers an extra read.
5. Verify the issuer signature and [claims](01-verification-token.md#claims-and-checks), including the signing window, lifetime, issuer, audience and Play fields. Require `cnf.jkt = H256(J(key))` over the original key bytes and `iat ≤ now`. Return `denied` on failure.
6. If `now ≥ exp`, return `expired`.
7. Validate the client key and algorithm. Verify the proof signature over the original encoded header and payload, including every service field. Check canonical JSON, type, version, audience and `ath`. Return `denied` on failure.

### Success

Require a complete `ok` result with the verified client key thumbprint (`jkt`), issuer key ID (`kid`), expiry (`exp`) and [`playIntegrity`](01-verification-token.md#fields-copied-from-google-play). Core authenticates service fields but cannot detect a skipped challenge check. A fresh proof confirms possession of the private key without refreshing Play evidence.

### Failure

A failure result contains only `code`. Tell Android the result for this attempt. Keep service policy refusals distinct from Verifier failures. Treat failed calls and unknown, malformed or incomplete replies as `unavailable`.

| Code | Action |
| --- | --- |
| `expired` or `revoked` | Android discards only the submitted token. [Obtain or reuse a valid token](02-issuance.md#acquisition-and-renewal) before the next challenge. |
| `denied` | Reject admission. Never retry automatically. |
| `unavailable` | Defer the request. Android keeps the token. |

## Commit a grant

After `ok` for the exact proof checked locally, apply the service's access rules to the verified facts. A service refusal does not invalidate the token.

Atomically recheck all three conditions when saving the grant.

1. This attempt alone consumed the challenge. No grant has used it and fewer than 30 seconds have elapsed since creation.
2. The Verification Token is still valid (`now < exp`).
3. The session and relevant state still match the saved request.

If any check fails, do not grant access. Otherwise store the configured `iss` and the entire [`kid`](01-verification-token.md#claims-and-checks) returned by Core. Give each grant a distinct local version even when its replacement uses the same pair. Follow the [data-handling rules](README.md#data-handling).

## Check a grant

Before each protected action, check status with the same issuer using only the saved `{iss, kid}`. Never accept these values from the client or reuse an earlier answer. Require a reply containing only `code`.

Apply the result atomically only if the same local grant version is still current. A late reply cannot authorize an action or revoke a replacement. Apply the first matching row.

| Condition | Result | Service action |
| --- | --- | --- |
| Either stop, no fresh trusted state, invalid request, issuer mismatch, failed call or unusable reply | `unavailable` | Defer the action. |
| A different generation | `revoked` | Invalidate the grant and require new admission. |
| A version above the maximum in the trusted snapshot | `unavailable` | Defer the action. |
| All other cases, including an absent older key | `active` | Apply the service's own grant rules. |

Token expiry and routine key retirement do not end existing grants. Operations already in progress continue. Revocation here applies to the saved grant. Android may reuse a valid cached token for new admission.

Verification and status checks make no Google calls. A Google outage can interrupt issuance while existing tokens remain usable with fresh issuer state.
