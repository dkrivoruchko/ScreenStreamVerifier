# Verifier v1

Android obtains a signed token that binds Play evidence to its public key for at most one hour. It can reuse the token with a new proof for each admission. The service checks the request, decides whether to grant access and checks revocation before each protected action.

**On this page**

- [Test vectors](#test-vectors)
- [Issuers](#issuers)
- [Private interfaces](#private-interfaces)
- [Transport](#transport)
- [Data handling](#data-handling)

| Task | Contract |
| --- | --- |
| Encode keys and signatures or check claims | [Verification Token](01-verification-token.md) |
| Request or renew a token and handle errors | [Issuance](02-issuance.md) |
| Issue a challenge, verify a proof or check a grant | [Admission and grants](03-admission.md) |
| Determine which issuer keys to trust | [Issuer state and rotation](04-rotation.md) |

## Test vectors

[ES256](../../test/protocol/vectors/ES256.json) and [ML-DSA-65](../../test/protocol/vectors/ML-DSA-65.json) identify the Android algorithms. Both vectors use synthetic Play tokens, fixed times and an ML-DSA-44 issuer.

1. Compare the exact `key` string, `jkt`, [issuance inputs](02-issuance.md#sign-the-request) `C`, `requestHash`, `P` and the five-field `post`.
2. Compare `claims`, `tokenInput` and `credential`. Check the [service fields](03-admission.md#proof) against `expected`, then compare `ath`, `proofInput` and `proof`. In this example, `expected.ctx = H384(context)`. Use `nestedFields` and `nestedProofInput` for a separate encoding example.
3. Verify the supplied `issueSignature` (`sig`), `tokenSignature` and `proofSignature`. Compare signing inputs byte for byte. Independently generated signatures may differ.

## Issuers

An issuer is one deployment of Verifier. Its unique ID (`iss`) is its exact [configured HTTPS origin](../../docs/configuration.md#issuer-and-cloudflare), for example `https://verifier.example.org`.

1. Use the literal prefix `https://` followed by a hostname of at most 253 characters. Use at least two dot-separated labels, each with 1–63 lowercase ASCII letters, digits or interior hyphens.
2. Reject IP addresses and final labels consisting of decimal digits or `0x` followed by zero or more hexadecimal digits. Reject wildcards, credentials, ports (including `:443`), paths, trailing slashes or dots, queries, fragments, escapes and whitespace.
3. Require the URL parser to return the same origin unchanged. Use the valid ASCII form of internationalized domains. This check alone cannot validate Punycode.
4. Compare the ID with trusted configuration without normalization. Never derive it from a request, header or token. Never fall back to another issuer.

## Private interfaces

Only [issuance](02-issuance.md#public-request) is public. For verification and grant checks, use the same issuer's private bindings shown in the [runtime architecture diagram](../../docs/configuration.md#private-interfaces). Keep issuers' routes, policies, identities, keys and storage separate.

## Transport

The API requires HTTPS and checks [Cloudflare handshake metadata](https://developers.cloudflare.com/workers/runtime-apis/request/) before reading the body. Request headers cannot supply handshake metadata.

Reject HTTP, unsupported TLS versions and disallowed ciphers with HTTP 403 `denied`. For HTTPS over TLS 1.3 with an allowed cipher, check `tlsClientKeyExchangeGroup`. If the field is absent, empty or `UNK`, return HTTP 503 `unavailable`. Return HTTP 403 `denied` for `NONE` or any other value outside the allowed groups below.

Services enforce the same TLS version and cipher requirements before reading admission packages. Disable early data for admission.

| Version | Allowed negotiation |
| --- | --- |
| TLS 1.3 | AES-GCM or ChaCha20-Poly1305. Prefer X25519MLKEM768. Allow P-384, X25519 or P-256. |
| TLS 1.2 | ECDHE with RSA or ECDSA authentication and AES-GCM or ChaCha20-Poly1305 |

Android uses platform defaults. Replacement server certificates must remain trusted on API 24. The Play SDK and backend negotiate Google connections independently. A signature proves neither hybrid TLS nor hardware protection of the key. V1 sends no Android client certificate or hardware attestation.

## Data handling

Keep Verification Tokens, proofs, Play evidence and copied Play fields in temporary memory only. Never log or persist them or include them in URLs. The issuer keeps no installation registry, verdict store or replay history. Never use the client key or thumbprint for tracking or analytics. Keep wrapping keys, Google JSON keys and static API keys out of Android.
