# Verification Token

A Verification Token is a signed JSON Web Token (JWT). It binds Google Play's app, licensing and device evidence at issuance to the [client public key](#client-public-key). The issuer signs the token with ML-DSA-44. Android uses the corresponding client private key to sign requests and [admission proofs](03-admission.md#proof).

**On this page**

- [Decoded example](#decoded-example)
- [How Core builds the token](#how-core-builds-the-token)
  - [Fields copied from Google Play](#fields-copied-from-google-play)
- [Claims and checks](#claims-and-checks)
- [Lifetime](#lifetime)
- [Signing reference](#signing-reference)
  - [Byte conventions](#byte-conventions)
  - [Client public key](#client-public-key)
  - [ML-DSA signatures](#ml-dsa-signatures)
  - [Compact signatures](#compact-signatures)

| Field | Identifies | Used for |
| --- | --- | --- |
| `kid` | The [signing key ID assigned by the issuer](04-rotation.md) | Find the trusted public key and check revocation. |
| `cnf.jkt` | The thumbprint of the client public key | Bind a proof to the client key pair that requested the token. |

The API returns the token in [`credential`](02-issuance.md#responses). Anyone with the [signed JWT](https://www.rfc-editor.org/rfc/rfc7519.html#section-12) can read it. Keep tokens and copied evidence [private](README.md#data-handling).

## Decoded example

The protected JOSE header identifies the signing algorithm, issuer key ID and token type.

```json
{"alg":"ML-DSA-44","kid":"11111111-1111-4111-8111-111111111111.7","typ":"ssv-access+jwt"}
```

This payload matches `claims` in the [ES256 test vector](../../test/protocol/vectors/ES256.json). Indentation is for readability. Sign the fields in the order shown using [compact encoding](#compact-signatures).

```json
{
  "iss": "https://verifier.example.org",
  "aud": "https://verifier.example.org",
  "iat": 1800000000,
  "exp": 1800003590,
  "cnf": {
    "jkt": "wAQUZPJMyDZl50BAlPLR03QC-6Wmz1vskOZkrc10S00"
  },
  "playIntegrity": {
    "appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED"},
    "accountDetails": {"appLicensingVerdict": "UNLICENSED"},
    "deviceIntegrity": {}
  }
}
```

## How Core builds the token

After the [issuance checks](02-issuance.md#core-checks), Core combines the client key thumbprint, issuer ID, timestamps and selected Play evidence. The example is valid even with `UNLICENSED` and an empty device object. The [service decides](03-admission.md#commit-a-grant) whether that evidence is sufficient.

### Fields copied from Google Play

Core copies only these fields from Google's decoded [`tokenPayloadExternal`](https://playintegrity.googleapis.com/$discovery/rest?version=v1) into `playIntegrity`. Keep the names, nesting and order shown.

| Path within `tokenPayloadExternal` and `playIntegrity` | Required value |
| --- | --- |
| `appIntegrity.appRecognitionVerdict` | The string `PLAY_RECOGNIZED` or `UNRECOGNIZED_VERSION` |
| `accountDetails.appLicensingVerdict` | Any nonempty string, including unknown values |
| `deviceIntegrity` | The entire object, including any optional or unknown members. An empty object (`{}`) is valid. |

If present, `deviceRecognitionVerdict` inside `deviceIntegrity` must be an array of strings. Preserve unknown labels, empty arrays and absent fields. Follow the [byte conventions](#byte-conventions) for the full device object. Google defines the [verdict values](https://developer.android.com/google/play/integrity/verdicts).

Core checks the request hash and signers only at [issuance](02-issuance.md#play-policy). The token omits them and the app version. It contains no service names, operations or rights.

## Claims and checks

At [admission](03-admission.md#verify), Core checks the header, signature and claims. Following [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html), accept only the algorithm and type below. Compare `iss` and `aud` independently with the [configured issuer ID](README.md#issuers).

| Header member | JSON type | Required value or check |
| --- | --- | --- |
| `alg` | String | Must be [`ML-DSA-44`](#ml-dsa-signatures). |
| `kid` | String | `E.N` with a lowercase UUIDv4 generation `E`, one period and a positive safe integer `N` (at most `9007199254740991`) in decimal without leading zeros. Core checks the [generation](04-rotation.md#trusted-state) and verifies the signature with the trusted public key for the complete ID. |
| `typ` | String | Must be `ssv-access+jwt`. |

| Payload member | JSON type | Required value or check |
| --- | --- | --- |
| `iss` | String | Core's exact configured issuer ID |
| `aud` | String | The same string as `iss`, identifying that issuer's private Core |
| `iat` | Integer | The issue time in Unix seconds. Core sets `iat` after validating the verdict. The [trusted issuer key](04-rotation.md#trusted-state) must be ready and its signing window must satisfy `start ≤ iat < end`. |
| `exp` | Integer | The expiry time in Unix seconds, subject to the [lifetime checks](#lifetime) |
| `cnf` | Object | Binds the token to the client public key. This object contains only `jkt`. |
| ↳ [`cnf.jkt`](https://www.rfc-editor.org/rfc/rfc9449.html#section-6.1) | String | The 43-character base64url-encoded [JSON Web Key (JWK) SHA-256 thumbprint](#client-public-key) of the client public key, which must match the key presented with the proof |
| `playIntegrity` | Object | The three [nested Play objects](#fields-copied-from-google-play) in the specified order. Core returns the verified object to the calling service. |

## Lifetime

Core sets expiry 3,600 seconds after the earlier of issuance and the Play request. Times are Unix seconds except `requestDetails.timestampMillis`.

```text
exp = min(iat, floor(timestampMillis / 1000)) + 3600
iat < exp
```

At admission, Core checks the current Unix time (`now`) in whole seconds and the maximum interval between issuance and expiry.

```text
iat ≤ now < exp
0 < exp − iat ≤ 3600
```

In the example, the Play request time is `1799999990000` ms, ten seconds before issuance. That leaves 3,590 seconds at issuance. The API returns this duration in `expiresIn`, outside the JWT. Core rejects the token at [expiry](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4) without a grace period.

## Signing reference

### Byte conventions

Android, Core and the calling service use the following byte conventions. The formulas use `H256` and `H384` for both client signature algorithms. When hashing a string, use its exact ASCII bytes.

| Symbol | Definition |
| --- | --- |
| `B(x)` | Canonical [base64url](https://www.rfc-editor.org/rfc/rfc7515.html#section-2) string of bytes without padding, whitespace or line breaks |
| `H256(x)` | `B(SHA-256(x))` encodes the 32-byte digest as 43 ASCII characters. |
| `H384(x)` | `B(SHA-384(x))` encodes the 48-byte digest as 64 ASCII characters. |
| `L(a, …)` | Join ASCII values with one LF byte (`0x0A`) between values. Omit the final LF. Quotes in formulas delimit literals. |
| `J(object)` | Compact UTF-8 JSON bytes in the listed order, without a byte order mark (BOM), whitespace between tokens or escapes for allowed ASCII characters |

Apply these rules to the POST body, client public key, protected headers and signed payloads.

1. Require exactly the listed members in wire order except inside the [copied `deviceIntegrity` object](#fields-copied-from-google-play) and the [proof payload](03-admission.md#proof). The service defines its proof fields and their order.
2. Core allows additional members at any depth in those two objects. Their encoding must match JavaScript `JSON.stringify` of the parsed object. Array order is preserved. Array-index keys sort numerically before other keys. Numbers follow JavaScript precision and formatting. Encode exact 64-bit identifiers in service fields as decimal strings to avoid rounding.
3. Reject duplicate member names and alternative encodings at every depth, including inside service fields. The [Google response](02-issuance.md#play-policy) has separate parsing rules.

### Client public key

Android and Core use one fixed algorithm per client key pair for both [issuance](02-issuance.md#sign-the-request) and [admission](03-admission.md#proof). They compute the [JWK SHA-256 thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html#section-3) from the public key as `jkt = H256(J(key))`.

| `alg` | Public `key` members in order | Raw signature |
| --- | --- | --- |
| `ES256` | `crv` = `P-256`, `kty` = `EC`, `x`, `y` | ECDSA with SHA-256, 64 bytes |
| `ML-DSA-65` | `alg` = `ML-DSA-65`, `kty` = `AKP`, `pub` | 3,309 bytes, 4,412 characters after `B` |

1. **ES256.** Represent each coordinate as 32 unsigned big-endian bytes and encode it with `B`. Validate the curve point. For [the signature](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4), concatenate `R` and `S` in that order. Each is an unsigned 32-byte big-endian value. When converting from DER, remove sign padding and left-pad short values with zeros.
2. **ML-DSA-65.** Take the 1,952 raw public-key bytes from the [SPKI subjectPublicKey bits](https://www.rfc-editor.org/rfc/rfc9881.html#section-4) without ASN.1 framing. Encode those bytes with `B` and store the result in `pub`. Follow the [AKP thumbprint order](https://www.rfc-editor.org/rfc/rfc9964.html#section-6).

### ML-DSA signatures

Use pure [ML-DSA](https://www.rfc-editor.org/rfc/rfc9964.html) with an empty context for client and issuer signatures. Enable `webcrypto_modern_algorithms` in [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/#modern-algorithms) for verification.

### Compact signatures

The issuer signs the Verification Token, and Android signs the admission proof. Both use [compact JSON Web Signatures (JWS)](https://www.rfc-editor.org/rfc/rfc7515.html#section-3.1). Core verifies the exact segments it receives.

```text
input   = B(J(header)) + "." + B(J(payload))
compact = input + "." + B(Sign(ASCII(input)))
```

For the Verification Token, Core requests one [`PQ_SIGN_ML_DSA_44` signature](https://docs.cloud.google.com/kms/docs/algorithms#pqc_signing_algorithms) from Google Cloud Key Management Service (KMS). The 2,420 raw signature bytes occupy 3,227 bytes after unpadded base64url encoding.

The [8 KiB limit](02-issuance.md#limits) leaves `8192 − 1 − 3227 = 4964` bytes for the signing input, including the first period. Core reserves the second period and encoded signature [before signing](02-issuance.md#core-checks).
