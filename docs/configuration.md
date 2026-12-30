# Issuer configuration

Configure one issuer per settings file. Issuers may share an account, but they must use distinct domains, policies, Workers, Workflows, storage, bindings, Google projects, identities and signing keys. The supplied release commands support one `DEV` and one `PROD` target per account.

**On this page**

- [Private interfaces](#private-interfaces)
- [Operator controls](#operator-controls)
- [Private settings file](#private-settings-file)
  - [Issuer and Cloudflare](#issuer-and-cloudflare)
  - [Android policy](#android-policy)
  - [Google access](#google-access)
- [Google permissions](#google-permissions)
  - [Choose a federation profile](#choose-a-federation-profile)
  - [Grant access by role](#grant-access-by-role)
  - [Replace credentials or revoke access](#replace-credentials-or-revoke-access)

## Private interfaces

Use [named service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/#named-entrypoints) in the same Cloudflare account. Bind each caller only to its issuer's designated entry point. Keep management and signing private. Disable preview and default Worker URLs.

This diagram shows a running issuer. Arrows point from caller to callee. Dotted arrows show calls from the Workflow.

```mermaid
flowchart TB
    App[Android app] -->|Request token| API
    Service[Service backend] -->|Verify proof or check grant| Core
    subgraph Verifier
        API[API Worker] -->|Issue| Core[Core Worker]
        subgraph Rotation[Rotation Worker]
            Snapshot[Snapshot] -->|Read| State[(RotationState<br/>Durable Object)]
            Workflow[RotationWorkflow] -.->|Update| State
        end
        Core -->|Refresh on demand| Snapshot
        Workflow -.->|Check key readiness| Core
    end
    Core -->|Decode evidence| Play[Play Integrity]
    Core -->|Sign tokens and readiness checks| KMS[Cloud KMS]
    Workflow -.->|Manage keys| KMS
```

Core reuses a cached snapshot for less than 60 seconds from the start of the read. Cloud KMS signs tokens and readiness messages. Proof verification and grant checks never call Google.

| Caller | Target and method |
| --- | --- |
| API | Core `Issue.issue(bytes)` with the original POST body as a `Uint8Array`. [Internal failures](observability.md#api-failures) use `Issue.reportApiFailure(stage)`. |
| Service | Core `Admission.verify({iss, credential, key, proof})` after [local checks](../contracts/v1/03-admission.md#verify). Send the original key bytes as a `Uint8Array` and the other fields as strings. |
| Service | Core `Admission.status({iss, kid})` using the two strings from the [saved grant](../contracts/v1/03-admission.md#check-a-grant). |
| Running Core | Rotation `Snapshot.snapshot()` reads [published state](rotation.md#publication-and-reads). |
| Rotation | Core `Readiness.readiness({iss, kid, pub})` checks whether the specified signing key is ready. |

Only Rotation binds the journal's Durable Object. Restrict who can deploy, change bindings or invoke the [Rotation Workflow](rotation.md#choose-an-operation).

## Operator controls

The [release command](deployment.md#build-a-release) takes the target and Core state separately from the settings file. The target fixes Worker names and the rate limit namespace. The file supplies the account, issuer origin, policy and Google identities.

| Environment | Worker names | Rotation Workflow | Rate limit namespace |
| --- | --- | --- | --- |
| `DEV` | `dev-verifier-api`, `dev-verifier-core`, `dev-verifier-rotation` | `dev-verifier-rotation` | `51001` |
| `PROD` | `prod-verifier-api`, `prod-verifier-core`, `prod-verifier-rotation` | `prod-verifier-rotation` | `51002` |

| Core state | Effect when you deploy Core |
| --- | --- |
| `stopped` | Sets `CORE_CONTROLS.stop` to `true` and omits `SNAPSHOT`. Issuance, admission and grant checks return `unavailable`. [Key readiness checks](../contracts/v1/04-rotation.md#readiness) still work. |
| `running` | Sets `CORE_CONTROLS.stop` to `false` and binds `SNAPSHOT` to this issuer's Rotation Worker. Rotation's independent stop still applies. |

Core and Rotation stay private. Every API release build uses the hostname from `ISSUER_ORIGIN`, even with Core stopped. Stopping Core leaves an existing hostname in place. Follow the [initialization sequence](rotation.md#initialize-an-issuer).

## Private settings file

The build accepts a regular UTF-8 settings file with or without a filename extension. It rejects symlinks and files with any permissions for the group or others.

Write one literal `NAME=value` per line. Blank lines and full-line `#` comments are allowed. Omit spaces, quotes, shell expressions and inline comments. The first `=` separates the name from the value. Never include passwords, tokens or private keys.

This example uses native federation. Set each field for your issuer. For the first stopped Core build, omit `ISSUER_GENERATION`. Before starting Core, use the value printed by [recovery](rotation.md#recover-and-resume).

```text
# Cloudflare and issuer
CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef
ISSUER_ORIGIN=https://auth.example.org
RATE_LIMIT_PER_MINUTE=60
ISSUER_GENERATION=11111111-1111-4111-8111-111111111111

# Android
ANDROID_PACKAGE_NAME=org.example.android
ANDROID_SIGNERS_SHA256=SvOrXZr1ZFI46AHwJCVB2JzzXOedo9ND-grdDtXx4aA

# Google
GOOGLE_FEDERATION_PROFILE=native
GOOGLE_KMS_KEY_RING=projects/example-project/locations/global/keyRings/verifier
GOOGLE_PROVIDER=projects/123456789012/locations/global/workloadIdentityPools/verifier/providers/cloudflare
GOOGLE_PLAY_DECODER=decoder@example-project.iam.gserviceaccount.com
```

For X.509, change the profile to `x509`, replace the provider and add all four [certificate settings](#google-access). Use each name exactly once. The build rejects missing, empty, duplicate, unexpected or incompatible settings. Use positive decimal integers without leading zeros within JavaScript's safe integer range. Each serialized `POLICY` and `GOOGLE` binding must fit in 5,000 bytes.

### Issuer and Cloudflare

| Name | Consumer and meaning |
| --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare account ID for all three Workers, exactly 32 lowercase hexadecimal digits. |
| `ISSUER_ORIGIN` | Exact [HTTPS issuer ID](../contracts/v1/README.md#issuers). The API and Rotation receive this value in `ISSUER`. Core receives it in `CORE_CONTROLS.iss` and `POLICY.iss`. Only the API uses the hostname as its public domain. |
| `RATE_LIMIT_PER_MINUTE` | All clients of an issuer share this [approximate per-minute limit at each Cloudflare location](../contracts/v1/02-issuance.md#limits). A client can receive HTTP 429 because of traffic from other clients. |
| `ISSUER_GENERATION` | Lowercase UUIDv4 pinned in `CORE_CONTROLS.generation`. Core accepts only [snapshots from this generation](../contracts/v1/04-rotation.md#trusted-state). Only stopped builds allow omission, which sets the pin to `null`. |

### Android policy

Core reads these values from its [`POLICY` binding](../contracts/v1/02-issuance.md#core-checks). The protocol version and API path are fixed in code.

| Name | Meaning |
| --- | --- |
| `ANDROID_PACKAGE_NAME` | Package name expected in the Play verdict and used for decoding. |
| `ANDROID_SIGNERS_SHA256` | One or more distinct app-signing certificate fingerprints, separated by commas. Encode each 32-byte SHA-256 digest as unpadded base64url. |

The same signer list applies to every app version. Follow the [Play policy](../contracts/v1/02-issuance.md#play-policy) when a signing key changes.

**Device Recall visibility.** The token includes the entire `deviceIntegrity` object. If you enable [Device Recall](https://developer.android.com/google/play/integrity/device-recall), its values and write dates can be visible to the app and services receiving the token. Apps in the same Play developer account share the three flags per device. Review what those flags disclose before enabling this feature.

### Google access

[Enable the Play Integrity API](https://developer.android.com/google/play/integrity/setup) in the Google Cloud project that contains the `GOOGLE_PLAY_DECODER` service account. Check Android policy and Play decoding separately. The [key readiness check](../contracts/v1/04-rotation.md#readiness) tests only the issuer and KMS signing path.

For a new issuer, [create an empty Cloud KMS key ring](https://docs.cloud.google.com/kms/docs/create-key-ring) exclusively for its signing keys. Keep a trusted ring across recoveries. [Replace a lost or compromised ring](rotation.md#recover-and-resume) while stopped.

Configure Core and Rotation with the same ring and workload identity provider. Grant [separate permissions](#grant-access-by-role) to each Worker.

Only Rotation creates keys in this ring. For each [issuer key ID](../contracts/v1/04-rotation.md), it creates an `ASYMMETRIC_SIGN` key with a single `SOFTWARE` version using [`PQ_SIGN_ML_DSA_44`](https://docs.cloud.google.com/kms/docs/algorithms#pqc_signing_algorithms). Never add keys or versions manually.

| Name | Meaning |
| --- | --- |
| `GOOGLE_FEDERATION_PROFILE` | Select `native` or `x509` for both Workers. |
| `GOOGLE_KMS_KEY_RING` | Full key ring resource name ending in `/keyRings/<ring>`. Both Workers receive it in `GOOGLE.keyRing`. |
| `GOOGLE_PROVIDER` | Provider resource name for both Workers. Its type must match the federation profile. |
| `GOOGLE_PLAY_DECODER` | Service account that only Core impersonates to decode Play evidence. |

For `native`, omit all certificate fields. For `x509`, supply all four fields below. Use distinct mutual TLS certificate IDs and distinct leaf certificates. Each chain contains one to five base64-encoded DER certificates separated by commas, leaf first. The short examples show the encoding only and contain no usable certificates.

| Name | Example | Meaning |
| --- | --- | --- |
| `CORE_CERTIFICATE_ID` | `core-01` | Core's certificate ID in Cloudflare's mutual TLS store. |
| `CORE_CERTIFICATE_CHAIN` | `AQID,BAU=` | Core's public certificate chain. |
| `ROTATION_CERTIFICATE_ID` | `rotation-01` | Rotation's certificate ID in the same store. |
| `ROTATION_CERTIFICATE_CHAIN` | `BwgJ,BAU=` | Rotation's public certificate chain. |

## Google permissions

The public API has no Google access. [Core](../workers/core/google.ts) and [Rotation](../workers/rotation/google.ts) obtain separate short-lived credentials through their [Google bindings](../workers/google-bindings.ts). Map them to distinct subjects and grant access to each exact subject, never the whole pool.

For each issuer and federation profile, use a dedicated workload identity pool with [exactly one provider](https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation). Check the provider list before switching profiles. Switch only by controlled redeployment. Preserve issuer, protocol, signing cutoff, stops and pinned generation. Never use service account keys, fall back at runtime or replay requests through another profile.

### Choose a federation profile

1. **[Native federation](https://developers.cloudflare.com/workers/configuration/federated-credentials/google-cloud/).** Pin the account's `/federated` issuer and the provider audience. Require `assertion.execution == 'deployed'` and bind each Worker's permissions to its exact [subject](https://developers.cloudflare.com/workers/configuration/federated-credentials/oidc-identity/) (`worker:<WORKER_ID>`). The federation issuer and audience are distinct from the Verifier issuer ID. If you recreate a Worker, you must create a new IAM grant. Keep short-lived tokens outside Worker code.
2. **[X.509 federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-x509-certificates).** For each issuer, give each Worker its own expiring client certificate, private key and certificate identity. Trust a dedicated offline certificate authority (CA). Bind each certificate only to its Worker through [outbound mutual TLS](https://developers.cloudflare.com/workers/runtime-apis/bindings/mtls/). Grant IAM permissions to that certificate's exact identity. Each Worker sends its matching certificate chain, leaf first, to Google's mutual TLS Security Token Service. Each Worker keeps short-lived tokens only in its own memory.

### Grant access by role

Grant KMS access on the dedicated key ring. [All keys in the ring inherit those grants](https://docs.cloud.google.com/kms/docs/iam). The Workflow uses the Rotation Worker's identity. The Durable Object stores state and makes no Google calls.

| Principal | Access |
| --- | --- |
| Core as Play decoder | Only during issuance, Core impersonates the decoder account in the project used to prepare Play Integrity Standard. Grant Core `roles/iam.workloadIdentityUser` only on that account. Pin the Play Integrity host, package and `decodeIntegrityToken` method. Only the impersonated token uses the `playintegrity` scope. |
| Core as KMS signer | Grant only `cloudkms.cryptoKeyVersions.useToSign`. Core signs Verification Tokens within their windows and fixed readiness messages. |
| Rotation | Grant only `cloudkms.cryptoKeys.{create,get}` and `cloudkms.cryptoKeyVersions.{get,viewPublicKey,update}`. The `update` permission allows [both enabling and disabling versions](https://docs.cloud.google.com/kms/docs/enable-disable). Rotation uses it only to disable them. |

Both Workers access KMS directly with the `cloudkms` scope. With native federation, Core uses separate bindings for KMS and decoder impersonation. With X.509, Core obtains a separate token scoped to `iam` for impersonation.

### Replace credentials or revoke access

For X.509 federation, keep the CA key offline. Store each Worker's client certificate and private key in the mutual TLS store for the Verification Token issuer. Before the certificate expires, update that Worker's certificate, matching private key, binding, chain and any leaf pin together. If there is no pin, give the replacement a new identity and remove the old identity's grants.

If access is compromised, operators revoke the affected trust and grants and remove the affected federation binding. They also disable the decoder account if necessary. Google tokens may remain usable until expiry. Handle [issuer recovery](rotation.md#stop-and-recovery) separately.
