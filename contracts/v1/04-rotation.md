# Issuer key state and rotation

Each [issuer](README.md#issuers) assigns [key IDs](01-verification-token.md#claims-and-checks) of the form `E.N`. Initialization and each fresh recovery start a new random UUIDv4 generation `E` at version 1. Routine rotation keeps the generation and increases `N`. Gaps are valid. Compare versions numerically within one generation. Never reuse a key ID.

**On this page**

- [Readiness](#readiness)
- [Snapshot](#snapshot)
- [Trusted state](#trusted-state)
- [Handover](#handover)
- [Stop and recovery](#stop-and-recovery)

## Readiness

Before publishing a key, the issuer must prove that it can sign with that key and verify the signature against the proposed public key. This check works while stopped and grants no access.

## Snapshot

Each publication atomically replaces the issuer's complete set of trusted public keys, signing windows and remote stop state. Each key has a nonempty window `[start, end)` in Unix seconds lasting at most 90 days. Windows cannot overlap. If no window is open, issuance is unavailable.

## Trusted state

1. Core checks its local stop before reading a snapshot. Either stop, an incomplete or invalid snapshot, or a mismatch with the configured issuer or pinned generation makes issuance, admission and grant status `unavailable`.
2. Trust lasts strictly less than 60 seconds from the **start** of a successful read. A failed read never extends trust. Core rejects a lower publication sequence or different contents at the same sequence within one cache. A cold cache cannot detect rollback within the pinned generation.
3. Core uses only keys from the trusted snapshot. A token or grant from another generation is `revoked`. A key ID never forces a refresh. See [admission](03-admission.md#core-checks) and [grant status](03-admission.md#check-a-grant) for missing versions.

## Handover

Publish both windows at least 120 seconds before a routine or early switch. Never extend the previous window. [Issuance](02-issuance.md#core-checks) pins one signing key per attempt. A retired key can still verify unexpired tokens issued within its window. Routine rotation and token expiry preserve existing grants.

## Stop and recovery

A stop defers new decisions. Caching, in-flight requests and deployment propagation prevent a global enforcement deadline. Recovery preserves the issuer and revokes earlier generations' tokens and grants. Operations already in progress continue.

See the [rotation guide](../../docs/rotation.md) for key management, scheduling and recovery.
