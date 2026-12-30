![ScreenStream Verifier](docs/images/hero.svg)

# ScreenStream Verifier

Verifier turns one Google Play Integrity check into a signed token that an Android app can reuse for up to an hour. A backend can verify each new access request without calling Google again.

The token is bound to the app’s public key. For each new access request, the app signs a one-time challenge and the request details with the corresponding private key. A copied token alone is not enough.

## Starting a stream

```mermaid
sequenceDiagram
    participant App as Android app
    participant Backend as Streaming backend
    participant V as Verifier
    App->>V: Signed request with Play Integrity evidence
    V-->>App: Verification Token
    Note over App,Backend: For each new access request
    App->>Backend: Start stream with ID 42
    Backend-->>App: One-time challenge
    App->>Backend: Token, public key and signed proof
    Backend->>Backend: Consume challenge and match request
    Backend->>V: Token, public key and original proof
    V-->>Backend: Verified Play Integrity data
    Backend->>Backend: Decide whether to grant access
```

If the proof specifies stream ID 43 instead of 42, the backend rejects it before calling Verifier. If someone changes the stream ID from 43 to 42 after signing, Verifier rejects the signature.

The backend applies its own access rules and checks for revocation before each later protected action.

The [v1 contract](contracts/v1/README.md) covers issuance, proofs and test vectors.
