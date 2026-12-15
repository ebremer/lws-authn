---
title: Suites
parent: Reference
nav_order: 1
---

# Suites

How each suite is configured, and what its endpoints take. The [walkthroughs](walkthroughs.md) do the
same things step by step.

## OpenID Connect suite

### Configure

1. **Sign-in / client.** Use any OIDC client as usual. The realm's token signing key must not be
   `none` (Keycloak's default RS256 is fine).
2. **Add the LWS CID URL Subject mapper.** *Clients → your client → Client scopes →
   `<client>-dedicated` → Add mapper → By configuration → **LWS CID URL Subject***.
   - **CID URL user attribute** *(optional)* — a user attribute holding a CID URL the user already owns.
     When empty, the `sub` becomes the Keycloak-hosted URL `{issuer}/lws/cid/{userId}`. A value is
     used only if it is an absolute `http(s)` URL of at most 255 ASCII characters, names no URL of this
     realm's but the user's own hosted CID URL, and no other user of the realm holds it; otherwise the
     hosted CID URL is used and the server log says why. The attribute must not be user-editable — the
     mapper warns in the log if the user profile allows it.
   - **Add to ID token and userinfo** — default on. The ID Token is the LWS credential; userinfo's `sub`
     always matches it, as OIDC Core §5.3.2 requires.
   - **Add to access token** — default **off**. An access token is not an LWS credential, and one carrying
     the CID URL as its `sub` looks like one; the verifier refuses it by its type (`tokenIsIdToken`), but
     other verifiers may not. Turn it on only if something downstream needs the CID URL there.

### Endpoints — `/realms/{realm}/lws`

`GET …/lws/cid/{userId}` serves the CID (content-negotiated JSON-LD / Turtle / N-Triples / RDF/XML)
with the `OpenIdProvider` service; `POST …/lws/verify` runs the full validation (dereference `sub` →
locate the service → OIDC discovery → validate signature):

```bash
curl -X POST https://keycloak.example/realms/myrealm/lws/verify \
  -H "Authorization: Bearer $CALLER_ACCESS_TOKEN" \
  --data-urlencode "credential=$ID_TOKEN"
```

`Authorization` carries **your** access token; the credential being verified goes in the body. See
[Securing the verify endpoints](configuration.md#securing-the-verify-endpoints).

Two optional parameters turn on the audience half of OpenID Connect Core §3.1.3.7, which the suite
incorporates by reference:

| Param | |
|---|---|
| `client_id` | your own client identifier. When given, `aud` must list it and `azp` must equal it (steps 3–5). |
| `audience` | an additional audience the credential must be restricted to, typically the authorization server. |

> The LWS OAuth Profile, §4.1, says a client identifier **SHOULD** be a URI. `lws-authn` requires `azp` to be present
> but does not require it to be a URI, so a conventional Keycloak client id verifies. Prefer a URI in
> production — see [*Known divergences*](COMPLIANCE.md#known-divergences-and-deliberate-choices) in the
> conformance statement.

Without them the credential is still validated — signature, issuer, expiry, a required `azp`, and an
`aud` that includes it, as the suite requires since 3 December 2026 — but nothing binds it to *you*, so
a token minted for another relying party would pass. Supply them wherever the result is treated as an
authentication.

Walkthrough + runnable demo: **[OpenID Connect walkthrough](walkthrough-openid.md)** /
**[`scripts/lws-demo.sh`](https://github.com/ebremer/lws-authn/blob/master/scripts/lws-demo.sh)** (`bash scripts/lws-demo.sh`).

---

## Self-signed CID suite

Keycloak does **not** issue the credential — the agent does. Keycloak hosts the agent's public key so
verifiers can find it, and offers a verifier.

1. The agent generates a keypair, keeps the private key, and registers the **public** JWK on the user
   as the `lws_jwk` attribute. Its identifier is `{issuer}/lws-ssi-cid/cid/{userId}`.
   - Keycloak 26 drops undeclared attributes, so set the realm's unmanaged attribute policy to
     **`ADMIN_EDIT`** — *not* `ENABLED`. `ENABLED` lets the **end user** write `lws_jwk`, and a user
     who can register their own signing key can mint credentials for their own identity.
   - Only the public half is ever served: a `lws_jwk` value containing `d`, `p`, `q`, `dp`, `dq`,
     `qi`, `k` or `oth`, or a `kty` of `oct`, is refused outright and logged, never published.
2. The agent self-signs a JWT (`sub == iss == client_id ==` that identifier, header `kid` matching the
   key).

`GET …/lws-ssi-cid/cid/{userId}` serves the CID publishing the registered key(s) as `authentication`
methods; `POST …/lws-ssi-cid/verify` validates a self-issued JWT: require strict base64url and numeric
dates; reject `none` and any unsupported `crit` header; enforce `sub == iss == client_id`; require a `kid`; dereference `sub` to a document
whose `id` **is** `sub`; select, by `kid`, a `JsonWebKey` or `Multikey` method the document's
`authentication` relationship names — embedded or by reference — that the subject **controls** and
that is neither revoked nor expired; pin the `alg` to that key; validate the signature; require `iat`
and `exp`; and check the audience.

`audience=<authorization server>` is **required** — or the deployment's `audience` setting. The suite
says "the `aud` claim MUST include the target authorization server", and that only means something if
the verifier knows which one it is; a request without one is a `400`, before anything is fetched.

`single_use=true` holds the credential to one use, for a caller that treats one verification as one use
(a single-use exchange, say): it must carry a `jti`, and once verified this way it is refused
(`notReplayed: false`) whenever it is asked about again with `single_use=true`, until its `exp` plus the
clock skew has passed. The record is Keycloak's single-use object store, shared across a cluster. A
credential still valid for more than a day cannot be held to one use and is refused when that is asked.
Leave it off otherwise: under the LWS OAuth Profile a client may exchange the same credential once for
each realm it needs an access token for, and a storage server that accepts credentials directly sees
the same one on every request it carries.

The document a verifier dereferences must therefore be CID-conformant: an `id` equal to the subject,
and the key listed under `authentication` (CID 1.0 §2.3 — a key defined under `verificationMethod`
but named only by, say, `assertionMethod` cannot authenticate), with an `id` in that document, a
`type` of `JsonWebKey` or `Multikey`, and a `controller` equal to the subject. The documents this
provider serves already are.

### DID subjects

The suite "is designed to work with subject identifiers that use HTTPS URIs as well as DID URIs": a
DID document extends a controlled identifier document, so the same validation applies once the DID is
resolved. Two methods are resolved; any other is refused by name.

| Method | Resolution | Example `kid` |
|---|---|---|
| `did:key` | expanded locally into the did:key Method's document — one `Multikey` method, referenced from `authentication`. No network. Must be canonically encoded; Ed25519, P-256, P-384 or P-521. | `did:key:zDnae…#zDnae…` |
| `did:web` | `did:web:example.com` → `https://example.com/.well-known/did.json`; `did:web:example.com:u:bob` → `https://example.com/u/bob/did.json`; a port as `%3A`. Fetched through the same SSRF-guarded client as an HTTPS subject; a fully qualified domain name only — never an IP address, nor a single label such as `localhost` — and no path segment that is `.` or `..` or holds an encoded slash; the document's `id` must be the DID. | `did:web:example.com#key-1` |

A `kid` may name the method by its full identifier, as above, or by its fragment (`key-1` or
`#key-1`), or by its JWK's own `kid` — in that order, so a method's own id wins. This suite requires one; for a `did:key` it is
`"kid": "<did>#<multibase>"`.

Walkthrough + runnable demo: **[Self-signed CID walkthrough](walkthrough-ssi-cid.md)** /
**[`scripts/ssi-cid-demo.sh`](https://github.com/ebremer/lws-authn/blob/master/scripts/ssi-cid-demo.sh)**;
for a `did:key` subject, **[`did:key` identity walkthrough](walkthrough-did-key.md)** /
**[`scripts/did-key-demo.sh`](https://github.com/ebremer/lws-authn/blob/master/scripts/did-key-demo.sh)**.

---

## SAML 2.0 suite

The credential is a signed SAML 2.0 `<Response>`; the subject is the `<NameID>`. Trust is **out of
band**: the verifier validates the assertion's XML signature against a certificate established ahead of
time — no CID and no discovery, so this suite uses neither Jena nor a CID endpoint.

Keycloak is a full SAML 2.0 IdP; to issue LWS SAML credentials, set up a SAML client and arrange for
the `<NameID>` to carry the user's CID URL. The `<NameID>` must be a URI — an LWS subject "MUST be a URI"
— so Keycloak's default username or email NameID is refused (`subjectIsUri`), and the `<Issuer>` must be
the IdP's entity URI (`issuerWellFormed`). The realm's SAML signing certificate is published at
`…/realms/{realm}/protocol/saml/descriptor`.

`POST …/lws-saml/verify` — validates a signed SAML Response. The trusted IdP certificate comes from
one of two places, and the result says which (`trustSource`) and gives the certificate's SHA-256
fingerprint (`certificateSha256`):

- **the realm's SAML identity providers** — send no `certificate`. Configure the IdP under *Identity
  providers → SAML v2.0* with its entity ID and signing certificate; the verifier trusts the
  certificates of the enabled SAML identity providers whose IdP entity ID is the assertion's `<Issuer>`,
  so one IdP's key cannot vouch for another's assertion. Several certificates are tried in turn, for
  key rotation.
- **a certificate in the request** — `certificate`, the caller's own trust decision, which binds it to
  no issuer unless `issuer` is also sent. The `request-certificates=false` setting turns this off.

| Param | |
|---|---|
| `credential` | the SAML Response (raw XML or base64-encoded XML) |
| `certificate` | optional: the trusted IdP signing certificate, PEM-encoded. Without it, the realm's SAML identity providers are the trust |
| `audience` | optional audience every `<AudienceRestriction>` must name |
| `issuer` | optional `<Issuer>` the assertion must name |
| `recipient` | optional bearer `Recipient` — the LWS client identifier — the assertion must name |
| `allowExpiredCertificate` | `true` to accept an IdP certificate outside its own validity period. Off by default — an expired certificate is not a trust anchor. Only for offline analysis of an old credential. |

```bash
curl -X POST https://keycloak.example/realms/myrealm/lws-saml/verify \
  -H "Authorization: Bearer $CALLER_ACCESS_TOKEN" \
  --data-urlencode "credential=$SAML_RESPONSE" \
  --data-urlencode "audience=https://app.example/SAML" \
  --data-urlencode "recipient=https://app.example/SAML"
```

The verifier additionally requires the Response's `<samlp:StatusCode>` to be
`…:status:Success`, exactly one bearer `<SubjectConfirmation>` whose `<SubjectConfirmationData>`
carries a `Recipient` (the LWS client identifier) and an unexpired `NotOnOrAfter`, and a signing
certificate that is inside its own validity period and holds an RSA-2048 or P-256 key at least. Every
signature present must follow SAML Core §5.4 — a single reference to the signed element, no transform
but enveloped-signature and exclusive canonicalization, SHA-2 — and the credential must hold exactly
one assertion, with no other anywhere in it; encrypted assertions and identifiers are not supported.
Every `<AudienceRestriction>` must name the `audience`, and with no `audience` there must still be one; a `<Conditions>` holding anything the verifier does not understand is refused, as SAML
Core §2.5.1.1 requires; a `<OneTimeUse>` assertion is reported as `oneTimeUse: true`.

Guide: **[SAML 2.0 walkthrough](walkthrough-saml.md)** (there is no shell demo — producing a
signed SAML Response requires a SAML login flow).
