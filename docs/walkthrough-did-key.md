---
title: "did:key identity"
parent: Walkthroughs
nav_order: 4
redirect_from:
  - /walkthrough-ssi-did-key.html
---

# Walkthrough: a self-signed `did:key` LWS identity

> A `did:key` identity is verified by the **self-signed CID** suite, at `…/lws-ssi-cid/verify`, which
> resolves the `did:key` to its DID document and checks the credential against it. That suite
> **requires a `kid`**, naming the verification method (`<did>#<multibase>`).

A `did:key` is the most self-contained identity there is: the subject is a `did:key` identifier that
**embeds the public key**, so a verifier derives the key straight from the identifier — there is nothing
to host and nothing to fetch. Keycloak's only role is to verify.

## The cast

| Party | Role |
|-------|------|
| **The agent** | Holds a private key and a `did:key` identifier derived from its public key; signs its own JWTs. |
| **Keycloak + `lws-authn`** | A verifier. It hosts nothing and needs no realm/user setup for a `did:key`. |
| **An LWS server** | The verifier — decodes the key from the credential's `sub` `did:key` and validates the signature. |

**The idea:** a `did:key` is `did:key:z<multibase-base58btc(<multicodec><public-key>)>`. The key type
and the key bytes are inside the identifier, so trust needs no third party — `sub == iss ==
client_id ==` the `did:key`, and the verifier reconstructs the public key from it.

---

## Prerequisites

- Keycloak **26.8.2** or a later 26.8 release, with the `lws-authn` provider deployed — see [Build and deploy](build.md).
- `curl`, `jq`, and `node` (Node is used to mint the key/JWT; base58btc is impractical in pure shell).
- For a quick local run: `docker compose up --build --wait` in a checkout — see
  [Run with Docker](build.md#run-with-docker) — which serves `http://localhost:8080` with admin/admin.
  The script needs no realm of its own; it uses `master`, and calls `/verify` as the `admin` user,
  whom it first grants the realm role `lws-verifier` that a caller needs.

---

## Fast path — one script

Run [`scripts/did-key-demo.sh`](https://github.com/ebremer/lws-authn/blob/master/scripts/did-key-demo.sh)
from a checkout of the repository:

```bash
bash scripts/did-key-demo.sh            # P-256 (zDn…, ES256)
KEYTYPE=ed25519 bash scripts/did-key-demo.sh   # Ed25519 (z6Mk…, EdDSA)
```

It mints a keypair, derives the `did:key`, self-signs a JWT with `kid` set to the verification method
id, and posts it to `/realms/master/lws-ssi-cid/verify`, ending in `valid: true`. No realm, user, or
hosting is involved — the key travels inside the identifier.

---

## How a `did:key` is built (manual reference)

Supported key types: **Ed25519** (`did:key:z6Mk…`, alg `EdDSA`) and **P-256** (`did:key:zDn…`, alg
`ES256`). To construct one:

1. Take the raw public key — Ed25519: the 32-byte key; P-256: the 33-byte SEC1 **compressed** point
   (`0x02`/`0x03` ‖ X).
2. Prepend the multicodec varint prefix — Ed25519: `0xed 0x01`; P-256: `0x80 0x24` (i.e. `0x1200`).
3. base58btc-encode the result and prepend the multibase prefix `z`.
4. `did:key:` + that string.

The agent self-signs a JWT with all of `sub`, `iss`, `client_id` set to this `did:key`, and `kid` set
to the verification method the did:key's DID document lists — the DID, `#`, and the same multibase
string:

```
header  = {"alg":"ES256","typ":"JWT","kid":"<did:key>#z<…>"}   # or "alg":"EdDSA" for Ed25519
payload = {"sub":"<did:key>","iss":"<did:key>","client_id":"<did:key>",
           "aud":["https://as.example"],"iat":<now>,"exp":<now+300>}
```

That document is what the did:key Method expands the identifier into, and what the self-signed CID
suite validates against — one `Multikey` method, referenced from `authentication`:

```json
{ "id": "did:key:zDnae…",
  "verificationMethod": [{ "id": "did:key:zDnae…#zDnae…", "type": "Multikey",
                           "controller": "did:key:zDnae…", "publicKeyMultibase": "zDnae…" }],
  "authentication": ["did:key:zDnae…#zDnae…"] }
```

## Verify

```bash
curl -s -X POST "$KC/realms/$REALM/lws-ssi-cid/verify" \
  -H "Authorization: Bearer $CALLER_ACCESS_TOKEN" \
  --data-urlencode "credential=$JWT" --data-urlencode "audience=https://as.example" | jq
```

> `Authorization` identifies **you**, the caller: the `…/verify` endpoints are authenticated by
> default, and the caller must hold the realm role `lws-verifier`. The credential being checked always
> travels in the request body. See
> [Securing the verify endpoints](configuration.md#securing-the-verify-endpoints).

```json
{
  "valid": true,
  "subject": "did:key:zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv",
  "checks": {
    "signingAlgorithmNotNone": true,
    "selfIssued": true,
    "keyIdPresent": true,
    "subjectDereferenced": true,
    "verificationMethodFound": true,
    "algorithmMatchesKey": true,
    "signatureValid": true,
    "notExpired": true,
    "issuedAtPresent": true,
    "issuedAtConsistent": true,
    "audiencePresent": true,
    "audienceMatched": true
  }
}
```

The verifier expands the `did:key` into its DID document, selects the method the `kid` names, confirms
the JWT `alg` matches the key type, validates the signature, and checks expiry and audience.

## Present it to an LWS server

Exchange the JWT at the storage's authorization server for an access token, as step 7 of the
[self-signed CID walkthrough](walkthrough-ssi-cid.md) does, with `subject_token_type`
`urn:ietf:params:oauth:token-type:jwt`, and present the access token to the storage. The authorization
server must be the `https://as.example` the JWT's `aud` names.

Because the key is carried in the identifier, **any** authorization server that accepts `did:key`
subjects can verify the credential with no prior relationship and no lookups. One that does can say
so by listing `"did:key"` in its metadata's `subject_identifier_types_supported`.

---

## Notes

- **Supported key types:** Ed25519 (`z6Mk…`, EdDSA), P-256 (`zDn…`, ES256), P-384 (ES384) and P-521
  (ES512). secp256k1 and RSA are rejected with a clear error — the JDK cannot do secp256k1 without
  BouncyCastle, and this codec stays pure JDK so it works under default and FIPS Keycloak.
- **The encoding must be canonical.** A decoded key is re-encoded and must reproduce the identifier
  byte for byte, so one key can never have two `did:key` spellings.
- **No hosting, no rotation endpoint.** A new key means a new `did:key` (a new identifier). There is
  nothing to publish or update.
- **Audience / token type.** The credential carries token type `urn:ietf:params:oauth:token-type:jwt`
  when exchanged, and the result reports it. The verifier requires `aud` and `iat`, and requires
  `audience=<authorization server>` — or a configured `audience` — so that `aud` is checked against the
  server doing the checking: "the `aud` claim MUST include the target authorization server".
