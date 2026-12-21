---
title: OpenID Connect
parent: Walkthroughs
nav_order: 1
---

# Walkthrough: create an LWS identity with Keycloak and use it with an LWS server

This guide takes you from a freshly deployed `lws-authn` provider to a working **LWS identity** — a
dereferenceable CID URL, issued credentials, and a validation you can reproduce — and explains how an
LWS (Linked Web Storage) server consumes it.

## The cast

| Party | Role |
|-------|------|
| **You** (a user) | Need a **CID URL** — a dereferenceable identity URL. |
| **Keycloak + `lws-authn`** | Your **OpenID Provider** (`iss`). Issues the ID Token *and* hosts the document your CID URL resolves to. |
| **A client app** | What you log into; it gets the ID Token from Keycloak over normal OIDC. |
| **An LWS server** | The resource server (an LWS storage), and the authorization server that issues access tokens for it, which may be the same server. The authorization server is the *verifier* — it runs the same algorithm as the provider's `/verify` endpoint. |

**The idea that makes it work:** you never register Keycloak with the LWS server. The server
establishes trust *dynamically* — it dereferences your `sub` (CID URL), sees that your own document
names this Keycloak as its `OpenIdProvider`, and only then trusts tokens from that issuer. Your
identity is self-describing.

> If you point the mapper at a **CID URL user attribute**, that attribute becomes the credential's
> subject — so it must not be user-writable. Keep the realm's unmanaged attribute policy at
> `ADMIN_EDIT`, or declare the attribute in the user profile with admin-only write permission.
> A user who can set their own `sub` can claim any CID URL.

---

## Prerequisites

- Keycloak **26.8.2** or a later 26.8 release, with the `lws-authn` provider deployed — see [Build and deploy](build.md) (build
  → copy `target/lws-authn-<version>.jar` to `providers/` → `kc.sh build` → `kc.sh start`).
- `curl` and `jq`.
- For a quick local run: `docker compose up --build --wait` in a checkout — see
  [Run with Docker](build.md#run-with-docker) — which serves `http://localhost:8080` with admin/admin
  and the `lws-demo` realm already imported. Or `bin/kc.sh start-dev` (bootstrap admin `admin` /
  `admin`), reachable at `http://localhost:8080`.

---

## Fast path — one script

With the provider deployed and Keycloak running locally, run
[`scripts/lws-demo.sh`](https://github.com/ebremer/lws-authn/blob/master/scripts/lws-demo.sh) from a
checkout of the repository:

```bash
bash scripts/lws-demo.sh
```

It provisions a realm (`lws-demo`), a client (`lws-app`), the **LWS CID URL Subject** mapper and a user
(`alice`, or `DEMO_USER`), then obtains an ID Token, dereferences the resulting CID URL, and runs the credential through
`/verify`. Override anything via env vars, e.g. `KC_URL=https://kc.example ADMIN_PASS=… PASSWORD=… bash
scripts/lws-demo.sh` — against anything but `localhost`, `PASSWORD` is required, since the default
(`alice`) would be a public password on that server.

A successful run ends with `valid: true` and prints the CID URL — that's your LWS identity.

The rest of this document is the same thing done by hand.

---

## Manual path

### 1. Set up the realm, client, mapper and user

> **Running the Docker setup?** It has already imported this realm; go on to step 2.

**Either** import the bundled realm,
[`examples/lws-demo-realm.json`](https://github.com/ebremer/lws-authn/blob/master/examples/lws-demo-realm.json):

```bash
# offline import
bin/kc.sh import --file examples/lws-demo-realm.json
# …or drop it in data/import/ and start with --import-realm, or use the Admin UI:
#   Realm selector → Create realm → Resource file = examples/lws-demo-realm.json
```

> The realm references the mapper provider id `lws-cid-sub-mapper`, so the provider must be deployed
> **before** importing.

**Or** do it in the Admin UI:

1. **Create realm** `lws-demo`.
2. **Clients → Create** `lws-app` (OpenID Connect). For this walkthrough enable *Direct access
   grants* so you can fetch tokens with a script; leave *Standard flow* on for real apps.
3. **Clients → lws-app → Client scopes → `lws-app-dedicated` → Add mapper → By configuration →
   LWS CID URL Subject.** Leave *CID URL user attribute* blank (Keycloak-hosted CID URL).
4. **Users → Create** `alice`, then **Credentials →** set password `alice` (not temporary).

### 2. Make Keycloak dereferenceable (for real deployments)

The CID URL and discovery documents must be reachable by the LWS server. Set a stable public hostname
(realm **Frontend URL**, or `KC_HOSTNAME` at startup). Locally, `http://localhost:8080` is fine. The
issuer below is assumed to be `http://localhost:8080/realms/lws-demo`.

### 3. Get an ID Token

```bash
TOKENS=$(curl -s -X POST \
  http://localhost:8080/realms/lws-demo/protocol/openid-connect/token \
  -d grant_type=password -d client_id=lws-app -d scope=openid \
  -d username=alice -d password=alice)
ID_TOKEN=$(echo "$TOKENS" | jq -r .id_token)
ACCESS_TOKEN=$(echo "$TOKENS" | jq -r .access_token)
```

The ID Token is the credential. The access token from the same login identifies *you* when you call
`/verify` in step 6, which needs a caller holding the realm role `lws-verifier` — `alice` does, in the
demo realm.

### 4. Inspect — your `sub` is a CID URL

```bash
echo "$ID_TOKEN" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq '{sub, iss, aud, azp}'
```

```json
{
  "sub": "http://localhost:8080/realms/lws-demo/lws/cid/2b8a…e1",
  "iss": "http://localhost:8080/realms/lws-demo",
  "aud": "lws-app",
  "azp": "lws-app"
}
```

That `sub` is your identity. Unlike a stock Keycloak token (whose `sub` is an opaque UUID), this one
is a URL you can fetch.

> **Why `azp` here is `lws-app` and not a URL.** The LWS OAuth Profile, §4.1, says the client identifier **SHOULD** be
> a URI. This demo keeps a bare `lws-app` because it is also a Keycloak client id, which is what you
> type into the console, pass as `client_id` in a token request, and see in every Keycloak tutorial —
> making it a URL here would teach the LWS point at the cost of obscuring the Keycloak one.
>
> It is a SHOULD, and `lws-authn` requires `azp` to be *present* rather than to be a URI, so both forms
> verify. **In production, prefer a URI** — `https://app.example.com/` is a perfectly good Keycloak
> client id, and a globally unique client identifier is what stops two deployments' clients colliding
> in a verifier's audience check. To use one, set it as the client id when you create the client; no
> other change is needed, because `client_id`, `aud` and `azp` all follow it.

### 5. Dereference the CID URL (the controlled identifier document)

```bash
SUB=$(echo "$ID_TOKEN" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq -r .sub)
curl -s -H 'Accept: text/turtle' "$SUB"
```

```turtle
<http://localhost:8080/realms/lws-demo/lws/cid/2b8a…e1#openid-provider>
        a       <https://www.w3.org/ns/lws#OpenIdProvider>;
        <https://www.w3.org/ns/did#serviceEndpoint>
                <http://localhost:8080/realms/lws-demo> .

<http://localhost:8080/realms/lws-demo/lws/cid/2b8a…e1>
        <https://www.w3.org/ns/did#service>
                <http://localhost:8080/realms/lws-demo/lws/cid/2b8a…e1#openid-provider> .
```

Ask for `application/ld+json`, `application/n-triples`, or `application/rdf+xml` to get other
syntaxes. The document says: *the OpenID Provider for this subject is this Keycloak issuer.* The
service has an identifier of its own, the CID URL with `#openid-provider`, so it is a second subject
in the Turtle rather than a nested blank node.

### 6. Verify the credential

This is exactly what an LWS authorization server does with the credential, exposed as an endpoint:

```bash
curl -s -X POST "$(echo "$ID_TOKEN" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq -r .iss)/lws/verify" \
  -H "Authorization: Bearer $ACCESS_TOKEN" --data-urlencode "credential=$ID_TOKEN" | jq
```

```json
{
  "valid": true,
  "subject": "http://localhost:8080/realms/lws-demo/lws/cid/2b8a…e1",
  "issuer": "http://localhost:8080/realms/lws-demo",
  "checks": {
    "signingAlgorithmNotNone": true,
    "subjectDereferenced": true,
    "openIdProviderServiceLocated": true,
    "issuerDiscoveryMatches": true,
    "jwksResolved": true,
    "signatureValid": true,
    "notExpired": true
  }
}
```

A `valid: true` here means the ID Token is a valid authentication credential under the OpenID Connect
suite, which is what an LWS authorization server checks before it issues an access token for it.

### 7. Present it to an LWS server

Under the [LWS OAuth Profile](https://w3c.github.io/lws-protocol/lws10-oauth/#authorization), the ID
Token does not go to the storage itself. Your client app exchanges it at the storage's authorization
server for an access token, and presents that:

```bash
# 1. An unauthenticated request is answered 401. The challenge names the realm the access token will
#    be for, and the protected resource metadata, which names the authorization server.
curl -si https://storage.example/alice/profile | grep -i '^www-authenticate'
#   WWW-Authenticate: Bearer realm="https://storage.example/alice/",
#     resource_metadata="https://storage.example/.well-known/oauth-protected-resource/alice/profile"
curl -s https://storage.example/.well-known/oauth-protected-resource/alice/profile
#   {"resource": "https://storage.example/alice/profile", "authorization_servers": ["https://as.example"]}

# 2. Exchange the ID Token (RFC 8693) at the token_endpoint that
#    https://as.example/.well-known/lws-configuration names, for the URL you asked for.
curl -s https://as.example/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode resource=https://storage.example/alice/profile \
  --data-urlencode subject_token="$ID_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:id_token

# 3. Check that the access token's aud includes the realm from step 1, then present it.
curl https://storage.example/alice/profile -H "Authorization: Bearer $LWS_ACCESS_TOKEN"
```

The authorization server does what step 6 did — dereferences `sub`, confirms the `OpenIdProvider`
service equals `iss`, runs OpenID Connect Discovery, validates the signature — and issues an access
token whose `sub` is **your CID URL**. Your storage's access rules are written against that CID URL, so
this is now *your* identity on that server. No server-side configuration of Keycloak is required.

Before step 2 the client checks that the metadata's URL has the scheme and authority of the URL it
asked for, and that its `resource` is that URL. If the token's `aud` does not include the challenge's
`realm`, the client must not present it. The `realm`, that `aud` check, and a `resource` that is the
requested URL are the profile's since 15 December 2026. A server built to earlier drafts names its
storage in a `Link` header of the 401 instead, and expects that storage's URL as `resource`. Some servers, [`lws-server`](https://github.com/ebremer/lws-server) among them, also
accept the ID Token itself as `Authorization: Bearer $ID_TOKEN`. Core lets a server offer further
mechanisms like this one; a server that implements only the profile does not.

---

## Bring your own CID URL (instead of a Keycloak-hosted one)

If you already own a CID URL (e.g. on your own storage), point `sub` at it:

1. Set a user attribute — say `lws_cid` — to your CID URL (Users → alice → Attributes), or run
   the script with `CID_ATTRIBUTE=lws_cid` after setting the attribute. Give the URL no `#fragment`.
   CID 1.0 §2.1.1 requires a document's `id` to be the URL it is fetched from, and a client never
   sends the fragment, so a WebID-style `…/profile#me` fetches `…/profile`.
2. In the **LWS CID URL Subject** mapper, set *CID URL user attribute* = `lws_cid`.
3. **Host the controlled identifier document yourself**, naming this Keycloak as your OpenID Provider.
   Keycloak only serves documents for Keycloak-hosted CID URLs. The minimum your document must contain:

   ```turtle
   <https://you.example/profile>
       <https://www.w3.org/ns/did#service> [
           a <https://www.w3.org/ns/lws#OpenIdProvider> ;
           <https://www.w3.org/ns/did#serviceEndpoint> <https://kc.example/realms/lws-demo>
       ] .
   ```

   or equivalently as JSON-LD:

   ```json
   {
     "@context": ["https://www.w3.org/ns/cid/v1"],
     "id": "https://you.example/profile",
     "service": [{
       "type": "https://www.w3.org/ns/lws#OpenIdProvider",
       "serviceEndpoint": "https://kc.example/realms/lws-demo"
     }]
   }
   ```

---

## Production checklist

- **Frontend URL / hostname** — set it so `iss`, the CID URL, and discovery are stable and publicly
  dereferenceable; otherwise tokens minted on one host won't validate when fetched from another.
- **HTTPS** — required outside localhost (`sslRequired`).
- **Audience** — the LWS OAuth Profile's §4.1 RECOMMENDS an audience restriction naming the
  authorization server the credential is exchanged at, and an authorization server may require one. To
  put it in `aud` beside the client, add a Keycloak **Audience** mapper or use Resource Indicators
  (RFC 8707).
- **A URI client identifier** — the authorization server copies the credential's client, `azp`, into
  the access token's `client_id`, which the profile requires to be a URI. The demo's bare `lws-app`
  verifies here, but an authorization server can refuse to exchange it, as `lws-server` does. Register
  the client under a URI client id (see step 4).
- **Turn off Direct Access Grants** — it's enabled here only to make the walkthrough scriptable; real
  apps use the Authorization Code flow.
- **Presentation & DPoP** — *how* the token is attached to LWS requests (plain `Bearer` vs a
  DPoP-bound presentation) is governed by the broader LWS HTTP messaging spec and the specific
  server, not by this authentication sub-spec, which does not mandate DPoP.
- **Ecosystem** — LWS is an in-progress W3C effort, and a given server may not yet implement this
  suite's CID-based discovery.
