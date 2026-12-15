---
title: Conformance
parent: Reference
nav_order: 5
---

# Conformance: `lws-authn`

**What this document is:** the conformance statement for `lws-authn` — which normative requirements
each suite enforces, which are deferred to the relying party, and what is supported. It is written for
someone integrating against this provider, who needs to know what a `"valid": true` actually asserts.

**Last reviewed:** 15 December 2026, against the specifications of 15 December 2026
(`w3c/lws-protocol` at `c7e94f0`: core's Working Draft of 15 December, the OpenID Connect suite's of 3
December, the self-signed CID and SAML suites' of 16 November, and the editor's draft of the **LWS
OAuth Profile**) and the code in this tree. **No authentication requirement changed.** The suites and
the profile's *Authentication* section are byte for byte those of 3 December. The profile's
*Authorization* section no longer depends on core (w3c/lws-protocol#325). It defines "agent" itself,
and its conformance classes are a client, an authorization server and a *resource server*, where the
last was a storage server. A resource server's 401 challenge carries a `realm` that is an absolute URI,
and an access token's `aud` must include it. A client asks for a token for the URL it requested, not
for the storage a `Link` header named. All of that is authorization-server, resource-server and client
business, not this provider's (divergence 9). But the walkthroughs ended by presenting a credential
straight to a storage, and they now describe the exchange the profile requires (**R-57**). Core's new
*Metadata* section (#323) and the ODRL access profile (#324) concern storage servers.

Between the review of 6 October 2026 (against `ef02548`) and this one, one authentication requirement
changed. Earlier reviews: 7 December (against `c301ba4`): in the OpenID Connect suite "The `aud`
claim MUST include the client identifier", where it said SHOULD (w3c/lws-protocol#315), and the
verifier requires it whatever the caller asks (`audienceContainsAuthorizedParty`, **R-56**); in the
OAuth Profile an authorization server MUST support the `https` subject identifier type, spelled
`"https"` (#312); and core's *Access Requests and Grants* section left it for two new editor's drafts,
*LWS Access Requests and Grants* and the *LWS ODRL Access Profile* (#310). 1 December (against `81768d3`):
w3c/lws-protocol#299 moved core's *Authentication* section, word for word, and its *Authorization*
section into the LWS OAuth Profile, which core now requires servers and clients to conform to: the
credential data model this document cites as §4 is the profile's §4 (§4.1 data model, §4.2 validation,
§4.3 type identifiers), numbered as it was in core, and the suites take "authentication credential" and
"authentication suite" from the profile, "agent" still from core; core's other changes then were
storage business: `application/cid` for a storage description (#306), `application/ld+json` in the
LWS profile for a container (#307), and a data resource's media type and size per representation
(#277). 9 November (`db64f56`: core and the SAML suite republished, an example's closing tag, #298, and
core's create status codes, #263; since then each suite's own examples are tests, see *Verification*),
20 October (`9a08ff6`: the suites of 15 October, core's RFC 9728 protected resource metadata,
w3c/lws-protocol#256, and its storage changes #253 and #237), 6 October (`ef02548`; its findings are
the R-items of `TODO.md`), 30 September (`9b03b32`), 22 September (`3ddc642`) and 3 September 2026.

Item ids like **P0-3** refer to [`TODO.md`](https://github.com/ebremer/lws-authn/blob/master/TODO.md), which carries the reasoning and the history.
Where this document says a check exists, it names the field that appears in the `checks` object of the
verify response, so a claim here can be tested against a real response.

---

## Specification status

These are **W3C Working Drafts**, not Recommendations. Conformance here means "matches the published
normative requirements", not a Rec-level conformance certificate — the text can still change.

| Document | Latest published version, 15 December 2026 | Editor's draft, as reviewed |
|---|---|---|
| Linked Web Storage Protocol 1.0 (core) | W3C Working Draft **15 December 2026** | same text — since #299 its *Authentication and Authorization* section only requires an LWS server and client to conform to the LWS OAuth Profile, the server since #325 as a *resource server*, and lets a server support further authorization mechanisms; its media types and representations changed (#306, #307, #277), since #310 its *Access Requests and Grants* are documents of their own, and since #323 its *Metadata* is a section of its own (linksets, auxiliary description resources, the `ExposedMetadata` capability), all of which concern storage servers |
| Linked Web Storage OAuth Profile 1.0 | not published (editor's draft only) | `c7e94f0`, 15 December 2026 — core's *Authentication* section, unchanged since 21 September (§4.1 credential data model, §4.2 validation, §4.3 type identifiers), and its *Authorization* section. Since #325 that section depends on core only informatively: "agent" is its own term, a *resource server* is the class an LWS server conforms to, and a resource server's 401 challenge carries a `realm` URI that the access token's `aud` must include, with the token request's `resource` the requested URL. Its authorization server metadata `subject_identifier_types_supported` (since #312 an authorization server MUST support `https`, and a listed value MUST include `"https"`), RFC 9728 protected resource metadata and that challenge do not apply here (see *Known divergences*) |
| LWS Access Requests and Grants 1.0; LWS ODRL Access Profile 1.0 | not published (editor's drafts only) | `c7e94f0`, 15 December 2026 — core's former *Access Requests and Grants* section (#310); since #324 the access profile is itself an ODRL profile, with a JSON-LD context of its own; storage-server business, nothing here |
| LWS 1.0 Authn Suite: Self-signed Identity (Controlled Identifiers) | W3C Working Draft **16 November 2026** | same text — **"designed to work with subject identifiers that use HTTPS URIs as well as DID URIs"**; worded more carefully since 21 September, and since 16 November its terms come from the OAuth profile; no requirement changed |
| LWS 1.0 Authn Suite: OpenID Connect | W3C Working Draft **3 December 2026** | same text — OpenID Connect's capitalisation and wording since 3 August, terms from the OAuth profile since 16 November, and since 3 December **"The `aud` claim MUST include the client identifier"** (it was SHOULD; #315), enforced here (`audienceContainsAuthorizedParty`, R-56) |
| LWS 1.0 Authn Suite: SAML 2.0 | W3C Working Draft **16 November 2026** | same text — SAML's own terms since 3 August (`saml:NameID`, `saml:Issuer` and `saml:Audience` are elements, `Recipient` an attribute), since 9 November a well-formed example (its `</ds:Signature>`, #298), and terms from the OAuth profile since 16 November; no requirement changed |
| LWS 1.0 Authn Suite: Self-signed Identity using did:key | W3C Working Draft 3 August 2026; published as a **Discontinued Draft on 29 September 2026** | discontinued 18 September 2026 in favour of the self-signed CID suite, which verifies `did:key` subjects |
| Linked Web Storage Vocabulary | W3C Group Note Draft, **14 July 2026** | 15 December 2026 (adds `lws:StorageResource`, `lws:AccessRequest`, `lws:MoveResource` with `appliesTo` and `preservesIdentifier`, `as:Move`, `lws:Representation` with `lws:representations`, and since #323 `lws:ExposedMetadata` with `lws:properties`; since #324 the access-policy terms are the ODRL profile's; `lws:OpenIdProvider`, the one term used here, is unchanged) |
| Controlled Identifiers (CID) 1.0 | **W3C Recommendation, 15 May 2025** | — |
| Decentralized Identifiers (DIDs) 1.1 | W3C Candidate Recommendation Snapshot, 5 March 2026 | cited by the self-signed CID suite for DID documents |
| The did:key Method | W3C CCG Draft Community Group Report, v0.9 | how a `did:key` expands to its DID document |
| did:web Method Specification | W3C CCG Draft Community Group Report | how a `did:web` maps to the URL of its DID document |

Also incorporated by reference and enforced here: OpenID Connect Core 1.0 §3.1.3.7, RFC 7515 (JWS),
RFC 7517 (JWK), RFC 8725 (JWT BCP), RFC 9110 (HTTP semantics), SAML 2.0 Core.

## Scope

`lws-authn` is the **identity and credential** side of LWS: an OpenID Provider, a host for controlled
identifier documents, and a verifier for each suite. It is **not** an LWS storage server — core CRUD,
notifications, search and access grants live in `lws-server`.

| Suite | Keycloak's role | Credential | How the verifier gets the key | Endpoint prefix | Token type |
|---|---|---|---|---|---|
| OpenID Connect | OP + CID host + verifier | ID Token (JWT), `sub` = CID URL | OIDC Discovery on `iss`, found via the CID service | `/realms/{realm}/lws` | `…token-type:id_token` |
| Self-signed CID | CID host + verifier | self-issued JWT, `sub`==`iss`==`client_id`: an HTTPS URI, `did:key` or `did:web` | the `authentication` method `kid` names in the subject's CID or DID document (`JsonWebKey` or `Multikey`) | `/realms/{realm}/lws-ssi-cid` | `…token-type:jwt` |
| SAML 2.0 | verifier | signed SAML 2.0 Response | out of band: the realm's SAML identity provider whose entity ID is the `<Issuer>`, or a certificate the caller supplies | `/realms/{realm}/lws-saml` | `…token-type:saml2` |

SPI surface: three `RealmResourceProviderFactory` ids (`lws`, `lws-ssi-cid`, `lws-saml`) plus the OIDC
`ProtocolMapper` `lws-cid-sub-mapper`.

---

## OAuth profile §4: what every credential must carry

The LWS OAuth Profile's §4.1 (core's §4.1 until core's Working Draft of 23 November 2026) requires
*subject* (URI), *issuer* (URI) and *client* on every credential, RECOMMENDS an
audience restriction naming the authorization server, §4.2 requires a signature, and §4.3 requires each
suite to be associated with a token type URI.

| Requirement | OpenID | SSI CID | SAML |
|---|---|---|---|
| subject REQUIRED, a URI | `subjectPresent` | `selfIssued` | `NameID` from the covered assertion, an absolute URI (`subjectIsUri`) |
| issuer REQUIRED, a URI | `issuerPresent` + `issuerWellFormed` | `selfIssued` | `issuerPresent` + `issuerWellFormed` |
| client REQUIRED | `clientPresent` (`azp`) | `selfIssued` (`client_id`) | `recipientPresent`; `recipientMatched` when one is given |
| audience restriction | `audiencePresent` and `audienceContainsAuthorizedParty` always; `audienceMatched` when one is given | `audiencePresent` + `audienceMatched`, both always | `audiencePresent` + `audienceMatched` |
| signed (§4.2) | `signatureValid` | `signatureValid` | `signatureValid` |
| token type URI (§4.3) | reported as `tokenType` on every result | | |

Every result also reports the LWS `client` and the suite's `tokenType`, ready for an RFC 8693 exchange,
and fails closed when the client identifier is absent.

> **Note on `client`:** the OAuth profile's §4.1 says the client identifier **SHOULD** be a URI. This provider requires
> the claim but does not require it to be a URI, because SHOULD is not MUST and Keycloak client ids are
> conventionally bare strings. See *Known divergences* below.

---

## OpenID Connect suite

**Enforced.** The token is a JWS in strict compact serialization — three base64url segments with no
padding, whitespace or other characters (`compactSerializationWellFormed`; RFC 7515 §5.2), so every
decoder reads the same header — and `exp`, `nbf` and `iat` are JSON numbers
(`numericDatesWellFormed`; RFC 7519 §2). `alg` is never `none`; no unsupported `crit`, and a header that
does not decode counts as one; `typ`, when present, names a JWT — not
`at+jwt`, an access token's type; the payload's `typ`, when present, says it is an ID Token
(`tokenIsIdToken`: Keycloak's access tokens say `Bearer`, and their header is `JWT` like an ID Token's);
`sub` and `iss` present; `iss` an https URL with no query or fragment, as OpenID Connect Core §2 defines
an Issuer Identifier (`issuerWellFormed`); `azp` present (`clientPresent`). `sub` is dereferenced over the guarded HTTP
stack and the document must have an `id` equal to `sub` (`subjectDereferenced`, `subjectIdMatches`):
up to three redirects are followed — a CID URL answering `303 See Other`, http going to https — each
vetted as a new request, and the document must still describe the original `sub`;
for a JSON document, the `id` of its **topmost map**, read from the JSON before any RDF processing (CID
1.0: "A controlled identifier document MUST contain an `id` value in the topmost map"); for Turtle,
N-Triples or RDF/XML, which have no topmost map, the graph must describe `sub`. A document that was
fetched but is about somebody else fails `subjectIdMatches`, not `subjectDereferenced`. The document must declare a
`https://www.w3.org/ns/lws#OpenIdProvider` service whose `serviceEndpoint` equals `iss`
(`openIdProviderServiceLocated`), located by parameterized SPARQL so an attacker-controlled `sub`
cannot inject. Discovery on `iss` must return a configuration whose `issuer` matches
(`issuerDiscoveryMatches`) and an https `jwks_uri` (Discovery 1.0 §3; `jwksResolved`). Every fetch —
`sub`, discovery, `jwks_uri` — is https; plain http only to a host the deployment allow-lists. When
the configuration lists `id_token_signing_alg_values_supported`, the token's `alg` must be among them
(`algorithmAdvertised`). The keys tried are those of the `kid` — or all of them, without one — that are
published for signing with this `alg` (`use`, `key_ops` and `alg` permitting); one this server cannot
read is skipped rather than ending the search. The `alg` is pinned to the discovered key
type (`algorithmMatchesKey`) — the classic HS256-against-an-RSA-public-key confusion — and an RSA key
must be at least 2048 bits (`signingKeyStrong`; RFC 7518 §3.3). Signature
(`signatureValid`) and an explicit `exp` (`notExpired`; a missing `exp` is not "never expires"). The
claims OpenID Connect Core §2 makes REQUIRED in an ID Token are required whatever the caller asks:
`iat` (`issuedAtPresent`) — not in the future, nor after `exp` (`issuedAtConsistent`) — and a non-blank
`aud` (`audiencePresent`). That `aud` must include the client identifier, `azp`
(`audienceContainsAuthorizedParty`): the suite's "The `aud` claim MUST include the client identifier",
a SHOULD until its Working Draft of 3 December 2026 (R-56). All of these are checked with `sub`, `iss`
and `azp` before anything is fetched. With
`max-credential-lifetime-seconds` configured, `exp − iat` must be within it (`lifetimeWithinLimit`);
neither suite bounds a credential's lifetime, so by default nothing does.

For a token from the realm the request came to — `iss` is its issuer as this request sees it — the
keys are the realm's own enabled signing keys rather than discovery's, and a subject that is one of the
realm's own `lws/cid/{userId}` documents is read from the realm, rendered by the code its endpoint uses;
nothing is fetched. Every other document is fetched and may be cached (divergence 10).

**Enforced when the caller asks.** OpenID Connect Core §3.1.3.7 steps 3–5, which the suite
incorporates by reference: pass `client_id` and `aud` must list it (`audienceContainsClient`) and `azp`
must equal it (`authorizedPartyMatchesClient`); pass `audience` and the credential must be restricted
to it (`audienceMatched`).

**Deferred to the relying party — read this.** Without `client_id`/`audience` the credential is fully
validated but **nothing binds it to you**: a token minted for a different relying party by the same
issuer will pass. That `aud` includes `azp` does not bind it either, since such a token names its own
relying party in both. Supply them wherever the result is treated as an authentication, or set the
deployment-wide `audience` so a caller that forgets cannot silently accept one. Restrict audiences at
issuance too (Resource Indicators, RFC 8707).

## Self-signed Controlled Identifier suite

**Enforced.** Strict compact serialization (`compactSerializationWellFormed`) and numeric dates
(`numericDatesWellFormed`), as in the OpenID suite; `alg` never `none`; no unsupported `crit`; `typ`
names a JWT if present, not an access token's `at+jwt`;
`sub == iss == client_id` (`selfIssued`); a `kid` is present (`keyIdPresent`) — no fallback to "the
only key", because the credential says which key signed it. `sub` is dereferenced — over https; plain
http only to an allow-listed host — or, for a DID, resolved (below), and the document's `id` must equal
it (`subjectDereferenced`, `subjectIdMatches`) — the topmost map's `id` for a JSON document, as in the
OpenID suite.

The `kid` then selects a verification method (`verificationMethodFound`), following CID 1.0 §3.3, which
the suite cites for this step. The method must be:

- **named by the `authentication` relationship**, embedded there or referenced by URL (CID 1.0 §2.3.1)
  and resolved within the document (§3.4). A method defined under `verificationMethod` but named only
  by another relationship — `assertionMethod`, `keyAgreement` — is not usable to authenticate:
  "Verification methods that are not associated with a particular verification relationship cannot be
  used for that verification relationship" (§2.3). A reference to a method in another document is not
  followed;
- **identified, in the subject's document** — it has an `id` (§2.2: a method "MUST include `id`,
  `type`, `controller`"), and that `id` is a fragment of the subject's document — and **controlled by
  the subject** (`controller` equals `sub`);
- **of one type**: a **`JsonWebKey`** with a `publicKeyJwk` carrying no private members (§2.2.3), or a
  **`Multikey`** with a `publicKeyMultibase` that is a canonically encoded public key of a supported
  type — a secret-key header is refused by name (§2.2.2). A method with a second `type` or
  `controller`, or with both key properties ("MUST NOT contain multiple verification material
  properties"), is not usable;
- **neither revoked nor expired** (`verificationMethodActive`, §2.2); a `revoked` or `expires` that is
  not exactly one `xsd:dateTimeStamp` — unparseable, two values, a number, a node reference — makes the
  method unusable rather than current.

The `kid` may be the method's full identifier (the verification method identifier §3.3 retrieves by,
and the usual form for a DID), its fragment with or without `#`, or its JWK's `kid` — tried in that
order, so the method a fragment names under §3.4 is the one selected. The key must be
published for signing — `use`, `key_ops` and `alg` permitting — and consistent with the token's algorithm
(`verificationMethodUsableForSigning`, `algorithmMatchesKey` — `ES*` pinned to its curve), and an RSA key
at least 2048 bits (`signingKeyStrong`). An Ed25519 key, from a `did:key`, a `Multikey` or a JWK, must
be canonically encoded and not of small order: with the identity point as the key, a fixed signature
verifies any message. Signature (`signatureValid`), explicit `exp`
(`notExpired`), required `iat` (`issuedAtPresent`) that is not in the future nor after `exp`
(`issuedAtConsistent`), a lifetime within `max-credential-lifetime-seconds` when one is configured
(`lifetimeWithinLimit`), and an audience that is present, not blank, and **includes the target
authorization server** (`audiencePresent`, `audienceMatched`): "The `aud` claim MUST include the target
authorization server." The target is the request's `audience` or the configured one, and a request with
neither is a `400` — there is no verdict without it.

**DID subjects.** The suite "is designed to work with subject identifiers that use HTTPS URIs as well
as DID URIs", because a DID document extends a controlled identifier document (DID 1.1 §5). No DID
method is mandated; two are resolved and any other is refused by name (`subjectDereferenced`):

- `did:key` — expanded locally, per the did:key Method's Document Creation Algorithm, into a document
  with one `Multikey` method referenced from `authentication`. No network access. The identifier must
  be canonically encoded and of a supported key type (Ed25519, P-256, P-384, P-521).
- `did:web` — the method's Read operation: `did:web:<domain>[%3A<port>][:<path>…]` →
  `https://<domain>[:<port>]/<path…>/did.json`, or `/.well-known/did.json` with no path. The domain must
  be a DNS name, never an IP address, and this is checked before anything is fetched. The fetch uses
  the same SSRF-guarded, bounded client as an HTTPS subject, following no redirect. The document must be
  served as a DID or JSON media type, and its `id` must be the DID (`subjectIdMatches`).

A DID document is read with the JSON rules of its representation rather than by a JSON-LD processor
(see *Known divergences*).

**Optional.** `notReplayed`, when the request passes `single_use=true`: the credential must carry a
`jti`, and is recorded — issuer and `jti` together, in Keycloak's single-use object store, until its
`exp` plus the clock skew — and refused if it was recorded before (**R-34**). No suite mandates replay
protection, and refusing a second look at a live credential is only correct for a caller that treats
one verification as one use.

**Hosting.** `GET …/lws-ssi-cid/cid/{userId}` publishes each registered public JWK as an
`authentication` verification method. Only public members are ever served — a value carrying private
key material is refused outright and logged, never trimmed and published. Every method carries the
`id` CID 1.0 requires, with the `kid` percent-encoded into the fragment.

## SAML 2.0 suite

**Enforced.** The IdP certificate's own validity window (`certificateValid`; overridable only by an
explicit `allowExpiredCertificate`, for offline analysis, never a live decision), and its key: RSA of at
least 2048 bits or EC on at least P-256 (`certificateKeyStrong`). The document is a Response holding
exactly one assertion (`singleAssertion`), or an assertion, of SAML version 2.0 (`versionSupported`;
SAML Core §4.1.2: a relying party "MUST NOT process any assertion with a major assertion version number
not supported"). `<samlp:Status>` must be Success (`statusSuccess`).

**Signatures follow SAML Core §5.4**, and are validated with the JDK's XML Digital Signature API
against the trusted key alone — `<ds:KeyInfo>` is never consulted. Every `<ds:Signature>` directly
within the Response or the assertion is checked — Profiles §4.1.4.3: "Verify any signatures present" —
and at least one must be there (`signaturePresent`). Each has **a single `<ds:Reference>`, to the
signed element's own `ID`** (`signatureCoversSignedElement`; §5.4.2), only the enveloped-signature and
exclusive-canonicalization transforms (§5.4.4: a verifier allowing others "MUST ensure that no content
of the SAML message is excluded from the signature" — this one allows none), RSA (PKCS#1 v1.5 or PSS)
or ECDSA with SHA-2, and SHA-2 digests (`signatureAlgorithmsAllowed`); all of that is checked before any
cryptography. Then each validates (`signatureValid`). Claims are read **only from the one assertion**,
located by precise direct-child navigation rather than a document-wide search an injected element could
win — the signature-wrapping (XSW) defence — and the document may hold no other: an element named
`Assertion` or `EncryptedAssertion` anywhere else, in `<samlp:Extensions>`, in an `<Advice>` or in any
namespace, is refused (`singleAssertion`), since a consumer that re-parses the credential could read it
instead of the one verified (**R-31**). The `<NameID>` must be an absolute URI (`subjectIsUri`; OAuth profile §4.1:
the subject "MUST be a URI") — a username, an email address or an opaque handle is refused — and its
`Format` is reported as `subjectFormat`. `<Issuer>` is required (`issuerPresent`), must be an absolute
URI and, per SAML Profiles §4.1.4.2, carry no `Format` or the `entity` one (`issuerWellFormed`); a
Response's `<Issuer>`, if it has one, must be the same (`issuersMatch`). `IssueInstant` on both must be
readable and not in the future, beyond the clock skew (`issueInstantValid`). The bearer
`<SubjectConfirmationData>` is checked for method, `Recipient` and `NotOnOrAfter`
(`bearerSubjectConfirmation`, `recipientPresent`, `subjectConfirmationWithinWindow`); where this is
narrower than the Web Browser SSO profile, divergence 11 says so. One
`<Conditions>`, holding only conditions the verifier understands — `<AudienceRestriction>`s of
non-blank `<Audience>`s, at most one `<OneTimeUse>` and at most one `<ProxyRestriction>`
(`conditionsUnderstood`): an extension `<Condition>`, or any other element, makes the assertion
Indeterminate, and SAML Core §2.5.1.1 says "An assertion that is determined to be Invalid or
Indeterminate MUST be rejected". Its window with clock skew (`withinValidityWindow`), and the audience
(`audiencePresent`, `audienceMatched`) — named by **every** `<AudienceRestriction>`, which "form a
conjunction" (§2.5.1.4) — and, with no audience asked for, an `<AudienceRestriction>` all the same
(divergence 11). A `<OneTimeUse>` assertion is valid and reported as `oneTimeUse: true`: it
"MUST NOT be retained for future use" (§2.5.1.5), so a caller that caches verdicts must not cache it.
XML is parsed with DTDs **disallowed** and external entities disabled, independent of any caller or
library configuration.

**Trust.** The suite: "there must be a trust relationship with the issuing identity provider … established
out-of-band". It comes from one of two places, and every result says which (`trustSource`), and the
SHA-256 fingerprint of the certificate that verified it (`certificateSha256`):

- **The realm's SAML identity providers** (`trustSource: identity-provider`, with the alias as
  `identityProvider`), when the request carries no `certificate`. The certificates trusted are the
  configured signing certificates of the enabled SAML identity providers whose IdP entity ID is the
  assertion's `<Issuer>` (`trustedCertificateFound`), tried in turn, so a key being rotated still
  verifies. Each certificate is bound to one issuer: one IdP's key cannot vouch for an assertion that
  names another as its issuer. Here `"valid": true` is this deployment's trust decision, as it is for
  the OpenID and self-signed suites.
- **A certificate the caller supplies** (`trustSource: request`), unless the deployment turns this off
  with `request-certificates=false`. Then the endpoint answers *"is this Response signed by the
  certificate you gave me"*, not *"does this deployment trust that IdP"*, and nothing binds the
  certificate to the `<Issuer>` unless the caller passes `issuer` (`issuerMatched`). Anyone can obtain
  `"valid": true` for an assertion they signed with a certificate they also supplied. **Pin the expected
  certificate on your side** — compare `certificateSha256` — and pass `issuer`.

Either way, `recipient` binds the bearer `Recipient` — the LWS client identifier — to the one the
caller expects (`recipientMatched`), as SAML Profiles §4.1.4.3 requires of whoever received the
Response.

---

## Supported formats

**RDF syntaxes**, both served and parsed: JSON-LD (`application/ld+json`), Turtle (`text/turtle`),
N-Triples (`application/n-triples`), RDF/XML (`application/rdf+xml`), and **`application/cid`**, CID 1.0
Appendix A's media type for a controlled identifier document — the JSON-LD body under that name.
Verifiers request Turtle first, and also accept `application/json`.

A JSON document **without an `@context`** is read in the CID 1.0 context, which CID 1.0 §4.2.1 requires
of a consumer: "Implementations that do not intend to use JSON-LD MAY choose to not include an
`@context`", and the consumer "MUST inject or append" `https://www.w3.org/ns/cid/v1`.

JSON-LD is processed by Jena's **JSON-LD 1.1 reader**, so a conforming document verifies whatever shape
it is written in — aliased terms, an `@graph` wrapper, referenced rather than embedded verification
methods, additional contexts. **Contexts are resolved from copies bundled in the JAR and never
fetched**: a processor left to itself would request every `@context` URL a credential's document names,
which is an unvetted outbound fetch during verification and a dependency on `w3.org` being reachable
for anything to verify at all. A document naming a context this provider does not bundle is refused as
unverifiable rather than guessed at, with a key-reading fallback for the standardized compact shape.

A document declaring any other content type is **refused by name**, not handed to the Turtle parser —
including an RDF syntax this provider does not ask for (TriG, N3, RDF/JSON, the binary RDF-Thrift and
RDF-Protobuf encodings): the verifiers read exactly the syntaxes listed above, plus `application/json`
read as JSON-LD. The key-reading fallback reads `type` and `serviceEndpoint` arrays as the processor
does.

**DID documents** are accepted as `application/did+json`, `application/did+ld+json`, `application/did`,
`application/ld+json` or `application/json` (or undeclared), and read by the JSON rules of the DID
representation. **Verification method types:** `JsonWebKey` and `Multikey`, the two CID 1.0 defines.

**Signature algorithms:** whatever Keycloak's `SignatureProvider` offers for the JWT suites (RS*, PS*,
ES256/384/512, EdDSA), constrained by the published key — RSA of 2048 bits or more, an Ed25519 or Ed448
key a canonical point that is not of small order, each `ES*` pinned to
its curve, and its
signature exactly the 64, 96 or 132 octets RFC 7518 §3.4 requires, which Keycloak's ECDSA verifier does
not check itself. `alg: none` is refused everywhere.

---

## Known divergences and deliberate choices

Each is a decision, not an oversight; each names where the reasoning lives.

| # | Divergence | Why |
|---|---|---|
| 1 | The LWS `client` identifier is required but **not required to be a URI** | The OAuth profile's §4.1 says SHOULD, not MUST. The bundled demo realm uses `lws-app`, a bare id, which is what Keycloak conventionally issues — see **P6-8**, and use a URI in production if your relying party cares. |
| 2 | **OpenID: audience binding is optional per request** | The OAuth profile RECOMMENDS an audience restriction naming the authorization server, and OpenID Connect binds an ID Token to a relying party, not to an authorization server: requiring a match would reject conforming ID Tokens. `aud` must be present (OpenID Connect Core §2) and include the token's own client identifier, `azp` (the suite, since 3 December 2026; **R-56**); matching it is enforced when the request passes `client_id` or `audience`, or the deployment configures `audience` (**P3-6**). The **self-signed CID** suite is different: there "the `aud` claim MUST include the target authorization server", every conforming credential names one, and the match is required — a request with no target is refused (**R-16**). SAML matches the audience when the request or the configuration names one, as OpenID does, but always requires an `<AudienceRestriction>` (divergence 11). |
| 3 | **Replay protection is off by default** | No suite mandates it, and a verify endpoint is legitimately asked about the same live credential repeatedly. A caller of the self-signed suite opts in per request with `single_use=true` (**R-34**); the OpenID and SAML verifiers have none. |
| 4 | **`cid/{userId}` is unauthenticated** | A controlled identifier is a URL others dereference; an identity document requiring a credential would not be dereferenceable. Enumeration is bounded — random-UUID ids, a uniform response shape, and a rate limit — not closed (**P3-7**). |
| 5 | **The SAML verifier can trust a certificate the caller supplies** | SAML trust is out of band, and a relying party may hold it rather than this deployment. By default the realm's SAML identity providers are the trust — each certificate bound to its IdP's entity ID — and a caller may instead supply one; the result names the source and the certificate's fingerprint, and `request-certificates=false` turns the second off (**R-25**). See the suite section above. |
| 6 | **Fetch happens before the signature is known good** | Required by the specification's cold-trust algorithm and unavoidable. The exposure is addressed instead: authenticated endpoints, rate limiting, SSRF vetting at resolution time, bounded timeouts and response size, and a per-host circuit breaker (**P0-3**, **P0-5**). The same applies to a `did:web` subject. |
| 7 | **Only `did:key` and `did:web` are resolved** | The self-signed CID suite mandates no DID method. These two need no ledger and no third-party resolver; any other is refused by name rather than resolved through a service this provider would have to trust (**S-2**). |
| 8 | **DID documents are read as JSON, not processed as JSON-LD** | DID 1.1 is a Candidate Recommendation and its JSON-LD context is not published at a stable URL, so there is no definition to bundle, and contexts are never fetched (see *Supported formats*). The structure the verifier reads — `id`, `authentication`, `verificationMethod`, `type`, `controller`, key material — is fixed by DID 1.1 and CID 1.0 rather than by the context (**S-3**). |
| 9 | **No `subject_identifier_types_supported`, no protected resource metadata, and no LWS challenge** | The LWS OAuth Profile (core until 23 November 2026) defines the first as LWS *authorization server* metadata. `lws-authn` is not an authorization server and publishes no such metadata; it belongs to `lws-server`, which lists `https` (spelled `"https"`, as the profile requires since 3 December 2026), `did:key` and `did:web` for subjects this provider verifies (**S-5**). Likewise the RFC 9728 protected resource metadata that the profile requires (core since 19 October 2026, w3c/lws-protocol#256), and the 401 challenge whose `realm` is the URI an access token's `aud` must include (since 15 December 2026, #325), are a *resource server*'s: a server that accepts access tokens from an LWS authorization server, such as an LWS storage. `lws-authn` accepts none. Its `/verify` endpoints take the realm's own Keycloak access tokens, or a shared secret, so their 401 carries Keycloak's challenge, `Bearer realm="<realm name>"` (RFC 6750 §3), with no `resource_metadata`, and a client following the profile does not take it for an LWS challenge. A `realm` URI there would claim an audience that Keycloak's access tokens do not carry. |
| 10 | **Fetched documents are cached** | Both JWT suites encourage verifiers "to cache controlled identifier documents to reduce unnecessary network requests and the associated metadata leakage". Documents are reused for up to `http-cache-seconds` (default 300), less if their `Cache-Control` says so, never under `no-store`/`no-cache`/`private`; so a key removed from a document may verify for up to that long. A `kid` missing from a cached JWK set is asked for again, at most every 30 s (**R-26**). |
| 11 | **SAML is read more narrowly than the Web Browser SSO profile** | The suite names no profile; these follow SAML Profiles §4.1.4 where the LWS use of an assertion allows, and are stricter where it does not (**R-32**, **R-39**). **An `<AudienceRestriction>` is always required**, even when no audience is asked for: the OAuth profile makes one RECOMMENDED and the suite contemplates "an authentication credential with no audience restrictions", but Profiles §4.1.4.2 says a bearer assertion "MUST contain an `<AudienceRestriction>`", and without one it is a bearer credential good anywhere. **Exactly one `<SubjectConfirmation>`**, though the profile allows several with "at least one" bearer: its `Recipient` is reported as the LWS client, and with several there would be no single one. A `NotBefore` on `<SubjectConfirmationData>`, which the profile says the bearer one "MUST NOT contain", is **honoured, not refused**. **`InResponseTo` and `Address` are not checked**: the verifier saw no `<AuthnRequest>` and does not see the presenter — a caller that sent the request checks `InResponseTo` itself. **Not supported, and refused:** `<EncryptedAssertion>`, `<EncryptedID>`, an assertion nested in another's `<Advice>`, and the Redirect binding's DEFLATE encoding; base64 must be strict apart from whitespace. |

## Security posture

The residual issues that appeared in this document's July 2026 revision — DNS-rebinding SSRF,
internal-address leakage in client-facing errors, unauthenticated verify as an amplification vector,
user-writable CID URL attributes, no `jti` cache — have been closed or given an explicit control; see
`CHANGELOG.md` and the P0–P3 bands of `TODO.md`. [Security hardening](hardening.md) describes each mechanism, and
`SECURITY.md` says what is in scope for a vulnerability report and what is deliberate.

The one that is a **deployment** responsibility rather than a code one: the realm's unmanaged attribute
policy must be `ADMIN_EDIT`, not `ENABLED`. A user who can write their own `lws_jwk` or CID URL attribute
can mint credentials for an identity they should not control. `INSTALL.md` step 9f.

## Verification

`mvn clean verify` — 435 unit tests plus 34 in `LwsAuthIT` against a real Keycloak 26.8.2 container,
and 5 that read the built JAR. Every rule the verifiers apply has a test that fails if the rule is
deleted (R-44).
Each suite's own examples are run as published (R-55): the OpenID suite's ID Token against its
controlled identifier document, the self-signed CID suite's JWT against its document — signed with the
key that document publishes, RFC 7515 Appendix A.3's — and the SAML suite's Response, signed. Each
verifies; as printed, each fails only for its October 2025 dates; and each is refused for an
authorization server it does not name. The OpenID example without its client in `aud` is refused for
that alone (R-56).
Roughly half the integration tests assert a *rejection*, including a full third-party OpenID Provider
fixture broken one document at a time, because a verifier that wrongly rejects gets reported by its
users and one that wrongly accepts does not.

## Relationship to `lws-server`

```text
                    lws-authn (Keycloak)                 lws-server (storage)
OpenID              issues ID Token (sub = CID URL)        accepts / validates ID Token
                    hosts CID + OpenIdProvider           CID trust + discovery + JWKS
                    POST /lws/verify

SSI CID             hosts CID + keys                     accepts self-issued JWT
                    POST /lws-ssi-cid/verify             dereferences CID / resolves DID, by kid
                    (HTTPS, did:key, did:web subjects)

SAML                verify utility                       accepts if IdP certs configured
```

Neither alone is the full LWS product. For credential fidelity specifically, `lws-authn` is the
stricter of the two.
