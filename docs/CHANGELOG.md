---
title: Changelog
nav_order: 6
---

# Changelog

Notable changes to `lws-authn`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project does not yet publish semantic versions (see *Versioning* at the end).

Item ids like **P0-3** refer to [`TODO.md`](https://github.com/ebremer/lws-authn/blob/master/TODO.md), which carries the full reasoning for each change.

---

## [Unreleased] — toward 0.3.0

Brings the provider up to the LWS editor's drafts of **21 September 2026** (`w3c/lws-protocol` at
`3ddc642`). Two changes to the drafts since 0.2.0's baseline touch this provider, and implementing the
second properly exposed four places where the self-signed CID verifier did not follow Controlled
Identifiers 1.0 §3.3, which that suite cites normatively for selecting a key. Checked since against the
drafts of **19 October 2026** (`9a08ff6`), the editions of **9 November 2026** (`db64f56`), and the
specifications as of **30 November 2026** (`81768d3`) and **15 December 2026** (`c7e94f0`), none of
which changes anything this provider implements. Also checked against the specifications of **3 December
2026** (`c301ba4`), whose OpenID Connect suite makes an `aud` that includes the client identifier a
MUST, which the OpenID verifier now requires (R-56).

> ### If you are upgrading an existing deployment, read this section
>
> **The `/lws-ssi-did-key` endpoint is gone** — see *Removed*. Move its callers to
> `/lws-ssi-cid/verify` first. And the self-signed CID verifier is **stricter**, so a document that used
> to verify may now fail — see *Behaviour that got stricter* below. And the JAR is now
> `lws-authn-0.3.0-SNAPSHOT.jar`: the tree is unreleased work, and the filename says so.
>
> **In `bearer` mode — the default — a caller of `/verify` now needs the realm role `lws-verifier`**
> (R-11). Create it in each realm and grant it to the service account that verifies credentials
> *before* upgrading, or every caller gets a `403`. `LWS_AUTHN_VERIFY_ROLE` names a different role;
> `LWS_AUTHN_VERIFY_ROLE=*` restores the old "any user of the realm".
>
> **Callers of `/lws-ssi-cid/verify` must pass `audience`** — the authorization server they verify for —
> unless the deployment sets `audience` (R-16); without either the endpoint answers `400`.
>
> **`/lws-saml/verify` no longer requires `certificate`** (R-25). A request without one used to be a
> `400`; it is now verified against the realm's SAML identity providers, and is `valid: false` when
> none of them is the assertion's issuer. Its signatures, `<Conditions>` and structure are also checked
> more strictly (R-21, R-22) — see below.
>
> **The OpenID mapper is now *LWS CID URL Subject*, provider id `lws-cid-sub-mapper`, and its attribute
> setting is `lws.cid.attribute`** (R-52). Keycloak skips a mapper whose provider id no longer exists, so
> until a realm's mapper is replaced its ID Tokens carry Keycloak's opaque `sub`, which no LWS verifier
> accepts. In each realm, add an *LWS CID URL Subject* mapper to every client that had the earlier one,
> with the same settings, and delete the earlier mapper.
>
> For a server running an older build, [INSTALL §16](INSTALL.md#upgrading-a-deployment-that-predates-the-october-2026-review)
> has a step-by-step upgrade: what to check and change first, then a deploy in `public` mode followed by
> a switch back to `bearer`.

### What changed in the specifications

- **The self-signed `did:key` suite was discontinued** on 18 September 2026 (w3c/lws-protocol#229),
  "in favor of lws10-authn-ssi-cid, which subsumes this specification by specifying a generalization of
  the mechanism described here".
- **The self-signed CID suite now works with DIDs**: it "is designed to work with subject identifiers
  that use HTTPS URIs as well as DID URIs", because a DID document extends a controlled identifier
  document (w3c/lws-protocol#233, DID 1.1 §5).
- **Core added `subject_identifier_types_supported`** to LWS authorization server metadata
  (w3c/lws-protocol#227). **Not applicable here**: `lws-authn` is not an LWS authorization server and
  publishes no such metadata; the field belongs in `lws-server`.
- The rest — ETag rules, the `lws10-index` rename, `lws:StorageResource`, straight quotes — is storage
  or editorial and touches nothing in this provider. The OpenID and SAML suites have not changed.
- **Re-reviewed against the specifications as of 28 September 2026** (`w3c/lws-protocol` at `9b03b32`):
  no normative change since `3ddc642`, so no code change. Core and the self-signed CID suite were
  published as Working Drafts on 21 September 2026 from the text reviewed here; the `did:key` suite's
  Discontinued Draft snapshot was prepared for publication on 29 September. The conformance statement's
  table of published versions was stale, and it named a 21 August vocabulary draft that was never
  published (the latest is the Group Note Draft of 14 July 2026). It is corrected.
- **Re-reviewed against the specifications as of 19 October 2026** (`w3c/lws-protocol` at `9a08ff6`):
  no normative change to authentication since `3ddc642`, so no code change. The OpenID, SAML and
  self-signed CID suites were published as Working Drafts on 15 October 2026 with wording changes only:
  OpenID Connect's own capitalisation ("OpenID Provider", "ID Token"), SAML's own terms (`saml:NameID`,
  `saml:Issuer` and `saml:Audience` are *elements*, `Recipient` an *attribute*; w3c/lws-protocol#270)
  and well-formed XML in its example (#271), and "the JWT", not "the ID Token", in the self-signed CID
  suite's audience rule (#273). Core, published as a Working Draft on 19 October 2026, adds RFC 9728
  protected resource metadata, from which a client learns the authorization server and the storage an
  access token is for (#256), the LWS profile for container RDF (#253) and moving resources between
  containers (#237): storage and authorization-server business, **not applicable here**. Its
  authorization-server metadata example now spells the ID Token's token type
  `urn:ietf:params:oauth:token-type:id_token`, as the OpenID suite, RFC 8693 and this provider always
  did (#275). The comments in the verifiers that quote the suites quote the new wording.
- **Re-reviewed against the specifications as of 9 November 2026** (`w3c/lws-protocol` at `db64f56`):
  no normative change to authentication, so no change to the verifiers. Core and the SAML suite were
  published as Working Drafts on 9 November 2026. The SAML suite's one change is to its example, whose
  outer `</ds:Signature>` had been printed as a second `</ds:SignedInfo>` (#298); it is well-formed XML
  now, and verifies once signed (see *Tests*). Core's changes since 19 October are storage-side and
  editorial: the create resource operation's *Target Not Found*, and a status table mapping *Unknown
  Requester*, *Not Permitted* and *Target Not Found* to 401, 403 and 404 (#263, in the Working Draft of
  23 October), and ReSpec section references, with the IANA registrations citing core's own
  *Authorization* section (#281). Its authentication section is the text of 21 September. The OpenID and
  self-signed CID suites are still the Working Drafts of 15 October.
- **Re-reviewed against the specifications as of 30 November 2026** (`w3c/lws-protocol` at `81768d3`):
  no normative change to authentication, so no change to the verifiers. Core's *Authentication* and
  *Authorization* sections moved, the first word for word, into a new document, the **LWS OAuth Profile**
  (an editor's draft, #299), which core's Working Draft of 23 November requires LWS servers and clients
  to conform to; it keeps their numbering, so the credential data model is the profile's §4.1, and the
  comments and documents that cited core's §4.1 and §4.3 cite the profile's. The three suites were
  published as Working Drafts on 16 November 2026 taking "authentication credential" and
  "authentication suite" from the profile; no clause and no example changed. Core's other changes are
  storage business: `application/cid` for a storage description (#306), which this provider already
  reads and serves, `application/ld+json` in the LWS profile for a container (#307), and a data
  resource's media type and size per representation (#277).
- **Re-reviewed against the specifications of 3 December 2026** (`w3c/lws-protocol` at `c301ba4`): **one
  authentication requirement changed.** The OpenID Connect suite, published as a Working Draft on 3
  December 2026, says "The `aud` claim MUST include the client identifier and any additional target
  audience such as an authorization server", where it said SHOULD (#315, after OpenID Connect Core
  §3.1.3.7); the client identifier is `azp`. The OpenID verifier now requires it (see *Behaviour that
  got stricter*). The LWS OAuth Profile's editor's draft says an authorization server MUST support the
  `https` subject identifier type, spelled `"https"` (not `"https:"`, as the text had suggested), and
  that `subject_identifier_types_supported`, when present, MUST include it (#312): authorization-server
  metadata, **not applicable here**, and `lws-server` already lists `"https"`. Core, published as a
  Working Draft on 3 December 2026, moved its *Access Requests and Grants* section into two new
  editor's drafts, *LWS Access Requests and Grants* and the *LWS ODRL Access Profile* (#310): storage
  business. The self-signed CID and SAML suites are still the Working Drafts of 16 November.
- **Re-reviewed against the specifications of 15 December 2026** (`w3c/lws-protocol` at `c7e94f0`): no
  authentication requirement changed, so no change to the verifiers. The three suites are still the
  Working Drafts of 3 December (OpenID Connect) and 16 November, and they and the LWS OAuth Profile's
  *Authentication* section are byte for byte the text reviewed on 7 December. The profile's
  *Authorization* section no longer depends on core (#325). Its classes are a client, an authorization
  server and a *resource server*, which is what core, published as a Working Draft on 15 December 2026,
  now requires an LWS server to be. A resource server's 401 challenge carries a `realm`, an absolute URI
  that the access token's `aud` must include, and a client asks the authorization server for a token
  for the URL it requested (`resource`), not for the storage a `Link` header named. Authorization
  business, **not applicable here**: this provider is not a resource server, and its `/verify`
  endpoints keep Keycloak's own challenge (divergence 9). Core's new *Metadata* section (#323) and the
  ODRL access profile (#324) concern storage servers.

### Security

Fixes from the review of 6 October 2026 (`TODO.md`, R-items). Each was reachable by any user of the
realm under the default `bearer` access mode, before any signature is checked.

- **Outbound fetches are bounded in total time, and an over-long body is cut off rather than drained**
  (R-01). The verifiers fetched through Keycloak's `SimpleHttp`, which bounds each read but not the
  exchange, and which — when its size cap tripped — closed the stream, making Apache HttpClient read the
  rest of the body to keep the connection. A server trickling bytes, or streaming without end, held a
  pooled connection and a worker thread for as long as it liked, and sixteen of them stopped every
  verification on the server. Fetches now go through `OutboundHttp.fetch`: a hard deadline on the whole
  exchange (`http-deadline-millis`, default 10 s) aborts the request, which shuts the socket; a body is
  refused as soon as it passes `http-max-response-bytes`, or up front when its declared length does; a
  non-`200` body is never read; and one caller may have at most `http-max-concurrent-per-caller`
  (default 4) fetches in flight, refused at once rather than queued. In `session` HTTP mode redirects
  are now also refused per request.
- **No caller can trip the circuit breaker against a healthy origin** (R-02). The breaker counted any
  non-`200`, a wrong media type or a document that did not parse — and the verifier counted the
  breaker's own refusal as one more failure, pushing the window out each time. Five credentials whose
  `sub` named a missing path on this server's own host therefore stopped every hosted CID URL
  verification for as long as anyone kept asking. The breaker now keeps its own books inside
  `OutboundHttp.fetch`, counts only failures no path can produce (unresolvable, connection refused or
  timed out, TLS handshake failed — not a pool wait, which is this server's load), keys on scheme, host
  and port rather than host alone, and once open closes on schedule.
- **Reading keys out of a hostile document costs time linear in its size** (R-03). Three things were
  quadratic, all before any signature is checked: base58 decoding of an unbounded `publicKeyMultibase`
  (250 000 characters took 18 s); the RDF key query, which returned the cross product of every value of
  every optional property and re-decoded a failing key on every row (a 36 KiB document took 271 s); and
  reference resolution, which searched the whole document again for every reference in
  `authentication` (8 000 of them took 30 s). A multibase value is now refused over 256 characters and a
  DID over 1 024; the RDF reader reads each method once, a property at a time; references resolve
  through an index built once. The DID syntax check no longer recurses once per character, which
  overflowed the stack — a `500` — on a DID of a couple of thousand characters.
- **A dereferenced document is read only in a syntax the verifiers asked for** (R-04). The check was
  "any media type Jena can read", which includes TriG, N3, TriX, RDF/JSON and the binary RDF-Thrift
  and RDF-Protobuf encodings. A subject served as `application/rdf+thrift` with an eight-byte body made
  the Thrift reader allocate 95 MB and return an empty graph without error; a few dozen at once ran the
  server out of memory. Now only Turtle, N-Triples, RDF/XML, JSON-LD and `application/json` are read,
  and anything else is refused by name.
- **An access token no longer verifies as an LWS credential** (R-05). The JWT suites accepted a `typ`
  header of `at+jwt` — RFC 9068's explicit "this is an access token" — and the OpenID verifier never
  looked at the payload's `typ`, the only thing that distinguishes a Keycloak access token (`Bearer`)
  from an ID Token (`ID`): Keycloak writes `"typ": "JWT"` in both headers. With the CID URL mapper on
  access tokens, which was its default, a realm access token carried a CID URL `sub`, `iss`, `azp` and
  `exp` — everything checked — so a resource server the user had handed one to could present it as the
  user's credential. `at+jwt` is now refused in both JWT suites, and the OpenID verifier rejects a
  payload `typ` other than `ID` (new check `tokenIsIdToken`; an absent claim, usual outside Keycloak,
  is still fine).
- **A revocation date in an unexpected shape no longer leaves a key usable** (R-06). CID 1.0 §2.2: a
  revoked verification method "MUST NOT be used". On the JSON path — every `did:web` document — the
  verifier looked for a string, and anything else read as "never revoked": a JSON-LD value object
  `{"@value": "2000-01-01T00:00:00Z", "@type": "xsd:dateTime"}`, two dates in an array, a number. Now a
  value object or an array of one is read as its date, `null` is no value, and every other shape makes
  the method unusable; `expires` follows the same rule.
- **Keys are fetched only over https** (R-07). The verifiers fetched a subject's document, an issuer's
  configuration and its JWK set over plain `http` as readily as `https`, so anyone on the network path
  to an `http` subject or issuer could substitute its keys and forge credentials for it. Every fetch is
  now `https` — plain `http` only to a host on `allowed-internal-hosts`, which the demos and the
  integration test use — and the OpenID verifier checks that `iss` is an Issuer Identifier as OpenID
  Connect Core §2 defines one: https, with no query or fragment (new check `issuerWellFormed`).
- **The SSRF guard admits only globally reachable addresses** (R-08). It refused loopback, private,
  link-local and a few other ranges, and let through everything it did not list: NAT64
  (`64:ff9b::a9fe:a9fe` is 169.254.169.254 on an IPv6-only subnet with DNS64), IPv4-compatible
  `::127.0.0.1`, SIIT, 6to4, Teredo, the benchmarking, documentation and reserved IPv4 ranges. IPv6 is
  now allowed only within global unicast less the IANA special-purpose blocks, an embedded IPv4 address
  is judged by itself, and IPv4 follows the IANA IPv4 special-purpose registry.
- **Deep nesting is refused rather than overflowing the stack** (R-09). The Turtle parser and the
  JSON-LD processor recurse once per level: five thousand nested Turtle blank nodes (120 KB) or five
  hundred nested JSON-LD contexts overflowed the stack, and the `StackOverflowError` escaped every
  handler as a `500` with a stack trace in the log. On Java 21, whose XML parser sets no depth limit by
  default, so did fifty thousand nested elements inside a signed SAML assertion, in the signature check.
  A fetched Turtle or JSON-LD document may now nest 64 levels, counted before parsing; the SAML parser
  sets its own limit of 100; each catches a `StackOverflowError` as a last resort. A `credential` over
  256 KiB is refused with a `400`.
- **The verify rate limit cannot be dodged by naming a new address** (R-10). It bucketed callers by the
  address Keycloak reported, and the documented nginx configuration appended to the client's own
  `X-Forwarded-For`, so a client could claim a fresh address on every request; an IPv6 caller had a
  bucket per address, and so one per address in its `/64`. In `bearer` mode each authenticated user now
  has a bucket too, which no header can change; IPv6 addresses are bucketed by `/64`; and INSTALL's
  nginx block overwrites `X-Forwarded-For`, with `proxy-trusted-addresses` set in `keycloak.conf`.
  **Existing installs following INSTALL step 12 should make the same two changes.**
- **A caller of `/verify` must hold a role, and losing it takes effect at once** (R-11). In the default
  `bearer` mode any access token of the realm was enough — a self-registered user's, or the demo
  `alice`'s — and every verify request makes this server fetch URLs the caller chose. The realm role
  `lws-verifier` is now required unless `role` names another, or is `*` to admit any user (which logs a
  warning). And a configured role was read from the caller's token, so a role taken away kept working
  until the token expired; it is now checked against the user's current role mappings, which also
  admits a holder whose token is a lightweight one carrying no role claim. The demo realm grants
  `alice` the role, and the demo scripts grant it to the user they verify as.
- **The documentation no longer tells you to configure the provider at `kc.sh build`** (R-12).
  `configuration.md` and `INSTALL.md` gave every provider option — `access`, `role`, `audience`,
  `allowed-internal-hosts` — as a `kc.sh build` flag. Keycloak keeps only build-time options from a
  build and drops the rest with one line in the build output, so an operator who followed the docs ran
  without the `role` or `audience` they had set, and nothing said so. They are now documented as
  `keycloak.conf` entries or `kc.sh start` options (or the `LWS_AUTHN_*` environment variables, which
  were always fine), and each provider logs the settings actually in force at startup, a secret only
  as `secret=(set)`. **If you set any provider option on `kc.sh build`, move it, and check the log.**
- **The demo no longer leaves a known password and a wildcard redirect on a real server** (R-13).
  INSTALL's "fast path" ran `lws-demo.sh` against the production server, which created `alice` with the
  password `alice` and a public client with `redirectUris: ["*"]` — and nothing said to remove them.
  `lws-demo.sh` and `ssi-cid-demo.sh` now refuse to run against anything but `localhost` without
  `PASSWORD`; the demo client — in the script and in `examples/lws-demo-realm.json` — allows only the
  password grant, with no browser flow and no redirect URIs or web origins; the demo realm has
  brute-force protection and says in its name that it is for development; and INSTALL generates a
  password, says to delete the realm afterwards, and lists that in the production checklist. **If you
  ran the fast path on a real server, delete the `lws-demo` realm.**
- **The CID URL mapper will not make one user another's subject** (R-30). A *CID URL user attribute* naming
  a URL in the realm's own namespace — `{issuer}/lws/cid/<another user's id>`, whose document lists this
  issuer as that user's OpenID provider — was used as the `sub`, and the token verified as the other
  user; only the attribute policy being admin-only stood in the way. Such a value, a CID URL another user
  of the realm also holds (OIDC Core §2: a `sub` is locally unique), and one longer than 255 ASCII
  characters are now ignored with a warning, and the hosted CID URL used instead. The mapper also warns,
  at most every ten minutes, when the realm's user profile lets users edit the attribute. A user id is
  now percent-encoded into the hosted CID URL, so a user-storage id holding `/` or `#` cannot give its user
  an identifier for some other path; Keycloak's own UUID ids are unaffected.

### Added

- **Fetched documents are cached, and a realm is not fetched from itself** (R-26). Both JWT suites
  encourage verifiers "to cache controlled identifier documents to reduce unnecessary network requests
  and the associated metadata leakage"; every OpenID verification made three requests and every
  self-signed one made one. Controlled identifier and DID documents, OpenID configurations and JWK sets
  are now reused for up to `http-cache-seconds` (default 300; `0` turns it off), less when their
  `Cache-Control` says so and not at all under `no-store`, `no-cache` or `private`, in a cache bounded
  in entries and in size. A JWT naming a `kid` the cached JWK set lacks makes the verifier ask again, at
  most every 30 seconds. And a token this realm issued, or about a subject whose document this realm
  hosts, is verified from the realm itself — its key store, and the renderer its `cid/{userId}`
  endpoint uses — where it used to cost up to three loopback requests holding a worker thread each, and
  the server's own address on the SSRF allow-list. A key removed from a remote document can still
  verify for up to `http-cache-seconds`, as with any caching verifier.
- **A subject's document may be behind a redirect** (R-29). Redirects were refused outright, so a CID URL
  that answers `303 See Other` with its document — the httpRange-14 pattern — or one that redirects
  http to https failed as "did not return a controlled identifier document". Dereferencing a subject,
  in both JWT suites, now follows up to three `301`/`302`/`303`/`307`/`308` redirects. Each hop is a new
  request vetted as the first is — the SSRF guard, the https rule, the origin's breaker — the chain
  shares the one fetch deadline, and the document must still have the original subject as its `id`.
  OpenID discovery, the JWK set and `did:web` documents still follow no redirect.
- **A controlled identifier document can be read from a web page** (R-36). Every `cid/{userId}` answer
  carries `Access-Control-Allow-Origin: *` and exposes `ETag`, and an `OPTIONS` preflight is answered,
  so a browser-based verifier can fetch and revalidate one. The documents are public and fetched without
  credentials, so this unlocks nothing; the `verify` endpoints still carry no CORS headers.
- **Replay protection a caller can turn on** (R-34). `POST /lws-ssi-cid/verify` with `single_use=true`
  holds the credential to one use: it must carry a `jti`, and the next request about it with
  `single_use=true` is refused (`notReplayed`). Uses are recorded in Keycloak's single-use object store —
  cluster-wide — until the credential's `exp` plus the clock skew; a credential valid for more than a
  day more is refused rather than remembered that long. COMPLIANCE already said a caller could opt in,
  but nothing could: the `ReplayCache` it meant was never constructed, would have forgotten a
  credential after a fixed window whatever its `exp`, and lived on one node. It is gone.
- **A maximum credential lifetime** (R-28), `max-credential-lifetime-seconds`, off by default. Neither
  JWT suite bounds how long a credential may be valid, so a self-issued one with `exp` in 9999 verified
  until then; with the setting, `exp − iat` over it fails `lifetimeWithinLimit` in both JWT suites.
- **SAML trust from the realm's identity providers** (R-25). The suite says the trust relationship with
  the issuing IdP is "established out-of-band", and `/lws-saml/verify` took it from the caller, per
  request, binding the certificate to no issuer — so a relying party that tried each certificate it
  trusted accepted IdP A signing an assertion that named IdP B, with a B user as the subject. Now a
  request **without** `certificate` is checked against the realm's enabled SAML identity providers whose
  IdP entity ID is the assertion's `<Issuer>` (`trustedCertificateFound`), trying each configured
  signing certificate in turn, so keys can rotate. Every result reports where its certificate came from
  (`trustSource`: `identity-provider` or `request`), the identity provider's alias, and the
  certificate's SHA-256 fingerprint (`certificateSha256`). New optional parameters `issuer` and
  `recipient` require the `<Issuer>` and the bearer `Recipient` — the LWS client identifier — to be
  the ones the caller expects (`issuerMatched`, `recipientMatched`); `recipient` is the half of P1-M2
  that was checked off without being done. A new setting, `request-certificates=false`, refuses
  certificates in requests altogether, leaving the realm's identity providers as the only trust.
- **Controlled identifier documents without an `@context`, or served as `application/cid`, verify**
  (R-19). CID 1.0 §4.2.1 lets a document leave out `@context` and requires a consumer to supply the
  CID context; processed without one, every term was undefined and the document failed in both JWT
  suites. `application/cid`, CID 1.0 Appendix A's media type, was refused as "not an RDF syntax"; it is
  now read as JSON-LD, the verifiers ask for it and for `application/json`, and the CID endpoints serve
  it to a client that asks for it by name. The key-reading fallback for a document naming an unbundled
  context now reads `type` and `serviceEndpoint` arrays as the JSON-LD processor does, where a `type`
  array used to read as no type and only the first endpoint counted.
- **A Docker setup for trying the suites** (`Dockerfile`, `compose.yaml`). `docker compose up --build
  --wait` builds the provider from the checkout into a Keycloak 26.8.0 image and starts it with the
  `lws-demo` realm imported, so every demo script runs against it without setup. It is for
  development only. See [Run with Docker](build.md#run-with-docker).
- **`examples/lws-demo-realm.json` is ready for the self-signed CID suite.** Its user profile sets
  unmanaged attributes to `ADMIN_EDIT`, so an admin can register `lws_jwk` and the user cannot. `alice`
  has a fixed id, so her CID URL is the same on every import.
- **DID subjects in the self-signed CID suite** (`/lws-ssi-cid/verify`). The subject is resolved to its
  DID document and then validated exactly as an HTTPS subject's controlled identifier document is:
  - **`did:key`** — expanded locally into the document the did:key Method v0.9 defines (a `Multikey`
    method, referenced from `authentication`). No network access. The identifier must be canonically
    encoded and of a supported key type (Ed25519, P-256, P-384, P-521).
  - **`did:web`** — fetched from `https://<domain>[:port][/path]/did.json` (or
    `/.well-known/did.json`) through the same SSRF-guarded, redirect-refusing, size- and time-bounded
    client an HTTPS subject uses. The method's rules are enforced before anything is fetched: a domain
    name, never an IP address; a port only as `%3A`. The document must be served as a DID or JSON media
    type and its `id` must be the DID (`subjectIdMatches`).
  - Any other method is refused by name (`subjectDereferenced: false`, "supported: did:key, did:web").
  - A DID document is read by the JSON rules of its representation, not through a JSON-LD processor:
    DID 1.1 is a Candidate Recommendation and its context is not published at a stable URL, so there is
    nothing trustworthy to bundle yet.
- **`Multikey` verification methods** (CID 1.0 §2.2.2), in HTTPS documents as well as DID documents.
  A `publicKeyMultibase` is decoded by the same codec as a did:key; a value carrying a *secret*-key
  header is refused by name. The derived key is pinned to the one JWS algorithm its type signs with.
- **A `kid` may name the method by its full identifier** — `did:key:z…#z…`, `https://id.example/a#k1` —
  which is the verification method identifier CID 1.0 §3.3 retrieves by and the usual `kid` for a DID;
  or by its fragment with a leading `#`. Only a method of the subject's own document can match.
- **`verificationMethodActive`**, a new check: the selected method is neither `revoked` ("MUST NOT be
  used") nor `expires`d (CID 1.0 §2.2).

### Removed

- **The self-signed `did:key` suite and its endpoint, `/lws-ssi-did-key/verify`.** The Working Group
  discontinued the suite on 18 September 2026, and the self-signed CID suite verifies `did:key`
  subjects itself (see *Added*), so the separate endpoint is removed rather than kept deprecated. A
  caller now gets `404` there. **Send the same credential to `/lws-ssi-cid/verify`**, with a `kid`
  naming its verification method (`<did>#<multibase>`) — the one thing the removed suite did not
  require. The `lws-ssi-did-key` provider id, and its `--spi-realm-restapi-extension--lws-ssi-did-key--*`
  settings, no longer exist.

### Behaviour that got stricter

- **`/verify` in `bearer` mode needs the realm role `lws-verifier`** (R-11) — see the box at the top.
  A realm that does not define it refuses every bearer caller with a `403`, and the server log says so
  once per realm.
- **`/lws-ssi-cid/verify` needs to know the target authorization server** (R-16). The suite says "the
  `aud` claim MUST include the target authorization server", and the verifier only checked that *some*
  audience was present unless told which one to expect — so a credential minted for one authorization
  server verified on behalf of any other, and so did `"aud": [""]`. Pass `audience` with each request,
  or set the `audience` setting; a request with neither is now a `400`, and `audienceMatched` is always
  checked. A blank audience no longer counts as present, in either JWT suite.
- **The OpenID suite requires `aud` and `iat`** (R-17), which OpenID Connect Core §2 makes REQUIRED in
  every ID Token; they were only read when the caller passed `client_id` or `audience`. Both are now
  checked before anything is fetched (`audiencePresent`, `issuedAtPresent`). Every provider known to
  this project sets both.
- **An OpenID ID Token's `aud` must include its own `azp`** (R-56): the suite's "The `aud` claim MUST
  include the client identifier", a SHOULD until its Working Draft of 3 December 2026. A token whose
  `aud` names only an authorization server, or another party, now fails `audienceContainsAuthorizedParty`
  whatever the caller asks, before anything is fetched. Keycloak puts the client in every ID Token's
  `aud`, as OpenID Connect Core §2 requires; a provider that issues a token for one client with only
  another in `aud` is the case this refuses. It binds nothing to the caller: `client_id` and `audience`
  still do that.
- **The subject's document must have the subject as its topmost `id`** (R-18), in both JWT suites. For a
  JSON document the check was "some node in the graph is the subject", which a document about somebody
  else passed by nesting `{"id": sub, …}` under `alsoKnownAs` — and in the self-signed suite that nested
  node's keys then verified the credential. Now the `id` of the topmost map is read from the JSON
  itself; Turtle, N-Triples and RDF/XML, which have no topmost map, must still describe the subject. A
  fetched document about somebody else is reported as `subjectIdMatches: false` — the self-signed suite
  used to report it as `subjectDereferenced: false`, "failed to dereference", and to report
  `subjectIdMatches: true` regardless.
- **A SAML subject and issuer must be URIs** (R-20). LWS core §4.1 says both "MUST be a URI"; the SAML
  verifier accepted `<NameID>alice</NameID>`, an email address, and `<Issuer>idp</Issuer>`. The `NameID`
  must now be an absolute URI (`subjectIsUri`), and the `Issuer` an absolute URI with no `Format` or
  the `entity` one, as SAML Profiles §4.1.4.2 requires (`issuerWellFormed`). The result reports the
  `NameID`'s `Format` as `subjectFormat`. An IdP sending usernames or email addresses as `NameID` must
  be configured to send the user's CID URL instead.
- **SAML `<Conditions>` are evaluated as SAML Core §2.5.1 says** (R-21). Several
  `<AudienceRestriction>`s "form a conjunction", but their audiences were pooled, so an assertion
  restricted to `[app]` *and* `[https://elsewhere.example]` verified for `app`; now every restriction must
  name the audience. A condition the verifier does not understand — an extension `<Condition>`, an
  unknown element, a second `<OneTimeUse>` or `<ProxyRestriction>`, an empty `<AudienceRestriction>` —
  and a second `<Conditions>`, which used to be ignored, now fail `conditionsUnderstood`: §2.5.1.1 makes
  such an assertion Indeterminate, which "MUST be rejected". A `<OneTimeUse>` assertion still verifies,
  and the result says `oneTimeUse: true`.
- **SAML signatures follow SAML Core §5.4** (R-22), which the suite says they "MUST be validated as
  described in". Keycloak's `AssertionUtil.isSignatureValid`, which the verifier called, validates an
  XML signature but not §5's profile of it: a signature with two references verified, and so did one
  whose XPath transform left `<Subject>` out of what was signed — after which the `NameID` was changed
  to someone else's and the result said `valid: true` for them. The verifier now checks each signature
  itself with the JDK's XML Digital Signature API: a single reference to the signed element's `ID`
  (`signatureCoversSignedElement`), only the enveloped-signature and exclusive-canonicalization
  transforms, and RSA or ECDSA with SHA-2 and SHA-2 digests (`signatureAlgorithmsAllowed`) — so
  `rsa-sha1` and SHA-1 digests are refused whatever the JVM's XML-DSig policy allows — and an IdP key
  of at least RSA-2048 or P-256 (`certificateKeyStrong`). **Every** signature present is validated: with
  the Response signed, an assertion signature by some other key was not read at all. Also refused now:
  a `Version` other than `2.0` (`versionSupported`), an `IssueInstant` in the future
  (`issueInstantValid`), a Response `<Issuer>` other than its assertion's (`issuersMatch`), and **a
  Response holding more than one assertion** whether or not the Response is signed (`singleAssertion`) —
  an unsigned Response with a forged assertion beside the signed one used to verify as the signed one.
- **A SAML credential may hold no assertion but the one verified** (R-31). One tucked into
  `<samlp:Extensions>` of an unsigned Response, ahead of the signed one, was never read by the verifier,
  which answered `valid: true` for the signed one — but a consumer re-parsing the credential and taking
  the first element named `Assertion` would read the forgery. Any other `Assertion` or
  `EncryptedAssertion`, anywhere and in any namespace, is now refused (`singleAssertion`); so is an
  assertion nested in another's `<Advice>`. A base64 credential must be strict base64 apart from
  whitespace (R-32): characters outside the alphabet used to be skipped. An `<EncryptedID>` is refused by
  name, as it was in effect already. COMPLIANCE's new divergence 11 lists where the verifier is narrower
  than the Web Browser SSO profile — including that it always requires an `<AudienceRestriction>`
  (R-39), which divergence 2 used to imply it did not.
- **Keys are chosen and checked more carefully** (R-27). An **Ed25519 key of small order** — the
  identity point as a `did:key`, a `Multikey` or a JWK — is refused, and so is a non-canonical one
  (`y ≥ p`): with the identity as the key, a fixed signature that nobody made verifies any message, and
  a credential for that `did:key` verified with no signer at all. An **RSA key under 2048 bits** is
  refused in both JWT suites (`signingKeyStrong`; RFC 7518 §3.3). In the OpenID suite, the JWK set is
  searched for every key the `kid` names — or every key, without a `kid` — that is published for
  signing with the token's `alg`: a `use: enc` key used to verify signatures, a key this server could
  not read ended the search, and without a `kid` only the first key of the right type was tried. When
  discovery lists `id_token_signing_alg_values_supported`, the `alg` must be in it
  (`algorithmAdvertised`). The self-signed suite honours `key_ops` as well as `use` and `alg`.
- **Ed448 keys get the checks Ed25519 keys got** (R-38). Keycloak verifies EdDSA on Ed448 as well as
  Ed25519, and the JDK accepts the same forgery on Ed448 that R-27 found on Ed25519 — with the identity
  point as the key, an all-zero signature verifies any message. An `OKP` JWK on `Ed448` must now be a
  canonical encoding of a point on the curve that is not of small order. No `did:key` here is Ed448, so
  the key was always one its document's controller chose. Outside Keycloak, `EdDSA` is now verified on
  whichever curve the key is, as Keycloak does.
- **The served self-signed CID document publishes only RSA, EC and OKP keys** (R-38). A registered
  `AKP` (ML-DSA) key pair, whose private member is `priv`, used to be trimmed to its other members and
  published; it is now refused as private key material, and any key type the verifier cannot check a
  signature with is refused by name, with a warning.
- **An `iat` in the future, or after `exp`, is refused** in both JWT suites (new check
  `issuedAtConsistent`; the clock skew allowance applies). A credential "issued" ten years from now used
  to pass.
- **A JWS must be strictly encoded** (R-24), in both JWT suites. RFC 7515 §5.2 decodes each part "with
  no line breaks, whitespace, or other additional characters", but Keycloak's decoder skips past them:
  a signed header carrying `"crit": ["urn:x"]` with `=junk` appended verified, because the `crit` check's
  strict decoder failed on it and reported no `crit` at all. A token must now be three base64url
  segments and nothing else (`compactSerializationWellFormed`; whitespace around the whole token is
  ignored), and a header that does not decode is refused as an unsupported `crit`. `exp`, `nbf` and
  `iat` must be JSON numbers (`numericDatesWellFormed`) — `"exp": "1900000000"` used to read as the
  number; a fractional value is still accepted, as RFC 7519 §2 allows. And an `ES256`, `ES384` or
  `ES512` signature must be exactly 64, 96 or 132 octets (RFC 7518 §3.4): Keycloak's ECDSA verifier
  read the first 64 bytes of an 80-byte `ES256` signature and ignored the rest.

The rest are requirements of CID 1.0, which the self-signed CID suite cites for selecting the key, and
each may reject a document that used to verify. Check your issuers' documents before rolling this out.

- **Only methods the `authentication` relationship names can authenticate.** CID 1.0 §2.3: "Verification
  methods that are not associated with a particular verification relationship cannot be used for that
  verification relationship." The verifier used to accept any method *defined* under
  `verificationMethod`, even one only `assertionMethod` or `keyAgreement` referred to. Referencing a
  method from `authentication` by URL — the way did:key documents do it — now works as CID 1.0 §3.3
  says it should, on both the JSON-LD and the compact-JSON path.
- **A method must have an `id`, in the subject's own document** (CID 1.0 §2.2 requires one; §3.3 takes
  the document from it). Methods written with no `id` were tolerated, and selectable by their JWK's
  `kid`, until R-23; they are now skipped, in JSON and as RDF blank nodes.
- **A method has one `type`, one `controller` and one kind of key** (R-23). CID 1.0 §2.2: `type`
  references "exactly one verification method type", and a method "MUST NOT contain multiple
  verification material properties". A second type or controller — which RDF reads as the subject being
  one of several — or a `publicKeyJwk` beside a `publicKeyMultibase`, makes the method unusable. A
  `type` or `controller` written as a JSON array of one is read as that one value.
- **A `kid` matches a method's `id` before its JWK's `kid`** (R-23): the full id, then its fragment,
  then the JWK's own `kid`. When one method's JWK `kid` was another method's fragment, the first method
  used to be selected where CID 1.0 §3.4 names the second, and the credential failed.
- **`revoked` and `expires` are honoured** (`verificationMethodActive`), and a value that is not an
  `xsd:dateTimeStamp` makes the method unusable rather than silently current. In RDF, so does a value
  that is not a literal, or **two values for one property** — two expiry dates, two revocations, two
  `publicKeyJwk`s — where the reader used to take whichever the query returned first (R-03). In JSON, so
  does a value that is not one date: an array of two, a number, a node reference (R-06).
- **A `did:web` must name a fully qualified host and a plain path** (R-37). `did:web:localhost` and other
  single-label hosts were accepted, though the method's identifier "is a fully qualified domain name",
  and resolved through the server's DNS search domains. A path segment that is `.` or `..` — plain or as
  `%2E` — or holds an encoded `/` or `\` is refused: `did:web:example.com:..:..:etc` used to be fetched
  as `https://example.com/../../etc/did.json`. The document's `id` had to be the DID either way, so
  neither could impersonate a subject.
- **The served self-signed CID document never gives two methods one id** (R-33). A key registered as
  `kid: "key-2"` followed by one with no `kid` were both published as `#key-2` — in RDF one method with
  two keys, of which a verifier reading the document back kept one, so credentials signed with the
  other failed. A positional `#key-<n>` now skips any id a `kid` took; the same key registered twice is
  published once; and different keys under one `kid` are not published, with a warning in the log.
- **A `publicKeyJwk` carrying private members is not a usable verification method** (CID 1.0 §2.2.3).
  This provider already refused to *publish* one (P0-1); it now refuses to *verify* against one too.
- **`ES256`/`ES384`/`ES512` are pinned to P-256/P-384/P-521** (RFC 7518 §3.4), for every JWT suite. A
  JCA verifier accepts, say, a SHA-512 signature from a P-256 key; that is valid ECDSA and not ES512.
- **A token typed as something other than an authentication credential is refused** (R-05): a `typ`
  header of `at+jwt` in either JWT suite, and in the OpenID suite a payload `typ` other than `ID`. An
  ID Token from a provider that sets the payload `typ` to something else would now fail
  `tokenIsIdToken`; none known does.
- **Plain `http` subjects, issuers and `jwks_uri`s are refused** unless the host is on
  `allowed-internal-hosts` (R-07). A deployment that verified `http` CID URLs or a test OP on `http` must
  allow-list the host or move it to https; an `iss` with a query or fragment now fails
  `issuerWellFormed`.

### Changed

- **"CID URL" throughout** (R-52). The LWS specifications make the subject of a credential a URI, which
  the OpenID suite dereferences to a controlled identifier document: a CID URL. The provider now calls
  it that in its mapper's name, provider id (`lws-cid-sub-mapper`) and attribute setting
  (`lws.cid.attribute`), in the admin console and the server log, in the demo scripts (`lws-demo.sh`
  takes `CID_ATTRIBUTE`) and in the documentation. A realm's mapper has to be replaced; see the upgrade
  note above.
- **The CID URL mapper no longer puts the CID URL in the access token by default** (R-05). *Add to access
  token* now defaults to off, and a mapper whose configuration never mentions it — one created over
  the admin API with only the attribute set — is off too, where "not set" used to mean on. The demo
  realm and `lws-demo.sh` set it off explicitly. Existing mappers with the switch explicitly on keep
  it; turn it off unless something downstream needs the CID URL in the access token. The ID Token and
  userinfo are unchanged.
- **Configuration is read in one order, and says when it is wrong** (R-35). A provider's scope now
  always comes before the system property and environment variable: a server-wide setting such as
  `http-timeout-millis` set in one provider's scope used to be overwritten by the property whenever a
  provider with nothing in its scope was initialised after it. A value that will not parse, a negative
  number, or a boolean other than `true`/`false` falls back to the default **with a warning**, where it
  used to do so silently — and `rate-limit=-1` or `cid-rate-limit=-1`, which used to turn rate limiting
  **off**, now means the default (`0` still turns it off). An out-of-range number is clamped, with a
  warning: `http-timeout-millis=99999999999` used to overflow and become 5 s rather than the 60 s
  ceiling. The allow-list now matches `[::1]`, `::1` and `0:0:0:0:0:0:0:1` alike, and a trailing dot.
  **The "serve this suite" scope key is now `serve`**: `enabled` in a provider's scope is Keycloak's own
  switch, which at `false` stops Keycloak loading the provider at all — so no realm attribute could
  turn it back on, as the documentation said one could. Keycloak's switch still works as Keycloak's;
  `LWS_AUTHN_ENABLED` and `lws.authn.enabled` are unchanged. And `http-mode` (`LWS_AUTHN_HTTP_MODE`,
  `lws.authn.http.mode`) is now a documented setting read like the others and logged at startup:
  `session` is the way to fetch through an egress proxy, at the cost of the rebinding-safe resolver.
- **HTTP details** (R-36). Every `429` carries `Retry-After`, the seconds until the caller's bucket holds
  a permit. A `401` for a request with no credential at all carries a bare `Bearer realm="…"` challenge,
  without an `error` code (RFC 6750 §3.1), and an `error_description` in a challenge never carries `"`,
  `\` or non-ASCII characters (RFC 6750 §3) — a configured role name could have put them there. Rate
  limits, the circuit breaker and the document cache run on a monotonic clock, so a wall-clock step
  backwards no longer locks a caller out or keeps a document fresh for longer.
- **Userinfo's `sub` follows the ID Token's** (R-30). The mapper's *Add to userinfo* switch is gone — one
  saved with a mapper is ignored — and *Add to ID token and userinfo* sets both, because OIDC Core
  §5.3.2 requires userinfo's `sub` to match the ID Token's exactly: with the ID Token on and userinfo
  off, a client checking that saw two different subjects.
- **Apache Jena 6.4.0** (was 6.2.0; R-59), with the libraries bundled beside it at the versions it
  declares: commons-codec 1.23.0, commons-collections4 4.6.0, Caffeine 3.3.1, Gson 2.15.0, commons-lang3
  3.22.0, libthrift 0.25.0 and RoaringBitmap 1.6.30. No verifier or document changes. The build uses Maven
  3.10.3, and its plugins, test libraries and GitHub Actions are current.
- **Built and tested against Keycloak 26.8.4** (W-11), released 21 December 2026; it was 26.8.2. **Run the
  provider on 26.8.4 or a later 26.8 release**: 26.8.3 and 26.8.4 are patch releases of the same minor,
  whose notes list 55 security fixes, among them pending required actions such as OTP enrolment bypassed
  through the consent endpoint (CVE-2026-133221), a client's mandatory PKCE not applied to some
  authorization codes (CVE-2026-125652), a redirect URI domain allowlist bypass (CVE-2026-118425), and
  tokens issued after a user is disabled (CVE-2026-133220). The provider compiles against 26.8.4
  unchanged. Of the libraries it relocates, the server moved only commons-codec, to 1.23.0; the provider
  still bundles its own 1.22.1. The `Dockerfile` pins the 26.8.4 image by digest (`sha256:d6fa62cd…`).
- **Built and tested against Keycloak 26.8.2** (W-9), released 5 November 2026; it was 26.8.0. **Run the
  provider on 26.8.2 or a later 26.8 release**: 26.8.1 and 26.8.2 are patch releases of the same minor,
  together more than fifty security fixes, among them SAML 1.1 parser loops that exhaust the server
  (CVE-2026-107602, CVE-2026-110931), a SAML redirect-binding signature bypass (CVE-2026-117691), a
  token-exchange token with no expiry (CVE-2026-96460), and Standard Token Exchange skipping mTLS
  binding (CVE-2026-97846). The provider compiles against 26.8.2 unchanged. Of the libraries it shares
  with Keycloak or relocates, none changed: the 26.8.2 distribution differs from 26.8.0 only in
  Netty, Quarkus, Vert.x and Hibernate Validator patch releases, Keycloak's own JARs, and the brotli4j
  decoder it dropped. The `Dockerfile` pins the 26.8.2 image by digest (`sha256:7e66a96e…`, the index
  Quay serves since its rebuild of 19 November).
- **Built and tested against Keycloak 26.8.0** (was 26.7.3; W-5), released 1 October 2026. **Run the
  provider on 26.8.0 or a later 26.8 release**; from 26.7 that is a minor upgrade of the server — every
  node stopped, the database migrated — so read Keycloak's migration notes first. Its security fixes
  include disabled clients no longer reaching a token's `aud` (CVE-2026-93999) and identity-provider
  mappers no longer granting admin roles by default (CVE-2026-12388). Nothing in the provider's own
  code needed to change: the APIs it uses — `HttpClientProvider.getHttpClient()`, the bearer
  authenticator, the realm-resource and protocol-mapper SPIs — are as they were. Of the libraries it
  shares with Keycloak or relocates, the server now ships commons-codec 1.22.1 (relocated, so the
  provider keeps Jena's 1.22.0), and slf4j, Parsson and jboss-logging take patch releases; the POM's
  table says so. 26.8 deprecates a client's *Full Scope Allowed* switch and warns at every token it
  issues for one that has it on, so the demo client now has it off: since R-11 the verifier role is
  read from the user, not the token, and nothing else in the demo needs roles in tokens.
- **Built and tested against Keycloak 26.7.5** on the way (R-14), released 30 September 2026 with
  fourteen security fixes, among them SAML Redirect Binding parameter pollution (CVE-2026-18217),
  CVE-2026-89298 and CVE-2026-88770. The documentation used to say the server "must match" the
  provider's `keycloak.version`, which only discouraged operators from taking patch releases; it now
  asks for the same minor. Of the libraries the provider shares with Keycloak or relocates, only
  Caffeine changed in that server distribution (3.2.3 → 3.2.4, the version the provider bundles anyway).
  A unit test now fails if the `Dockerfile` or `LwsAuthIT`'s fallback image disagrees with
  `keycloak.version`.
- **Built and tested against Keycloak 26.7.4** on the way (was 26.7.3), released 16 September 2026 with six security
  fixes, among them an unauthenticated denial of service through locale caching (CVE-2026-79651) and
  the `impersonation` role reaching a realm administrator (CVE-2026-17526). Run the provider on 26.7.4;
  its only breaking change concerns Authorization Services resource matching, which this provider does
  not use. The libraries the provider shares with Keycloak or relocates are unchanged from 26.7.3 — the
  distribution differs only in Quarkus (3.33.3.1 → 3.33.3.2) and Keycloak's own JARs — so the shading
  and `provided` decisions stand. `LwsAuthIT` now takes its container image from `keycloak.version`.
- **commons-codec is bundled at 1.22.0**, the version Jena 6.2.0 declares. The POM pinned 1.20.0, so
  the pin that exists to stop Maven downgrading Jena's dependencies was downgrading this one. Relocated,
  as before. The POM and README also now say accurately what Keycloak's POMs declare versus what the
  server ships: 26.7.4 bundles commons-codec 1.21.0 and commons-collections4 4.5.0, not the 1.11 and 4.4
  its POMs declare. The bundling decisions are unchanged.
- **Version `0.3.0-SNAPSHOT`.** The JAR is `lws-authn-0.3.0-SNAPSHOT.jar`, so a build of this tree cannot
  be mistaken for the 0.2.0 release (commit `e539362`, tagged `lws-authn-0.2.0` since 6 October — see
  *Versioning*).
  `LwsAuthIT` now takes the JAR's path from Failsafe and CI uploads `target/lws-authn-*.jar`, so neither
  needs editing at the next release.
- The multibase/did:key codec moved from `ssididkey` to a new `did` package, since the self-signed CID
  suite now depends on it; JDK signature verification moved to `jose.JwsSignatures`.

### Build and CI

- **CI** (R-40). Pull-request runs no longer fail on dependency review while the repository's
  dependency graph is off: the job checks for the graph and warns instead. The resolved Maven graph is
  submitted on every push to `master`, so Jena's transitive libraries reach the graph that dependency
  review and Dependabot read. The pinned actions are updated (checkout v7, setup-java v6,
  upload-artifact v7, CodeQL v4, dependency-review v5; all on Node 24), the runner is pinned to
  `ubuntu-24.04`, every job has a timeout, a newer push to a pull request cancels the older run, and
  pushes build `master` only, so a branch with a pull request is no longer built twice.
- **Gson, commons-io and commons-lang3 are relocated** (R-42). They were bundled under their own
  package names — a second copy of packages the server already has, and for commons-io an older one
  (2.20.0, where Jena declares and Keycloak 26.8.0 ships 2.22.0). Now pinned at Jena's versions and
  relocated, like commons-codec and the rest; Error Prone's annotations are no longer bundled. The build
  fails on a bundled library resolved below a version the tree asks for (`requireUpperBoundDeps`), and
  a new `ShadedJarContentsIT` fails on any class bundled unrelocated in a package Keycloak also has.
- **The SBOM describes the JAR** (R-45). `target/bom.json` listed 208 components, about 180 of them
  Keycloak's own libraries, so a scanner reading it would attribute Keycloak's advisories to this
  provider. It now lists the 20 libraries the JAR bundles; protobuf-java, which the JAR never contained,
  is `provided` like the server's other libraries.
- **Licences in the JAR** (R-46). The Docker-built JAR carried no licence at all — `LICENSE` was
  outside the build context, and the shade plugin skips a missing file silently; the build now fails
  instead. The merged NOTICE was headed "Copyright 2006-2026 The Apache Software Foundation", the shade
  plugin's default; it now carries this project's copyright. `META-INF/licenses/` lists every bundled
  library with its licence and includes the texts, among them Dexx Collections' MIT licence and the W3C
  licence of the bundled `cid/v1` JSON-LD context.
- **Demo scripts** (R-48). A failed admin API call now stops the script with Keycloak's answer, where
  it used to print "created…" regardless. Passwords and tokens no longer appear on `curl` or `jq`
  command lines, where `ps` shows them to other users of the machine. JSON is built with `jq`, so a
  value containing a quote no longer breaks it. The user is now `DEMO_USER`: `USERNAME`, which
  Windows sets to the login name, made the scripts create that user under Git Bash. They need curl
  7.76 or later.
- **Docker quickstart** (R-47). `compose.yaml` publishes Keycloak on `127.0.0.1` only: on every
  interface, its `admin`/`admin` bootstrap admin and loopback allow-list were open to the network. The
  `Dockerfile`'s base images are pinned by digest, and Dependabot proposes digest updates; the
  `KEYCLOAK_VERSION` build argument is gone, since Dependabot cannot read a `FROM` line built from one.
- **Build hygiene** (R-49). The build is reproducible (`project.build.outputTimestamp`). A Maven wrapper
  pins Maven 3.9.16 by checksum, and CI uses it. `mvn verify` runs `dependency:analyze`. The manifest
  declares `Multi-Release: true`, so RoaringBitmap's Java 11 class is used. The tests no longer log a
  JUL "LogManager accessed before…" error. Plugins and test libraries are updated, commons-codec is
  bundled at 1.22.1 and jboss-logging is compiled against 3.6.3, the versions Keycloak 26.8.0 ships.
- **Dependabot leaves deliberate pins alone** (R-41): the APIs Keycloak supplies, and minor or major
  updates of the libraries bundled at Jena's version, are ignored, as are JUnit majors.

### Tests

**435 unit tests, 34 in `LwsAuthIT` and 5 in `ShadedJarContentsIT`** (0.2.0 had 144 and 23). Every
rule a verifier applies now has a test that fails when the rule is deleted (R-44), each checked by
breaking the rule: the OpenID rules decided after a fetch, against a local server playing the provider
and the subject's host; the self-signed CID rules at the `verify()` level, and `did:web` resolution,
which had no test at all; every SAML check by name, and the signed-Response branch, which had none;
the access decisions (secret mode, the role, the rate limit's `429` without a challenge) and the shared
checks. `LwsAuthIT` now mints through `SelfIssuedJwts`, verifies ES384, ES512 and all six RSA
algorithms through Keycloak's own providers, and sends a signed SAML Response checked against a
certificate in the request.

**Each suite's own examples are tests** (R-55): the OpenID suite's ID Token and controlled identifier
document, the self-signed CID suite's JWT and document (signed with RFC 7515 Appendix A.3's key, the
one the example document publishes) and the SAML suite's Response, each taken as published, verify;
as printed each fails only for its dates, and each is refused for another authorization server; the
OpenID one is refused, for that alone, without its client in `aud` (R-56).
`keycloak-crypto-default` is a test dependency so that a unit test can build an EC `JsonWebKey` the way
Keycloak does; without Keycloak's `CryptoIntegration` it could not, which is why none had.

Earlier in this cycle: 179 unit tests (from 144), 24 in `LwsAuthIT` (from 23). New: DID syntax, the did:web URL mapping against
the method's own examples, did:key expansion against the did:key Method's worked example, the multibase
codec against the did:key and CID 1.0 test vectors, every CID 1.0 method rule above on both parsing
paths, and did:key credentials verified end to end through the self-signed CID suite for every supported
key type. `LwsAuthIT` gains a did:key credential through `/lws-ssi-cid` (Ed25519 exercising Keycloak's
EdDSA provider), and checks that `/lws-ssi-did-key` answers `404`; the removed suite's own tests went
with it.

**A build without Docker no longer passes CI by skipping the integration test** (R-43).
`-Dlws.authn.requireDocker=true` makes `LwsAuthIT` fail rather than skip when Docker is unavailable;
CI sets it, checks that the integration tests completed with none skipped, and uploads the surefire
and failsafe reports from every run.

### Documentation

The documentation is now a website, <https://ebremer.github.io/lws-authn/>, built from `docs/`.
`INSTALL.md`, `COMPLIANCE.md`, `CHANGELOG.md`, `SECURITY.md` and `CONTRIBUTING.md` moved into `docs/`
and are pages of it, as are the README's reference sections — build and deploy, each suite's
endpoints, configuration, hardening, limitations. The README is now a summary. Each document exists in
one place, so there is one copy of each to keep current.

The walkthroughs and demo scripts no longer end by sending the credential straight to a storage
(R-57). Under the LWS OAuth Profile, a client exchanges the credential at the storage's authorization
server (RFC 8693, `resource` the URL it asked for) and presents the access token it gets. The OpenID
Connect walkthrough shows each step, with the `realm` check the profile added on 15 December 2026.
Presenting the credential itself works only with a server that offers it as an extra mechanism, as
`lws-server` does.

The OpenID Connect walkthrough's Turtle now shows the controlled identifier document as it is served.
The document has named its `OpenIdProvider` service `{CID URL}#openid-provider` since 3 September
2026, but the walkthrough still showed the service as a blank node. Its example of a CID URL you host
yourself is `https://you.example/profile` instead of `…/profile#me`, and the walkthrough now says to
leave out the fragment. CID 1.0 §2.1.1 requires a document's `id` to be the URL it is fetched from.

---

## [0.2.0] — 2026-09-03

Everything below has landed since the `lws-authn-0.1.0` tag (14 June 2026). It is a large change: the
whole repository was reviewed against the current W3C LWS Working Drafts and the specifications they
incorporate by reference, and the security, conformance and robustness findings were closed.

> ### If you are upgrading an existing deployment, read this section
>
> Four changes will break a working integration. None can be avoided by not configuring anything —
> the defaults themselves changed, deliberately, because the old defaults were unsafe.

### ⚠ Breaking

- **The four `…/verify` endpoints now require the caller to authenticate** (P0-3). Previously anonymous.
  Verification is expensive out of proportion to the request — a single POST makes the server
  dereference a URL the caller chose, run Discovery against it and fetch its JWKS, all *before* the
  signature is known good, because that is the order the cold-trust algorithm requires. Open to
  anonymous callers that is request amplification, a network-probe oracle and a cheap denial of service.
  - Default mode is `bearer`: present a Keycloak access token for the realm.
  - `LWS_AUTHN_VERIFY_ACCESS=public` restores the previous behaviour exactly, for a deployment where
    the endpoints are already unreachable from the internet.
  - Rate limiting (60/min per caller) applies in every mode, including `public`.
- **`Authorization` means the caller's credential, not the credential under test** — except in
  `public` mode, where it still falls back to the old meaning. **Send the credential being verified in
  the `credential` form field.** If you were passing it as `Authorization: Bearer …`, either move it to
  the body or set `public` explicitly.
- **A rejected credential is now `200` with `"valid": false`, not `401`** (P3-1). RFC 9110 §15.5.2
  requires a `401` to carry a `WWW-Authenticate` challenge, and the status said the wrong thing anyway:
  the request *was* authorized and the server answered it. `401`/`403` now mean only "you may not use
  this endpoint" and always carry a challenge. **Read `valid`, not the status.**
- **Validation got stricter, so credentials that used to pass may now fail** (P1, P2). Each of these
  was a `MUST` that was not enforced:
  - OpenID: `azp` is required; a missing LWS client identifier now fails closed.
  - Self-signed CID and `did:key`: `iat` is required; `exp` is required (a missing `exp` used to mean
    "never expires", making a captured token replayable forever); a non-empty `crit` header is refused.
  - `did:key`: the identifier must be **canonically encoded** — the decoded key is re-encoded and must
    reproduce it, so one key cannot have two identifiers.
  - Self-signed CID: a verification method is usable only if it is a `JsonWebKey` the subject
    **controls**, and its `alg` is pinned to the published key.
  - SAML: `<Issuer>` is required; `<samlp:Status>`, the IdP certificate's own validity, and the bearer
    `<SubjectConfirmationData>` (method, `Recipient`, `NotOnOrAfter`) are all checked.
  - All suites: the `typ` header, when present, must name a JWT.

### Added

- **A real configuration surface** (P3-6). Every tunable is read from the provider's `Config.Scope`,
  then a system property, then an environment variable, then a compiled-in default: the SSRF
  allow-list, outbound timeout and response cap, clock skew, CID cache lifetime and rate limit, a
  deployment-wide required `audience`, and an `enabled` flag that a **realm attribute** can override
  per realm. Full table in `README.md`; deployment guidance in `INSTALL.md` step 9e. Every environment
  variable that worked before still works.
- **Audience binding.** Every `/verify` accepts an `audience` parameter, and the OpenID one a
  `client_id` that turns on OpenID Connect Core §3.1.3.7 steps 3–5 — what stops a token minted for one
  relying party being replayed at another. A deployment can require an audience for every request
  rather than trusting each caller to pass the optional parameter.
- **`did:key` P-384 and P-521**, alongside Ed25519 and P-256. Curve parameters now come from the JDK
  instead of hand-transcribed constants.
- **Proper JSON-LD processing** (P2-1). Controlled identifier documents go through Jena's JSON-LD 1.1
  reader, so a conforming document from any implementation verifies whatever shape it is written in —
  aliased terms, an `@graph` wrapper, referenced rather than embedded verification methods. Contexts
  resolve from copies **bundled in the JAR**, never fetched.
- **Cacheable, properly negotiated identity documents** (P2-2/3/4). `cid/{userId}` honours `Accept`
  q-values, answers `406` when nothing on offer is acceptable, and carries `Vary`, `ETag` and
  `Cache-Control`.
- `SECURITY.md`, `CONTRIBUTING.md`, this changelog, and SPDX headers on every source file (P6-6, P6-7).
- CI hardening (P5-5): least-privilege `permissions`, actions pinned by commit SHA, CodeQL,
  dependency review, Dependabot, SBOM upload, and a JDK 25 job asserting the class files are still
  Java 21.

### Fixed

- **SSRF is enforced at name resolution, not in front of it** (P0-5). `SsrfGuard` is installed as the
  DNS resolver of the verifiers' own HTTP client, so the addresses approved are exactly the addresses
  connected to — closing the DNS-rebinding window between check and connect. That client also disables
  redirect following outright, rather than depending on
  `spi-connections-http-client-default-allow-redirects` staying `false` (P0-6).
- **Verify responses no longer leak internal detail** (P0-4): no upstream status codes, resolved
  addresses or exception text. Rejections carry a `traceId`; the detail is logged at `DEBUG`.
- **Private key material is never published** (P0-1). A `lws_jwk` value carrying `d`, `p`, `q`, `dp`,
  `dq`, `qi`, `k`, `oth`, or a `kty` of `oct`, is refused outright and logged — not trimmed, because
  the key is already compromised and quietly serving its public half would hide that.
- **SAML signature wrapping and XXE** (P0-7/8): claims are read only from the cryptographically covered
  assertion, located by direct-child navigation; DTDs are disallowed independently of any caller
  configuration.
- **A `kid` is percent-encoded into the verification method's IRI fragment** (P3-3). A `kid` containing
  a space or `#` used to produce an IRI Jena refuses to serialize, returning `500` for the whole
  document — including every other key on that user. Every method now has the `id` CID 1.0 requires.
- **Unrecognised content types are refused, not parsed as Turtle** (P3-5), so an HTML error page no
  longer comes back as a misleading Turtle syntax error.
- **Every non-result response body is serialized rather than concatenated** (P3-2), with one shape —
  `{"error", "error_description"}` — across every endpoint and status.
- **The shaded JAR ships what it should** (P4). Libraries Keycloak already provides are no longer
  bundled unrelocated; where Jena needs a newer version it is bundled *and relocated*. This was found
  by the integration test, which caught a packaging change that broke Jena's Turtle writer.
- A trailing-whitespace CID URL attribute is trimmed before it becomes the `sub` claim.

### Testing

144 unit tests (21 before this work) and 23 in `LwsAuthIT` against a real Keycloak 26.7.3 container
(10 before). Roughly half the integration tests now assert a *rejection*: a verifier that wrongly
rejects gets reported by its users, and one that wrongly accepts does not.

---

## [0.1.0] — 2026-06-14

First release. All four LWS 1.0 authentication suites as Keycloak 26 providers: OpenID Connect,
Self-signed Controlled Identifier, SAML 2.0, and self-signed `did:key` — with the CID URL `sub` protocol
mapper, hosted controlled identifier documents for the two suites that need them, and a verifier for
each suite.

---

## Versioning

**0.2.0 was the first release whose version actually identified it.** Until that release `pom.xml` read
`0.1.0` while the `lws-authn-0.1.0` tag pointed at the first commit, so the JAR the tree produced was
*named* `lws-authn-0.1.0.jar` without being the 0.1.0 release — harmless while the only consumer was
the author, a trap the moment two builds existed on one machine. Since 0.2.0 the build produces
`lws-authn-<version>.jar` — `lws-authn-0.2.0.jar` for that release, `lws-authn-0.3.0-SNAPSHOT.jar` for
this tree — so a deployed artifact can be identified by its filename again.

**Identifying an already-deployed instance**, which by definition predates this fix and is named
`lws-authn-0.1.0.jar` whichever code it holds: send an anonymous `POST …/verify`. A `401` carrying a
`WWW-Authenticate` header is 0.2.0; a verification result is the older code.

Tag each release commit `lws-authn-<version>` so the tag, the POM and the JAR filename agree: 0.1.0 is
`cf0c06b`, 0.2.0 is `e539362` (tagged on 6 October 2026, R-50).

[Unreleased]: https://github.com/ebremer/lws-authn/compare/lws-authn-0.2.0...HEAD
[0.2.0]: https://github.com/ebremer/lws-authn/compare/lws-authn-0.1.0...lws-authn-0.2.0
[0.1.0]: https://github.com/ebremer/lws-authn/releases/tag/lws-authn-0.1.0
