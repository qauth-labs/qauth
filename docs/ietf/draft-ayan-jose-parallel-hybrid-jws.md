---
title: Parallel Hybrid Signatures for JSON Web Signature (JWS)
abbrev: Parallel Hybrid JWS
docname: draft-ayan-jose-parallel-hybrid-jws-00
category: std
ipr: trust200902
submissiontype: IETF
area: Security
workgroup: JSON Object Signing and Encryption
v: 3
pi:
  tocdepth: 2
  sortrefs: true
keyword:
- JOSE
- JWS
- post-quantum
- hybrid signature
- ML-DSA
- backward compatibility
venue:
  group: JSON Object Signing and Encryption
  type: Working Group
  mail: jose@ietf.org
  arch: https://mailarchive.ietf.org/arch/browse/jose/
# The author's name and address are added where this source is kept
# (qauth-labs/ietf-drafts); the QAuth repository keeps personal names out.
author:
- org: QAuth Labs
normative:
  RFC4648: null
  RFC7515: null
  RFC7517: null
  RFC7519: null
  RFC7662: null
  RFC8037: null
  RFC9964: null
  FIPS204:
    title: Module-Lattice-Based Digital Signature Standard
    author:
    - org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: '204'
      DOI: 10.6028/NIST.FIPS.204
    target: https://doi.org/10.6028/NIST.FIPS.204
informative:
  RFC6265: null
  RFC6750: null
  RFC7942: null
  RFC8141: null
  RFC8414: null
  RFC8725: null
  RFC9068: null
  RFC9110: null
  RFC9794: null
  RFC9864: null
  RFC9955: null
  RFC10073: null
  I-D.ietf-jose-pq-composite-sigs:
    title: PQ/T Hybrid Composite Signatures for JOSE and COSE
    author:
    - ins: L. Prabel
      name: Lucas Prabel
    - ins: S. Sun
      name: Sun Shuzhou
    - ins: J. Gray
      name: John Gray
    - ins: T. Reddy
      name: Tirumaleswar Reddy.K
    date: '2026-11-23'
    seriesinfo:
      Internet-Draft: draft-ietf-jose-pq-composite-sigs-07
    target: https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07
    override: true
  QAUTH:
    title: QAuth, an OAuth 2.1 and OpenID Connect authorization server
    author:
    - org: QAuth Labs
    date: 2026
    target: https://github.com/qauth-labs/qauth

--- abstract

This document defines a backward-compatible way to add a post-quantum
signature to a JSON Web Signature (JWS). The JWS stays an ordinary JWS
signed with a traditional algorithm, so verifiers deployed today accept
it unchanged. Its protected header names a version of this construction,
a post-quantum algorithm and a post-quantum key, and a second signature
with that algorithm over the same JWS Signing Input travels detached
from the JWS. A verifier that implements this document checks both
signatures, and the signed header lets it detect a removed post-quantum
signature. The document defines the header parameters, the signing and
verification rules, the publication of the post-quantum key as an AKP
JSON Web Key, and a profile that delivers the detached signature through
OAuth 2.0 Token Introspection.

--- middle

# Introduction

A cryptographically relevant quantum computer (CRQC) would let an
attacker recover the private key of a traditional signature algorithm
such as Ed25519 or ECDSA from its public key, and so forge any JWS
{{RFC7515}} signed with it. Post-quantum signature algorithms such as
ML-DSA {{FIPS204}} resist that attack, and {{RFC9964}} defines how JOSE
uses them. A signer that wants to protect what it signs against a
future CRQC, while the maturity of the new algorithms is still being
established, combines a traditional and a post-quantum signature: a
PQ/T hybrid signature in the terms of {{RFC9794}}.

The composite construction of {{RFC10073}}, brought to JOSE by
{{I-D.ietf-jose-pq-composite-sigs}}, does this with one new `alg` value
and one signature value that holds both component signatures. A JWS
signed that way is not verifiable by a verifier that implements only the
traditional algorithm: the `alg` value is unknown to it, and it rejects
the JWS. An issuer of tokens such as OAuth access tokens {{RFC9068}}
can therefore move to the composite construction only once every
verifier of its tokens has moved first.

This document defines the other order. The issuer keeps signing an
ordinary JWS with the traditional algorithm, which every existing
verifier accepts. It also signs the same JWS Signing Input with a
post-quantum algorithm, and delivers that signature next to the JWS
rather than inside it. Three protected header parameters, covered by
both signatures, say that the post-quantum signature exists, which
algorithm made it and which key verifies it. Verifiers move to checking
the post-quantum signature at their own pace; while they do, the signed
header lets each of them detect that a post-quantum signature was
removed.

The construction is a parallel hybrid: two independent signatures over
one message. It gives up the cryptographic binding of a composite
signature in exchange for compatibility. {{security}} says what that
costs, and {{composite}} relates the two constructions.

This document specifies the construction for the JWS Compact
Serialization ({{Section 3.1 of RFC7515}}), the serialization of JSON
Web Tokens {{RFC7519}}. It defines one post-quantum algorithm, ML-DSA-65
{{RFC9964}}, and one way to deliver the detached signature, OAuth 2.0
Token Introspection {{RFC7662}}.

The header parameter names and the version identifier this revision
uses are those of one deployed implementation {{QAUTH}}. They are not
registered: until IANA registers them, they are Private Header Parameter
Names ({{Section 4.3 of RFC7515}}) of that implementation
({{iana}}).

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms "JWS", "JOSE Header", "JWS Protected
Header", "JWS Payload", "JWS Signature", "JWS Signing Input" and "JWS
Compact Serialization" of {{RFC7515}}, "JWK" and "JWK Set" of {{RFC7517}},
and "traditional algorithm", "post-quantum algorithm", "component
algorithm" and "PQ/T hybrid digital signature" of {{RFC9794}}.
`BASE64URL` is the base64url encoding of {{Section 5 of RFC4648}}
with the padding omitted, as {{Section 2 of RFC7515}} defines it. The document also uses these terms:

Traditional JWS:
: An ordinary JWS, signed with a traditional algorithm named by its
  `alg` header parameter.

Detached signature:
: The signature value of the post-quantum algorithm over the JWS
  Signing Input of a traditional JWS, encoded with BASE64URL. It is not
  part of the JWS Compact Serialization.

Parallel hybrid JWS:
: A traditional JWS whose JWS Protected Header carries the header
  parameters of {{header}}, together with its detached signature.

Post-quantum assertion:
: The presence of any of the header parameters of {{header}} in a JWS
  Protected Header. A JWS that carries one asserts that a detached
  signature exists for it.

Parallel-aware verifier:
: A verifier that implements this document.

Traditional verifier:
: A verifier that implements only {{RFC7515}} and the traditional
  algorithm. It ignores the header parameters of {{header}}.

# The Parallel Hybrid JWS {#scheme}

A parallel hybrid JWS is made of a traditional JWS and a detached
signature. The JWS is unchanged in form: its `alg` names the traditional
algorithm, and its JWS Signature is the traditional signature. Its JWS
Protected Header adds the header parameters of {{header}}. The detached
signature is computed with the post-quantum algorithm over the same JWS
Signing Input, so both signatures cover the same bytes, including the
header parameters that name the post-quantum algorithm and key.

~~~ ascii-art
   JWS Protected Header        JWS Payload
   {"alg":"EdDSA",             {"iss":...,
    "kid":"ed-1",               "sub":...,
    "pqc_ver":"urn:...",        ...}
    "pqc_alg":"ML-DSA-65",
    "pqc_kid":"ml-1"}
          |                          |
          +------------+-------------+
                       |
             JWS Signing Input
      BASE64URL(header) || '.' || BASE64URL(payload)
               |                       |
      Ed25519 (key "ed-1")   ML-DSA-65 (key "ml-1")
               |                       |
          JWS Signature        detached signature
               |                       |
      part of the compact JWS   delivered out of band
~~~
{: title="The two signatures of a parallel hybrid JWS"}

## Header Parameters {#header}

The following header parameters make the post-quantum assertion. They
MUST be integrity protected; in the JWS Compact Serialization every
header parameter is. They MUST NOT be listed in the `crit` header
parameter ({{Section 4.1.11 of RFC7515}}): a traditional verifier would
then reject the JWS, which is what this construction exists to avoid.

`pqc_ver`:
: The version of this construction that the JWS follows: what the
  detached signature covers, how it is encoded and the rules of
  {{verification}}. A string. This revision defines one value,
  `urn:qauth:jws:parallel-hybrid:v1-rc.0`. A later revision that changes
  any of those rules defines a new value. The value is case-sensitive
  and compared as a string.

`pqc_alg`:
: The post-quantum algorithm of the detached signature, as a value of
  the IANA "JSON Web Signature and Encryption Algorithms" registry. A
  string. This revision defines its use with one value, `ML-DSA-65`
  {{RFC9964}}. Like the `alg` values of {{RFC9864}}, the value names the
  whole signing operation, so no other parameter is needed.

`pqc_kid`:
: The key ID ({{Section 4.5 of RFC7517}}) of the post-quantum key in the
  issuer's JWK Set. A string. It is REQUIRED when that set holds more
  than one key for `pqc_alg`, and RECOMMENDED otherwise: a JWS without it
  cannot be verified once the issuer publishes a second key for
  `pqc_alg`, which a key rotation does ({{keys}}).

A JWS that carries any of these parameters MUST carry `pqc_ver` and
`pqc_alg`: the assertion is binding as a whole ({{verification}}).

## Signing {#signing}

A signer produces a parallel hybrid JWS as follows:

1. Build the JWS Protected Header with `alg` naming the traditional
   algorithm, the `kid` of the traditional key where the signer uses
   one, and the header parameters of {{header}}.

2. Produce the JWS as {{Section 5.1 of RFC7515}} specifies, with the
   traditional algorithm and key.

3. Sign the JWS Signing Input, the ASCII bytes of the JWS Compact
   Serialization up to but not including its second period, with the
   post-quantum algorithm and key. For ML-DSA-65 this is ML-DSA.Sign of
   {{FIPS204}} with the context string set to the empty string, as
   {{Section 5 of RFC9964}} requires. Hedged signing, the default of
   {{FIPS204}}, is RECOMMENDED.

4. Encode the signature value with BASE64URL. The result is the detached
   signature.

5. Deliver the JWS as usual, and the detached signature by a mechanism
   of {{transport}}.

The signer MUST NOT produce a detached signature for a JWS whose
protected header carries no post-quantum assertion: nothing a verifier
can trust would vouch for that signature, and a parallel-aware verifier
ignores it (step 2 of {{verification}}).

## Verification {#verification}

A parallel-aware verifier has a policy that says, for each issuer,
whether it requires a post-quantum signature. It verifies a JWS as
follows, and stops at the first step that fails:

1. Validate the JWS as {{Section 5.2 of RFC7515}} specifies, with the
   traditional algorithm and key, and apply the checks its application
   requires, such as those of {{RFC7519}} and {{RFC8725}} for a JWT. If
   this fails, reject the JWS.

2. If the JWS Protected Header carries none of `pqc_ver`, `pqc_alg` and
   `pqc_kid`, the JWS makes no post-quantum assertion. If the policy
   requires a post-quantum signature, reject the JWS; otherwise accept it
   as a traditional JWS. A detached signature received for such a JWS
   MUST be ignored: it cannot satisfy a policy that requires one. Every
   later step applies only to a JWS that makes a post-quantum assertion,
   whatever the policy says.

3. If `pqc_ver` is absent, or is not a value the verifier implements,
   reject the JWS. A verifier MUST NOT treat an unknown version as the
   absence of an assertion: the signer asserted rules that the verifier
   cannot check.

4. If `pqc_alg` is absent, or names an algorithm the verifier does not
   implement for this construction, reject the JWS.

5. Obtain the detached signature ({{transport}}). If none is available,
   or it is empty, reject the JWS.

6. If the mechanism that delivered the detached signature also reported
   its algorithm, and that algorithm differs from `pqc_alg`, reject the
   JWS. The reported algorithm is never used in place of `pqc_alg`.

7. Find the post-quantum key in the issuer's JWK Set, the set that
   provides its traditional keys. When `pqc_kid` is present, it MUST be
   a string, and the key is the one JWK with that `kid` whose `kty` is
   `AKP` and whose `alg` equals `pqc_alg`. When `pqc_kid` is absent, the
   key is the one JWK of the set whose `kty` is `AKP` and whose `alg`
   equals `pqc_alg`. If no such key exists, or more than one does,
   reject the JWS. The verifier MUST NOT try several keys in turn.

8. Verify the detached signature, decoded from BASE64URL, over the JWS
   Signing Input with the key found in step 7. For ML-DSA-65 this is
   ML-DSA.Verify of {{FIPS204}} with the empty context string. If the
   signature does not verify, reject the JWS.

9. Accept the JWS.

A verifier SHOULD reject a detached signature whose length differs from
the signature length of `pqc_alg` (3309 octets for ML-DSA-65) before it
runs step 8.

Step 2 is what keeps a traditional verifier and a parallel-aware one
apart. A traditional verifier stops after step 1 and accepts a parallel
hybrid JWS as an ordinary JWS. A parallel-aware verifier never does that
for a JWS that makes a post-quantum assertion, even when its policy does
not require one: the signed header tells it that a detached signature
was made, and a missing or failing one is evidence of tampering, not a
reason to fall back.

# Key Publication {#keys}

The issuer publishes its post-quantum public key as an AKP JWK
({{Section 3 of RFC9964}}) in the same JWK Set as its traditional keys,
for example at the `jwks_uri` of its authorization server metadata
{{RFC8414}}. The key MUST carry `alg` with the value of `pqc_alg`, and
SHOULD carry `use` with the value `sig` and a `kid` unique in the set.
It MUST NOT carry `priv`.

~~~ json
{
  "keys": [
    {"kty": "OKP", "crv": "Ed25519", "x": "...",
     "kid": "ed-1", "use": "sig", "alg": "EdDSA"},
    {"kty": "AKP", "alg": "ML-DSA-65", "pub": "...",
     "kid": "ml-1", "use": "sig"}
  ]
}
~~~
{: title="A JWK Set with a traditional and a post-quantum key"}

A traditional verifier is not affected by the AKP key: a JWK Set
consumer ignores keys whose `kty` it does not understand
({{Section 5 of RFC7517}}), and selects the traditional key by `kid` and
`alg`.

The post-quantum key MUST be used only for detached signatures of this
construction. In particular, it MUST NOT also be a component of a
composite key ({{RFC10073}}); the composite construction forbids that
reuse in any case.

To rotate the post-quantum key, the issuer publishes the new key, waits
until verifiers have fetched it, signs with it, and removes the old key
once no unexpired JWS names it. `pqc_kid` is REQUIRED while both keys
are in the set ({{header}}).

# Delivering the Detached Signature {#transport}

The detached signature is not part of the JWS Compact Serialization. It
travels by a separate mechanism, for three reasons:

* A traditional verifier receives exactly the JWS it receives today, so
  nothing in its parsing or size limits changes.

* The detached signature is large ({{size}}): it does not fit where
  tokens commonly travel, such as cookies and URLs.

* A verifier that does not check the post-quantum signature never has
  to receive it.

A delivery mechanism MUST bind each detached signature to its JWS, so
that a verifier never pairs a detached signature with another JWS. A
binding error is not a security failure, since such a pair fails step 8
of {{verification}}, but it makes a valid JWS fail.

This document defines one mechanism, for OAuth access tokens. Others,
such as a member of the token response or a separate HTTP field, are
left to other documents ({{open-issues}}).

## OAuth 2.0 Token Introspection {#introspection}

A resource server that receives an access token as a JWS can ask the
authorization server about it with Token Introspection {{RFC7662}}. For
a token whose JWS Protected Header makes a post-quantum assertion, an
authorization server that implements this profile adds two members to
an introspection response whose `active` member is `true`:

`pqc_signature`:
: The detached signature of the token, as a string.

`pqc_alg`:
: The value of `pqc_alg` in the token's JWS Protected Header, as a
  string.

The authorization server keeps the detached signature from the moment
it issues the token until the token expires, keyed by the token. It
returns these members only for the token the request names, so the
introspection request binds the detached signature to its JWS.

~~~ http-message
HTTP/1.1 200 OK
Content-Type: application/json

{
  "active": true,
  "iss": "https://as.example.com",
  "sub": "throwaway-test-subject",
  "client_id": "throwaway-test-client",
  "exp": 1796289765,
  "pqc_signature": "g0e4CKA...",
  "pqc_alg": "ML-DSA-65"
}
~~~
{: title="An introspection response with a detached signature (signature shortened)"}

The resource server then runs the steps of {{verification}} on the
token, with the detached signature from the response. The response's
`pqc_alg` is the algorithm reported by the delivery mechanism of
step 6.

An introspection response is already the authorization server's
judgment on the token, sent over a channel the resource server
authenticates. The detached signature adds what that channel does not
give: a signature by the issuer that the resource server checks itself,
which an attacker who can impersonate the authorization server to the
resource server, for example by breaking the traditional algorithm of
its TLS certificate, still cannot produce. That protection holds only as
far as the issuer's JWK Set is protected the same way ({{key-auth}}).

A resource server that validates the JWS locally, and does not
introspect, is a traditional verifier for the purposes of this document.

# Size {#size}

Post-quantum signatures are large. The signature of ML-DSA-65 is 3309
octets, so its detached signature is 4412 characters. The Ed25519
signature of the traditional JWS is 64 octets, 86 characters.

| Signature  | Octets | BASE64URL characters |
| :--------- | -----: | -------------------: |
| Ed25519    |     64 |                   86 |
| ML-DSA-44  |   2420 |                 3227 |
| ML-DSA-65  |   3309 |                 4412 |
| ML-DSA-87  |   4627 |                 6170 |
{: title="Signature sizes"}

The header parameters of {{header}} make the JWS a little longer: in the
implementation of {{implementation}}, a representative OAuth access
token is 802 characters long with them, and the `pqc_ver` parameter
with the value of this revision accounts for 66 of those.

Carried in the JWS, the post-quantum signature would make such a token
about 5200 characters long. That exceeds the 4096 octets a user agent
must at least support for a cookie ({{Section 6.1 of RFC6265}}), and the
limits many deployments put on URLs. It uses most of the 8 kilobytes
that many servers allow for a whole HTTP header section
({{Section 5.4 of RFC9110}} sets no limit, and servers set their own),
where a bearer token travels in the `Authorization` field
{{RFC6750}}. Keeping the signature detached keeps the token the size of
a traditional JWS in every place it travels; only a verifier that checks
the post-quantum signature fetches the 4412 characters.

# Relation to Composite Signatures {#composite}

{{I-D.ietf-jose-pq-composite-sigs}} (revision -07, 23 November 2026)
registers JOSE `alg` values, such as `ML-DSA-44-Ed25519` and
`ML-DSA-65-ES256`, for the Composite ML-DSA algorithms of {{RFC10073}}.
A composite JWS has one `alg` and one JWS Signature that holds both
component signatures, computed over a message representative that binds
them to the composite algorithm, and its key is one AKP JWK that holds
both component public keys.

The two constructions answer different questions:

* A composite JWS cannot be verified by a traditional verifier, which
  does not know its `alg` and rejects it ({{Section 5.2 of RFC7515}}). A
  parallel hybrid JWS is a traditional JWS. An issuer can sign parallel
  hybrid JWSs before any verifier is ready for them; it can sign
  composite JWSs only for verifiers that are.

* A composite signature is verified as one: a verifier cannot accept it
  having checked only one component. In the parallel construction, the
  verifier chooses whether to check the post-quantum signature, and
  downgrade resistance is a property of its policy ({{downgrade}}).

* In the terms of {{RFC9955}}, the composite construction puts the
  artifact of hybridization in the signature value. The parallel
  construction puts it in the signed message, the JWS Protected Header;
  that is weak non-separability ({{Section 1.3.3 of RFC9955}}), the
  example that section gives of a signed message stating that it must be
  hybrid-signed. Each component signature here verifies on its own, by
  design: that is the backward compatibility of
  {{Section 1.3.5 of RFC9955}}.

* A composite JWS carries both signatures in every place it travels. A
  parallel hybrid JWS carries one ({{size}}).

The constructions do not compete. A deployment can sign parallel hybrid
JWSs while its verifiers move, and composite JWSs once all of them
have. The keys stay separate: a post-quantum key of this construction is
a plain ML-DSA key of {{RFC9964}}, not a composite key ({{keys}}).

Two other constructions were set aside. The JWS JSON Serialization
({{Section 7.2.1 of RFC7515}}) carries several signatures natively, but
JSON Web Tokens use the JWS Compact Serialization only
({{Section 1 of RFC7519}}). A nested JWS, a post-quantum JWS over a
traditional one, changes the outer `alg` and so fails a traditional
verifier, as a composite does.

# Implementation Status {#implementation}

Note to the RFC Editor: please remove this section, and the reference
to {{RFC7942}}, before publication.

This section records the status of known implementations of the
protocol defined by this specification at the time of posting of this
Internet-Draft, and is based on a proposal described in {{RFC7942}}.

QAuth {{QAUTH}}:
: An open-source OAuth 2.1 and OpenID Connect authorization server,
  under the Apache License 2.0. It signs OAuth access tokens as
  parallel hybrid JWSs with Ed25519 and ML-DSA-65, publishes the AKP
  key in its JWK Set, delivers detached signatures through the
  introspection profile of {{introspection}}, and has a library verifier
  for the rules of {{verification}}, which no endpoint of the server
  calls yet. The feature is off by default. The
  test vectors of {{vectors}} come from it. Besides its own verifier,
  two further ML-DSA-65 implementations check them, OpenSSL and a
  second native library, neither of which signed them.

# Security Considerations {#security}

The security considerations of {{RFC7515}}, {{RFC7517}}, {{RFC7519}},
{{RFC8725}} and {{RFC9964}} apply, as do those of {{FIPS204}} for
ML-DSA and of {{RFC8037}} for Ed25519.

## Stripping {#stripping}

An attacker who removes the detached signature, or keeps it from the
verifier, leaves a traditional JWS whose signed header still makes a
post-quantum assertion. A parallel-aware verifier rejects it
(step 5 of {{verification}}). Removing the assertion itself changes the
JWS Signing Input, so the traditional signature fails, unless the
attacker can forge the traditional algorithm ({{downgrade}}).

## Downgrade Resistance Is a Verifier Policy {#downgrade}

The header parameters of {{header}} are not critical, by design. A
traditional verifier ignores them and accepts a parallel hybrid JWS on
its traditional signature alone. Against an attacker who can forge the
traditional algorithm, such as one with a CRQC, that verifier has no
post-quantum protection: the attacker signs a JWS of its own choosing,
with or without the header parameters.

A parallel-aware verifier is protected against that attacker only for
the issuers for which its policy requires a post-quantum signature. The
attacker can forge a traditional JWS with no post-quantum assertion,
which step 2 of {{verification}} accepts unless the policy requires one.
A verifier that needs post-quantum assurance MUST therefore require it
by policy for the issuers it trusts to provide it, and MUST NOT infer
the requirement from the tokens it receives. Against an attacker who
cannot forge the traditional algorithm, the signed header alone
protects every parallel-aware verifier: the attacker can neither remove
the assertion nor make an unasserted token look asserted.

This is the difference from a composite signature, whose verifier
cannot accept one component alone ({{composite}}). It is the price of
compatibility with traditional verifiers.

## Mixing Signatures Between Tokens {#mixing}

The detached signature covers the whole JWS Signing Input, including
the payload. A detached signature made for one JWS does not verify for
another, even one by the same issuer and key with the same header. A
delivery mechanism that pairs signatures with the wrong JWS makes valid
tokens fail; it cannot make an invalid one pass.

## Key Substitution {#key-substitution}

Both signatures cover `pqc_alg` and `pqc_kid`. An attacker who cannot
forge the traditional algorithm cannot change which key or algorithm
the verifier uses. The verifier takes both from the signed header only,
never from the delivery mechanism (step 6 of {{verification}}), and
verifies with the one key `pqc_kid` names, never with each key of the
set in turn (step 7). A signature by another key of the same issuer is
therefore rejected.

## Authenticity of the Post-Quantum Key {#key-auth}

The post-quantum signature protects against a CRQC only if the
verifier's copy of the post-quantum key does. A JWK Set fetched over a
channel whose authentication rests on a traditional algorithm, such as
TLS with an ECDSA or RSA certificate, can be replaced by an attacker
who breaks that algorithm, and the replaced set can hold a post-quantum
key of the attacker's choosing. Verifiers that need post-quantum
assurance need the key itself delivered with it: over a channel
authenticated with a post-quantum or PQ/T hybrid algorithm, by
configuration, or by pinning it. The same holds for the channel of the
introspection profile ({{introspection}}).
{{Section 6.2 of I-D.ietf-jose-pq-composite-sigs}} makes the same
observation for composite keys.

## Unknown Versions {#unknown-versions}

A verifier rejects a JWS whose `pqc_ver` it does not implement
(step 3 of {{verification}}), rather than accepting it as a traditional
JWS. Treating it as unasserted would let a JWS that asserts a newer
construction be accepted with no post-quantum check at all. The cost is
that an issuer who moves to a new version breaks parallel-aware
verifiers that have not moved, while traditional verifiers are not
affected. An issuer SHOULD therefore keep signing the version its
verifiers implement until they implement the new one.

## Uniqueness and Replay {#uniqueness}

Hedged ML-DSA signing makes a new detached signature each time the same
input is signed. Neither the JWS Signature nor the detached signature is
an identifier of the token; use a signed claim such as `jti`
({{Section 4.1.7 of RFC7519}}). The detached signature does not change
the replay properties of the JWS, which rest on its claims.

## When the Protection Matters {#timing}

A signature is threatened by a CRQC only once one exists: unlike
encrypted data, a signed token cannot be recorded now and forged later
into something that was valid then. For short-lived tokens, the value
of this construction is that verifiers can check post-quantum
signatures, and issuers can require them, before a CRQC exists, without
first breaking every traditional verifier.

# IANA Considerations {#iana}

This revision asks nothing of IANA. The names `pqc_ver`, `pqc_alg` and
`pqc_kid`, and the introspection members `pqc_signature` and `pqc_alg`,
are private names of one implementation until IANA registers them, and
an implementation that uses them before then risks collisions
({{Section 4.3 of RFC7515}}). Should this document advance, it will ask
for the registrations below, possibly under other names.

## JSON Web Signature and Encryption Header Parameters

To be added to the "JSON Web Signature and Encryption Header Parameters"
registry established by {{RFC7515}}:

| Header Parameter Name | Header Parameter Description | Header Parameter Usage Location(s) | Change Controller | Specification Document(s) |
| :-------------------- | :--------------------------- | :--------------------------------- | :---------------- | :------------------------ |
| `pqc_ver`             | Parallel hybrid version      | JWS                                | IETF              | {{header}} of this document |
| `pqc_alg`             | Parallel hybrid algorithm    | JWS                                | IETF              | {{header}} of this document |
| `pqc_kid`             | Parallel hybrid key ID       | JWS                                | IETF              | {{header}} of this document |
{: title="Header parameters to be registered"}

## OAuth Token Introspection Response

To be added to the "OAuth Token Introspection Response" registry
established by {{RFC7662}}:

| Name            | Description                              | Change Controller | Specification Document(s) |
| :-------------- | :--------------------------------------- | :---------------- | :------------------------ |
| `pqc_signature` | Detached post-quantum signature          | IETF              | {{introspection}} of this document |
| `pqc_alg`       | Algorithm of the detached signature      | IETF              | {{introspection}} of this document |
{: title="Introspection response members to be registered"}

## The Version Identifier

The value `urn:qauth:jws:parallel-hybrid:v1-rc.0` is in a namespace
of the implementation that defined it, which is not a registered URN
namespace ({{RFC8141}}). Should this document advance, it will define
its own value for `pqc_ver`, in a registered namespace or a new
registry, and verifiers will accept both values for as long as tokens
signed with the earlier one are valid.

--- back

# Test Vectors {#vectors}

The test vectors below were produced by the implementation of
{{implementation}}, from throwaway keys derived from fixed seeds, and
checked with its own verifier and with an independent ML-DSA-65
implementation. The complete set of 22 cases, in a machine-readable
form, is the file `test-vectors/pqc/parallel-hybrid-jws.json` of
{{QAUTH}}; this appendix gives its keys, one case in full, and the
outcome of every case.

Values are wrapped at 64 characters for display; the line breaks are
not part of the values.

## Keys {#vector-keys}

The private keys are derived from 32-octet seeds, each the SHA-256
digest of an ASCII label. The Ed25519 private key is the seed itself
({{RFC8037}}). The ML-DSA-65 private key is the seed `priv` of
{{Section 4 of RFC9964}}, expanded by ML-DSA.KeyGen_internal of
{{FIPS204}}.

<!-- begin vectors:keys -->

~~~
kid:   throwaway-test-parallel-hybrid-ed25519-1
kty:   OKP, crv: Ed25519, alg: EdDSA
label:
  qauth test-vectors throwaway parallel-hybrid ed25519 key 1
seed (hexadecimal):
  86fba617e54f1fb8baf91b936744a468e54f4f39f67ae206bec2cb81ef41bbaf
x:
  FlxOEWhYBLskpqFY1t48AszCK5sf566yXVh7LFagAlE
~~~

~~~
kid:   throwaway-test-parallel-hybrid-ml-dsa-65-1
kty:   AKP, alg: ML-DSA-65
label:
  qauth test-vectors throwaway parallel-hybrid ml-dsa-65 key 1
seed (hexadecimal):
  6424bfb84faea14e703b38531ee91e5bb2aa26c378451b3555af8d778374e444
pub:
  O8dniroG0jaO6uOr6GDiP0nfrw_fEE2ICRrwTYxs-Z-_WLl2l0gULr5N72NRAmxD
  khA7O1EZ8LR88U2Eu6epQN22Eahdh3Exu8YUh_xLchM7zILO7vlAi8toAjLPSoue
  VbCPzTJa4K_QZNkI5jvpMtTjw3PTe6zINouGaTIUs-Y-7fUBgzxcYbXORUCwUJ4b
  s9NDmZT2QAHfYf_-u4RF85vDdMrezm0aVOfxWvF7cnEu2uBPc3jfnP_j2BvDcOmO
  W_IzLXHUmJvqZ7dUdj6uUjsKGgQb4bjKmukXxgKX7o3AbBmhrv8ui0Rfffc9ykw-
  Y2OYjLUe6_fc1e9DaQ_9_hnYIxaeWJsj-04H9oTy_qBt6FzmmV32iXh78Y_rgskL
  zfO7yQDeZGf4vxd53tdG9FHj532Y9Pl_igv64zvqtYNK4X3k6RiXN4St7AleMN5i
  O1ZAkWyYkaUm70Tf52T_6wT1s0E0aK8e8LUce4Sa2bNBhzYCVEDoN__eZt3UUKbI
  CfmAvp40L_vksaRbn7P2dzuToUtsGnJ0Sq_yHekZ0W8h6KrmEUQ05uG7Gk1Hj17u
  281NJHY6qUae68dbN7iBky0lw9n_QdjkQ2V5JPdBNdWYUr5WHUefpZZMTMQe_klY
  rsfPiIMlhJBJnMA6TzkM0TaaxO-cS_0HZfRVMpTokw3gaGPJoEAPOAtplzlhrdkR
  eTgqRdg84RDpAP2wpdEAQW4-kv1rP13ewNQ62rDc59auQCLowMpPiXRDYf4ZGoFt
  a3KZt_ugcW0JecOSZbdu6V_hfCPQ_MuIASZTKrTosetG__BDi8lIo5f6sEgwBI_r
  DPApFptShemq2wwPPZtvmWSUGtIVvaX5gRoPQB-CqzwqNdTX8jTYw6r_dZ1Y8ZAF
  xEz2byHZUhRcrE4ZFlv86OX9RVAWt5B2v3bffxTvOHoUnupK_6v4Sd1IucJkMpKZ
  ngDRdNrCLzgPQ1mITssQrZ36DuH7ZW0Fm3EyQ0NyXhbLpZKextefCJIZVjK2BANj
  f6fB1WbpsDnDV9GB-ozb9JKKr0DBE7SejDKLX6dE31iV_rGNl_Q9xtDlYzsNo5JU
  FSss5rJGN3k5d9sOBl4YqGtWvUUCqtTUN-qy9wTAE4tVyQGrUy_7Vc5EQ462R0ZS
  lu5W4RNAt_Yyhd4wk4VXt-FbLSzb9_xcdFosXzP5ieu3DQuJ56uIJyGEapeD_A1c
  RLjnKnbFJNPUx9OPqdoHTstqw23pjWb4oKAEBlc5pozJwj2-QD1HlfciyD2f-pXM
  LNLXFef9y6FDlKpCGDE44SCEHqkzcrmqdhc4kHQxiOMlMAqMjBDZKINAZ0XRog5u
  QPu6SgDWuqiyca_SaXByZo96tjP8TOfK7wpXmJ5JMDbsiLEHViIZRAF0A3P2WIav
  Z_hpOeZ_l4LuKl1XTRjQs9BldnTau2dD7iviaC83OUZz3rE2R0D33CvKhvCG5oxg
  5nmIp4-gnIze-HsyuefvDRobzHYcf5YNFWxeJtosX3oxDTmmoL7ksBFXH7DorbEb
  didfyYWas1ghsaZrWrv8CsRQpYsXc2XjPwTOdeGQdq0xD-wJKUHKE9CE5dbzmjO4
  DUd8chLly8dBwHbR5w_00ev6CO_hF4eVQTHgtP7pJB83vSLsGgCtickzJ-CmvuuB
  B7S3hidL34Ne0P-1s-xDQ_cII-gB-OywKt_z3q5-r2QjDzPw4VtUe0kpeB3aw2qi
  R4Ahl7h_FxwOZVgpAn6_YBIskqbObuts-h52fzRju4zVEgBvZBdoWxD6gXnb9AWB
  lp8-I0Y1-sPQm7otoBpRApB31WvPjzu8OiK1Vl-8T9uko2KOhPPZFx_Og_XIYct7
  QNfGgPmrKtIq3fJJNtn8bKcK-5-nzw-05-xeQRv6cacUe2o_8QIHtB4OoMv0Rszq
  d7N7xZmHfY0sAIFt8Y5Wex-bGZfLkS2OwQKUiY9hlEy9ux63b9q5Ob6FoTTS9Zeu
  u-MKUoa6IePF_oO4FaAoJXmXiAC-ygu6czQynLKOXAPJRTukXECObbsNtbEc6gxa
  9kA2zbN2qp9erxbBSqbxEZpUqiL1gUhwkSFB_FG2T2sEQW9_6oN7rWMl83RXMGlj
  5QkqQQlqi6MGhotMWmxr2fl_n8aN7alvnwEPGGdzNdCSVeAo6zn4X3tcndaxPuqg
  JJ00JObohrhcxY6tMl_rXJ4srep6st_-nbF3RJz_foNMknPbvgn4g8QPTOfaWBN3
  34yK2ZjT9kRlS97opM-yfbfL7gnnrzq2tRU5I133986R75iW8_CmU6_4RID5JpPi
  _tfayLZfu7bDB-o3o16DxA0r7qIcCKa9Z1770sUIPzeG0tpiFwSoeh3kGnoaTpcF
  re-IDjZKEv0YD9syez3fo4w5qcx3tyqbCA0DOzoxq5IJkHHvTAoRwTnJDILJXd1u
  Ryl4nSvJGdXxJ63pPm91XXC0kWfb-CbRtJldtXevgT5kOOpDw5ERzeVO04w37JFZ
  RUHWj0zFhhuqKahO5sIt442O-JjxJFkiU3iyA8MQEuTTPaAMnOQBmBnmb_Cfy2xW
  BOJjkBRoJrrks6XlCyiAbnOIK7SO4-3h9ucnuK0hf4w
~~~

~~~
kid:   throwaway-test-parallel-hybrid-ml-dsa-65-2
kty:   AKP, alg: ML-DSA-65
label:
  qauth test-vectors throwaway parallel-hybrid ml-dsa-65 key 2
seed (hexadecimal):
  d555775cabbdd78f5e8e4ccdb35b6d23289ef40e98183f2071d73291c991cb39
pub:
  7D5WVQ1qBfDgpO7FracuKEWh1kop_QZX6q0ZrT8Qp5PGUY7WXYhJXD_ek4aLlpKk
  XQB9m3KV-Ku0PMOOUcqGdm7R6eYgwoqDNhz8-nJ9ls_2tp1IeKMlBQ-rP_1J_NIh
  6lzRT6LaN3_sMQ1Vf9LkCEdjNu1iYeD_sKSqIV7b40H_I2n7e6Dqt9vceYypwAut
  0uSMEjMHwgJI0UhTN3kNKpWXJ0j05sKIbnqGvna54ThjS8N6313-RW2wIUlSfUqY
  Cw48olHP89puTWMISwzaaba6XoUhntO5YAwVCHON7bj1pwVKou9MpzMaBd8CeGZX
  YYX40NGCuNTQ5upXJrzYnA5NWIIGxqDdCU4vAwX6K9dHuI3JCo-z5L9pnre5CzOM
  mUzZ_VAxVGj1EFdJNCOJCW77ikPWC8RLsCfZ2m3Ra3wlz8YxZXtEVT9IQvGBmUNc
  jjOL_41qNwFTC75VS0xhMosHdfJ91tItyFKiIzVYLYmoDMjo1DmVDv0Fgc8wGgJc
  FZwcAPu3Tte4qoYHO-RASxmHSoVzxGkIjIPN1vvBTIEZIW4dW0ZRnvmOumToxoER
  C5Y5LHSEydtnaO8MYI6jGycEuTyEz_HcQAT3iEOpsx2_gN_hKONc7dgb7oQiGULp
  J4EyuDWsNjqXW7fI8ajWLvBVRtNTp0MxXxveSMT428qBeB0jnmIlBxjIGVHYnMM6
  RurZQKNy79oXEikOq54rTK1LAzKWsHW7JUn7ZtgR5Ti7aW9L1VvmNi7w8JNOgVOD
  NVpGL0ECouWWVn45gkHnNykUwDphkjQDRUjdJVNn5cmqvuWGzTYH16mSqplRBHMZ
  EHdcnMJxRcRiUYoK04zKZowr7WI70S_wt9xkLWF5ECPYDaE9FCFpDtgcLgMYdZ8X
  pVAaFnWRnQbmJIrVvBph0otnSb6eRKpJOma4oDZ_X4CNi4PPyuYoNdoE_ibxjsYz
  4B-59U9taA8sCpdGcyFHi20ruubcWPtaBsOlGO2HM34lIuXVhmsO7Revy0JTM65g
  vCMyLcY-9iMbRvTggnA2i0gDnNATxA1I1-CJmhC1mzj3U-gcyBBGWwYWosPCAJlT
  UXOhf_jalBC328JKB0KiGW1gZIOfyLTGaCB9Kj7h7Qx_C_IzHkQxINdnfJrssOHQ
  4Ym65xlDt-ooUP5mZ6iPHUirqPmgcbz2854R2aqfmdYxSbo7TI6NiZMRH6pS-eAv
  mAOvL0FkjRsZkMlcowQjVXfZ2SGa4m5iFGJ8xCuwfBtj3kfozLHB1a-KAKhQFoqv
  _m2d8q7wQJwMf1kTpJM-8E5zJykIdymXzeKU0eUENFzI6u4yk1w59lrsgHn9puFd
  d7pNtYQWjJ2T6AGEWLPNhhFsqtfI7TPUA9qvyUz6AP4qKh8xv4LM3hHgpGyvnKpO
  POgTf6ifVuvBZEmXVEHlyB_q4Uadx_jUN_bjqip149dzHmaxjCBQwLcf_8ZocHHe
  fUqYtjwXIQ0ZvnRdx_Kb-6BS07MQt3u21vqZgALO-RA2K3LivfWn5gPU5zVKQ7U7
  Us7UG-61T3ZIxW1v6Tl1QrHHE1L7MBLtV4_XlttIcnFhne8reSEExYuUXnsQgw1d
  XMsBvJOkzEHGwQKSg7h8rdAudDUFZ0FL2ZWBhpGzL4Kq7FzsKKcS8BF53BtqTJLM
  R1tugVN2jHPv88tr0w35iJYEID__-bhoUtXbW9I-4VqFf8xzNOcZ0CypXy3vEY94
  b5FT-yqbhe3vNnogc5UDM8OOoVSYMlmPM6MRPoCyKW9xZS0xROmeXMdSjZQN230h
  -2eYu63aheeeH3Y_WjLjDKy8QoGq6g5f1GE5uV1XZH-VdgefhQbyH3TXYHLPoO_5
  ynjMI3oQeU8gSalV5b0tCXz0whWbiusl7nY7Z2_JLGbwyj3dlEOryrLdr-c_qnOs
  P93qyIyL8k3E4aw5iiZQ1Xlo-7aUiSrEb9MjusVjhQd195AvKzprrEvkfx3Fu6RE
  SDkA6a72lN-ZPCHNOBuDVpCeu_BIBDNRKNew6GrzXoiWDhhEYsYGCaDoCuBqnB70
  q4I_-12xBzAkJGLKFjaOAeTL9LlSj9k15140MWiyfyd2iGUnXD8c1JWIThzferUT
  TQU7-x8J7UHkyn2xwqkNzYf7gPms7OjSvJFiytvHDbcqA1y51NdAlH8gJm97uNaG
  xmbpwR7bJJhYfnGkJMlttyWSieK11GN9ZfuHVHOMKsdUyxFT6P4KITJO8blRXg6U
  hWjBOe2Bgjcf-_lc3dGSyitYI4BJbO9Ay_UWGqHZLmKs_jLM1djP2pgKj68LLoSK
  Kfqqwkv4i92Z553HHBFqiKX8T7DQpEfBRHuyoxdt5yEq-4u-fI9Zv4Wx8raILJH4
  By58IUNSIYCMz3fFg_H4jWsXdUZ4OKnBbX-4oj-XllaGVj7_Hw6i67fVRhi71vfX
  FdIzZN_EpSW2i7wn2QeOEUZOmf-rUezUpSR-xnGbTFZRqa7jOotTrhYOMUedckJL
  P6LpNmynw30Gv-8kbodMeEr7-yS5ypp852nZMYlqu5d--pUQg3KQyDejpttMXINF
  FbcS_ae1R2mP2B2jwMH_mcIYAEvhB28sEh0m7ZaxwiA
~~~

<!-- end vectors:keys -->

## A Parallel Hybrid JWS {#vector-hybrid}

The case `hybrid`: a token signed with the Ed25519 key and the first
ML-DSA-65 key, verified one minute after it was signed.

<!-- begin vectors:hybrid-case -->

JWS Protected Header, decoded:

~~~ json
{
  "pqc_ver": "urn:qauth:jws:parallel-hybrid:v1-rc.0",
  "pqc_alg": "ML-DSA-65",
  "kid": "throwaway-test-parallel-hybrid-ed25519-1",
  "pqc_kid": "throwaway-test-parallel-hybrid-ml-dsa-65-1",
  "typ": "at+jwt",
  "alg": "EdDSA"
}
~~~

JWS Payload, decoded:

~~~ json
{
  "sub": "throwaway-test-subject",
  "client_id": "throwaway-test-client",
  "jti": "throwaway-test-token-1",
  "iat": 1796286165,
  "exp": 1796289765,
  "iss": "https://as.example.com",
  "aud": "https://rs.example.com"
}
~~~

The JWS, in the JWS Compact Serialization:

~~~
eyJwcWNfdmVyIjoidXJuOnFhdXRoOmp3czpwYXJhbGxlbC1oeWJyaWQ6djEtcmMu
MCIsInBxY19hbGciOiJNTC1EU0EtNjUiLCJraWQiOiJ0aHJvd2F3YXktdGVzdC1w
YXJhbGxlbC1oeWJyaWQtZWQyNTUxOS0xIiwicHFjX2tpZCI6InRocm93YXdheS10
ZXN0LXBhcmFsbGVsLWh5YnJpZC1tbC1kc2EtNjUtMSIsInR5cCI6ImF0K2p3dCIs
ImFsZyI6IkVkRFNBIn0.eyJzdWIiOiJ0aHJvd2F3YXktdGVzdC1zdWJqZWN0Iiwi
Y2xpZW50X2lkIjoidGhyb3dhd2F5LXRlc3QtY2xpZW50IiwianRpIjoidGhyb3dh
d2F5LXRlc3QtdG9rZW4tMSIsImlhdCI6MTc5NjI4NjE2NSwiZXhwIjoxNzk2Mjg5
NzY1LCJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tIiwiYXVkIjoiaHR0cHM6
Ly9ycy5leGFtcGxlLmNvbSJ9.IF24RsHlP_epQ27dHwy0V9ZZcvWuIESsvwWjLWo
ZY1kOGYJWqze34yTV5thOklkqAJvlXG54_fjWLdx26NKJBg
~~~

The detached signature, 4412 characters:

~~~
g0e4CKATuQguTt7jjuEcRPE4ttPbT8AsGihLN8nyuJQMAF9VF1eh_zLnyymrmA-h
rrsFj3deorfADkxL-nz8qNj4TmDmitDD0AxZrO6tS6SRVle9YNzEdDow84hiBgs8
LnGQ4fUvrnLdWu_QJyl8LdTcmtmuV7Y7drHaFELQTGhmWJuCwStsSTD_ggG6sFJP
4_wwLYqfbL3h7vvjUxL7xzm8B1XMDBfQv1Ccl7c1SHSw47PfaM75H9L-g8k5f0Q5
HW9xfLN8P5FwQba8tcb5PCIzhik_ej5A2HU22CVjJ2tmOjT3U9YwNFOafKfevGHb
gbg5gfGXsd8_3wFM6ebbg79iMShlRBIvCxCM6x6bfn_YnuXT9kz7jowAguA_xyc3
JKUzrbGJiIml0rayaWf9ONlSey5GwFBvrmcqXhdYUOHJsLnXMmRCgS3NJFhVTYGx
g4VYCt6VCXAhatOv8N1Pzpj-S-oi6zvGlEXwiDKuL0vOLGp39KeHmcf2CwtlwmsW
B-06BiFgnB0qIK1c3Vr7deQhIOlZrBWoOcV2Z1RQCvjuAE1p_BnPh8HABjfjjZMn
9zcrxIhZchU267ucDg6QpWUup4YOL27a_uEPXu1JnvBl2haXHR1vo1t59_nYmig3
B7c2dNQdHF3ji0HSgvCNbS9WvOwf0xSK5PyMya8d1oYPJtBOZGMF2LmCQlpIygi_
JjSF1D7gkf2s-n6dgoKFG-m0bcKX58XGJTm8aTw2Jvyez20ktqk58ZTmbUXMltFD
jBf0gk16yexPEzDY55FbmE2wrGkRTdhPs8-XEj3QMDsaHQ26aoTr9BaYUkXj6bgJ
kby1P-gcmU48xVqQh9w8Ri6gaV2hb3kxEyjtQwS9HSaqOSCnjHkDNBJSZkEjQDge
xyz8_ROusd0OWKw2FsT1HwFlSdic9h4zZg1u8qrr7pX_rfJfO6_NzxfE5FzwtExC
lidOWfor3gehV3XoAzAJs7_Fiob3j03D6JN0l2Eu8NE87vs-bc9QOs4k_VQiBtM7
LAJwGzNgXvl76_84UsV1RyGcAFXsPYDHQuUEmI_No9CL-Sm6WbjRXidxiS4AG773
Vlu6NwKTMrjEVjk2sd3ZQn5ZtHal-lgYsmTs-FJkMrEJL1obfQ4skKrAAiVgkyzY
_lWPeGg8NHr8IrWJOHn5LBQSftpsTbC9JErL1o6dzKdPS7spORd7w0JAT2q6OdB1
Rxjv2RAXy6yUh3jeaG7glODyMIh7msd3KrWaPIG0fPM8_In46H9_OYzkeyXAKcv3
A0-IsYf4a-7kgYhlDKNJ7tYlWm8itYORi8HwXIN1ZzhD5LMl70uSg2YebI52x8n8
WLxekkUhScDStH1xc4SIEzIgYIf_RgGSGZoipNQxKZUFqvdMcWrNb2Yrssk0H9-H
4a3iue4IY44TBUWFUpvbekm_5FhK3m1c2T1H_CMVAYrBqlk6fcd3BhLC4LVouQkw
pVKStW5pxTfpLYNPHH1ecves8-uz-R93mbeZNz9NtTC0cxJHmUa-B4BVhSnjwc47
xXO76C41wC_Kn9Tr6Qfm9pcJvRG0-Q2le0uruBoRZH1wROIpSk2rAOxoDG6EhnI_
AUiQs9EX3cjWuwz7D_pqbv4kxfEUN4AC1QIAdqg4lDW2v22rtpFdTxEkfAzAzIkd
ybqSgTSZjTLKIvxpFhndHB0b38C1_XfYrusXFKEhEBRpEroMC2yIoQ8WSdwk505e
9WzcTqK8_CsKaEJZohhAF0szuM-JrhPFwUde_gMengBLOe5R1qt8eg337S8LnNLR
OCvBNGNXdlHJGjTP3FySw2EXby--s8G9jhUuwXeElMNI8aqZrnrDKfTrVavzb65B
8FNf8Dfzmz3Q-yoRPUowkUwBIbGWtaDjEB3rc3mLSGZytGk5GLefxeoCVhYMj0cT
oFgGmoYiYN7gRx6XHnS3shcbl6PAD_hkcAnZtuZYl9nz_7SS710S7Hrz4vKkuW5X
3ML4FybCqSCZuZI3NcsZHpYGAWk3y7M0BSZKgc5NrIxTkSBip1JNRpFHIs4bNBZ8
xfU1goOY7Wt_vDfo0y5sdDaRf0ZFdqkt__8As3cik_nr3hMqI_PvW18S6cU3heqc
f32gxDiNxycyY4gbA_ZhjG0cIBTr9Uw6w3vnJgDDCWRydQcfbC7cLHbuM6TAF_GD
22YpJf4iaEIw3sFw6MAbDoImNt04gdlLlMotWredLqW7_D2i4-G6GXYzL1-pZRAX
iiP6G5Dw4-8UqVIV_7J-VqdkXSb9-MLt9yVz4SbTbPfXrOd7b9IVcw2CbvWQ8I7P
1UDigOLEuezxcXEn3RKF458e31STZrHNum2C05EBF4DIHOumcuPAzdILWUNcA00d
MzpT5pQcp_nSlWCE_73bZ9--Yeui6XEfeyx5tlf9i7HKinaoiCXv66Mlo8lEidhe
VLxsOJTO3HBiAJtYPv9u_jnd3SnqMlahWZxKtOpWncbL7eqxrl2j_faM_4FPltCf
DwG2QwEQBi1rtxsJpAVYZDYZoDQBgm98xMYDn2CaUjCvwvl6DVl4rTxQS5jFuiSZ
B9j-JqNkOAN_xgaiTN0NIq9ZqNKpWpbvSUl2CoRBjn4FqRyeJStX2DTB5EgekIdq
jCTAumBzjt_nKXWUpnUZb5SMO1CEM_M3FJEMOAFSUugaBGW5zUcnixXmvVODWRyI
5lQQXp4zG1S6geAN-UioL58-pdp3gV_Tm-CRgCCLgkIWg2fqn9IIqUvbouv3c4Ea
SXDHpTmj5cirG2zPA2btdN3W7BjjBTKw6xzYDOnaM7plnEnqnHg7Gm8HFxH1xQiy
MkGIXvBtOuVueTwiQo1l1DCqGbeYTFlntIE_dEhQDA3ka69AUrmLvQxSjFaJ47HP
9uAsCSyitpUPNA4jIE_QD1VcKmn9j5sRKfLYpo3BAkKbQZuGz03nbYFhjtyzRF-h
C2z6tjQ9rK--CzXFGgoJnP6svkm0vQSgcKfqcbWSzaA9LkDX2fyUTjLSn_4fc-O4
84oOZpP7X4xyX7UjWVAd8UNV71xOVU_ZSdXSYTUwgDdHFpwsHQ_phKA-IykCCX_X
AA2ZYN_2xw8G4nAcELSrfbNPPavEG-ICa6X5WUW2uV-VOvr2tnKYRXvIm7qO77yN
y7ORJtSbPvI_9VRnPqjIrsXJWHnezB-IB_eO_vYm5RZH_K-5yJWNRbENEwxtnwnc
AJInmIWH0bsFfRLQwWq-f3YkuR6S7DWWvyFdiLroDk-1zxAy2J9i-jBTEZabC86U
NR6vFJyHm0-KuAwfrmGazqFVhLZc8oSFJhGZBKsBFUEMp5WeX-ZhUd_EaKYu9TEo
aOC-ymxUexc86UkVnqQZY1Dce8VT2-IX2aW809ZD-Oq-cSOICw1ZxOeX50V-lNvH
8wEz8QSu5ZqtjCulgPYeyly_U9Po2acfzwrRAjZKvw5o5YvAYT0bh0k-ScgDin5q
XG4mrXPWpw5LSv93Kcd20-caOfdxfN2Cw0enOcRp8Hc813C_AbxXa91u_cXLLy9j
Z_-Ntf5g6U6w-8yKU5K4JWT-MyRHt-5HCkVEtbS8LRHTXdhweLOs31l1kMXCj8pc
JGW06dEM5B9d0ABTUR3WcubqFPT7w3OeV4w1x8SzB-r8Oht1xA4sKvlGvyy4306I
81pHZs7hb8_sAtjAJEI7OEu9GE9jRxV2FGGGm6N-ijcVGCzp5-tUv1wM-8n7z6YO
JCjih41vMOK3CNj_W4KFGjCsGEXGaN-0V5ucGi66jEPHDQbD2PasLMx0Bks1vMe1
BeMH7cHhNgn4eZZEYY4lMpvXB1x7BCDia2BLOnJcc6VSaDFVJ2EvGyCyKFGb50Km
iTqRYBS0sUgiYXIAjClGX9a2iTR9_dJUu1L2u1luyWiszUf8YUsZjzoQvYpSPvDJ
avWaTJUKBsqhXW4mF6mIyp_gA_pFaEiR4eUThDn58XXBnd1ZSMWTMpV2Ig2ex08l
C_U2TQmMW0zRUyKNrDArHZC6W2SL4QxP-oh_ZB_JJFd2ohfa96TRLD3O0g7BDaBY
18OtuUMMyLBIy6NRyTIxYXEtkPCjfx41qKh59qw4Wpe2IO2DVYlg6GcUol76Ouoq
Wk6X2as93L3L3cvndKpAOnG7BS6akXcCnENwFjGd_dtup-3Mc5UvNqjGUnYqjQBU
ZOPrEaXsNA5eyvn4kUfV1HKjDBkhGWaAHtkTeGnot4MHvPkJbAwzGqXX7krVQnGw
kYV1z94VpEydyswOH3AY30Lgf3KOaWoMMenXsS0IWPPzq35T7fpXA-CFZntcvh7u
5qpOO2A5j0HLfzIi32SRyRIpIaI0Q_irsi0XFGUnouAxRlhfap75JVBoe4nkGjVH
YavB0PUTGyZPmqHCxthifMjKy1KF2NrmAAAAAAAAAAAAAAAAAAAABw0VHiMo
~~~

Reported algorithm: `ML-DSA-65`. Time of verification: 1796286225 (seconds since the epoch). Policy: a post-quantum signature is not required. JWK Set: the Ed25519 key and the first ML-DSA-65 key. Outcome: valid.

<!-- end vectors:hybrid-case -->

## Outcomes {#vector-outcomes}

Each case gives a JWS, an optional detached signature, an optional
algorithm reported by the delivery mechanism, the JWK Set, the time of
verification and the verifier's policy. A verifier that runs the steps
of {{verification}}, and implements only version
`urn:qauth:jws:parallel-hybrid:v1-rc.0` and algorithm `ML-DSA-65`,
reaches the outcome below. The reasons name the step that fails:
`classical` is step 1, `pqc-required` step 2, `version` step 3,
`algorithm` step 4, `signature-missing` step 5, `transport-alg` step 6,
`key` step 7 and `pqc-signature` step 8.

<!-- begin vectors:outcomes -->

`hybrid`:
: valid (detached signature, policy does not require one). A token as QAuth issues it, with its detached signature and the transport pqc_alg.

`hybrid-pqc-required`:
: valid (detached signature, policy requires a post-quantum signature). The same token at a verifier whose policy requires the post-quantum signature.

`hybrid-without-transport-alg`:
: valid (detached signature, policy does not require one). The transport pqc_alg is optional: the signed header names the algorithm.

`classical`:
: valid (no detached signature, policy does not require one). A token with no PQC member: an ordinary JWS, valid where the policy allows it.

`classical-pqc-required`:
: reject at step 2, `pqc-required` (no detached signature, policy requires a post-quantum signature). A token with no PQC member at a verifier whose policy requires one.

`classical-unvouched-signature`:
: valid (detached signature, policy does not require one). A valid ML-DSA-65 signature over a token whose header asserts nothing is ignored: nothing the issuer signed vouches for it.

`classical-unvouched-signature-pqc-required`:
: reject at step 2, `pqc-required` (detached signature, policy requires a post-quantum signature). An unvouched signature cannot satisfy a policy that requires one.

`stripped-signature`:
: reject at step 5, `signature-missing` (no detached signature, policy does not require one). Stripping: the header asserts a post-quantum signature, so its absence fails the token even where the policy does not require one.

`signature-of-another-token`:
: reject at step 8, `pqc-signature` (detached signature, policy does not require one). Mixing: a valid signature by the same key over another token of the same issuer does not verify over this one.

`signature-bit-flipped`:
: reject at step 8, `pqc-signature` (detached signature, policy does not require one). One bit of the detached signature flipped (byte 100).

`signature-by-another-key`:
: reject at step 8, `pqc-signature` (detached signature, policy does not require one). Key substitution: the signature is by another key of the same key set; the verifier uses only the key the signed pqc_kid names.

`tampered-payload`:
: reject at step 1, `classical` (detached signature, policy does not require one). The payload changed after signing: the classical signature fails first.

`expired`:
: reject at step 1, `classical` (detached signature, policy does not require one). now is the token exp: the classical JWT checks fail before any post-quantum one.

`no-pqc-kid-one-key`:
: valid (detached signature, policy does not require one). No pqc_kid: the key set holds exactly one ML-DSA-65 key, and it is used.

`no-pqc-kid-two-keys`:
: reject at step 7, `key` (detached signature, policy does not require one). No pqc_kid and two ML-DSA-65 keys: the verifier does not try them in turn.

`unknown-pqc-kid`:
: reject at step 7, `key` (detached signature, policy does not require one). The signed pqc_kid names no key of the set.

`pqc-kid-names-classical-key`:
: reject at step 7, `key` (detached signature, policy does not require one). The signed pqc_kid names the Ed25519 key: the key must be an AKP key for pqc_alg.

`no-pqc-ver`:
: reject at step 3, `version` (detached signature, policy does not require one). pqc_alg and pqc_kid without pqc_ver, the header QAuth wrote before the identifier existed.

`unknown-pqc-ver`:
: reject at step 3, `version` (detached signature, policy does not require one). A version the verifier does not know is refused, not read as classical: the issuer asserted rules the verifier cannot check.

`no-pqc-alg`:
: reject at step 4, `algorithm` (detached signature, policy does not require one). pqc_ver without pqc_alg: the assertion binds as a whole.

`unsupported-pqc-alg`:
: reject at step 4, `algorithm` (detached signature, policy does not require one). A signed pqc_alg the verifier does not support.

`transport-alg-mismatch`:
: reject at step 6, `transport-alg` (detached signature, policy does not require one). The transport pqc_alg contradicts the signed one.

<!-- end vectors:outcomes -->

# Open Issues {#open-issues}

Note to the RFC Editor: please remove this section before
publication.

* The form of the version identifier ({{iana}}).

* Whether an issuer should be able to announce, for example in its
  authorization server metadata {{RFC8414}}, that all its tokens carry a
  post-quantum assertion, so that verifiers can set their policy from it
  ({{downgrade}}).

* Delivery mechanisms other than introspection: a member of the token
  response, or an HTTP field that carries the detached signature next to
  the token.

* Whether to cover the JWS JSON Serialization, where the post-quantum
  signature could be a second signature of the same JWS.

* Whether to define further values of `pqc_alg`, such as `ML-DSA-44` and
  `ML-DSA-87`.

# Acknowledgments
{:numbered="false"}

The design follows the analysis of hybrid signature properties in
{{RFC9955}}.
