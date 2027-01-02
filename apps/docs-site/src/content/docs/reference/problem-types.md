---
title: Problem types
description: Every problem type, code and status a QAuth route that is not an OAuth protocol endpoint answers an error with.
sidebar:
  order: 3
lastVerified: '2026-12-03'
---

Every route that is not an OAuth protocol endpoint answers an error with an RFC 9457 problem
details document ([API conventions → Errors](/reference/api-conventions/#errors)). This page lists
the problem types. A document's `type` is this page's address followed by the type's slug:

```text
https://docs.qauth.dev/reference/problem-types/#validation-error
```

Each type has one `code` and one `title`, and each code is sent with the status listed under it,
except two: `bad_request` is also sent with any other 4xx status that has no code of its own (such
as 406), and `internal_error` with any other 5xx (such as 504). A client branches on `code`
and the status, never on `type`, `title` or `detail`. The codes and the slugs are inside the 1.0
promise ([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)): each keeps its meaning
within a major version, and a minor release may add types. A client treats a code it does not know
by its HTTP status.

An error the server cannot place more precisely gets the type of its status: `bad-request`,
`unauthorized`, `forbidden`, `not-found` and so on. A 5xx never carries a `detail`; its `trace_id`
finds the failure in the server log.

The list is generated from `PROBLEM_CODES` in
`apps/auth-server/src/app/api-conventions/problem.ts`, and a test fails when the two differ. Which
type each domain error class answers is set once, in
`apps/auth-server/src/app/api-conventions/error-classes.ts`: the classes of
`@qauth-labs/shared-errors`, and those a route or a server library defines itself. The Shared
Signals Framework transmitter's routes answer `bad-request`, `validation-error`, `unauthorized`,
`invalid-access-token`, `access-token-expired`, `forbidden`, `not-found`, `conflict` and
`too-many-requests`. A request with no credentials answers `unauthorized`, whether the route takes
an access token or the session cookie; a token that was presented and refused answers
`invalid-access-token` or `access-token-expired`.

## `bad-request`

**Code** `bad_request` · **Status** 400 · **Title** Bad request

The request is malformed and no more specific code applies. Also sent with any other 4xx status that has no code of its own.

## `validation-error`

**Code** `validation_error` · **Status** 400 · **Title** Validation error

The request does not match the schema of the operation. `errors` names each field.

## `invalid-request`

**Code** `invalid_request` · **Status** 400 · **Title** Invalid request

A parameter of an OAuth or OpenID request is missing, repeated or not valid (RFC 6749 §5.2).

## `invalid-scope`

**Code** `invalid_scope` · **Status** 400 · **Title** Invalid scope

A requested scope is unknown, malformed or not allowed (RFC 6749 §5.2).

## `invalid-grant`

**Code** `invalid_grant` · **Status** 400 · **Title** Invalid grant

An authorization grant or refresh token is not valid, has expired or was issued to another client (RFC 6749 §5.2).

## `invalid-target`

**Code** `invalid_target` · **Status** 400 · **Title** Invalid target

A requested `resource` is not one the grant allows (RFC 8707 §2.2).

## `invalid-authorization-details`

**Code** `invalid_authorization_details` · **Status** 400 · **Title** Invalid authorization details

The `authorization_details` are of an unknown type, malformed, or more than the client may have (RFC 9396 §5 and §6).

## `actor-unauthorized`

**Code** `actor_unauthorized` · **Status** 400 · **Title** Actor not authorized

The agent that asks may not act in this delegation: the `spawn_allowlist` of the agent type it was started by does not name it (draft-ietf-oauth-actor-profile-00 §9).

## `unauthorized-client`

**Code** `unauthorized_client` · **Status** 400 · **Title** Unauthorized client

The client may not use this grant or this response type (RFC 6749 §5.2).

## `unsupported-grant-type`

**Code** `unsupported_grant_type` · **Status** 400 · **Title** Unsupported grant type

The server does not support the `grant_type` (RFC 6749 §5.2).

## `invalid-client-metadata`

**Code** `invalid_client_metadata` · **Status** 400 · **Title** Invalid client metadata

A client metadata value is not valid or not allowed (RFC 7591 §3.2.2).

## `invalid-redirect-uri`

**Code** `invalid_redirect_uri` · **Status** 400 · **Title** Invalid redirect URI

A redirect URI is not valid or not allowed (RFC 7591 §3.2.2).

## `use-dpop-nonce`

**Code** `use_dpop_nonce` · **Status** 400 · **Title** Use DPoP nonce

The DPoP proof carries no nonce, or an old one (RFC 9449 §8). The `DPoP-Nonce` header holds the nonce the next proof must carry.

## `invalid-cursor`

**Code** `invalid_cursor` · **Status** 400 · **Title** Invalid cursor

The `cursor` does not parse, or it belongs to another list, or to another realm’s event stream.

## `invalid-verification-token`

**Code** `invalid_verification_token` · **Status** 400 · **Title** Invalid verification token

The email verification token in the request is not valid, or has expired.

## `invalid-csrf-token`

**Code** `invalid_csrf_token` · **Status** 400 · **Title** Invalid CSRF token

A cookie-authenticated request that changes state carries no CSRF token, or not the browser session's.

## `invalid-answer`

**Code** `invalid_answer` · **Status** 400 · **Title** Invalid answer

An Interaction API answer does not match the schema of the step it names, names a step the interaction does not offer, or repeats a field.

## `invalid-current-password`

**Code** `invalid_current_password` · **Status** 400 · **Title** Invalid current password

The current password a password change names is wrong. It counts on the account’s failure ladder, as a failed sign-in does.

## `invalid-code`

**Code** `invalid_code` · **Status** 400 · **Title** Invalid code

A one-time code in the request is wrong, expired or used, such as the first TOTP code of an enrolment or a code mailed to an address. It counts on the account’s failure ladder for that code.

## `unauthorized`

**Code** `unauthorized` · **Status** 401 · **Title** Unauthorized

The request carries no credentials: no access token on a route that takes one, or no valid browser session on a route that takes the session cookie.

## `access-token-expired`

**Code** `access_token_expired` · **Status** 401 · **Title** Access token expired

The access token has expired.

## `invalid-access-token`

**Code** `invalid_access_token` · **Status** 401 · **Title** Invalid access token

The access token is not valid, is not valid for this operation, or names no active user.

## `invalid-credentials`

**Code** `invalid_credentials` · **Status** 401 · **Title** Invalid credentials

The identifier or the credential is wrong. The answer does not say which.

## `invalid-client`

**Code** `invalid_client` · **Status** 401 · **Title** Invalid client

Client authentication failed (RFC 6749 §5.2).

## `invalid-dpop-proof`

**Code** `invalid_dpop_proof` · **Status** 401 · **Title** Invalid DPoP proof

The DPoP proof is missing or not valid for this request (RFC 9449 §7.1).

## `insufficient-user-authentication`

**Code** `insufficient_user_authentication` · **Status** 401 · **Title** Insufficient user authentication

The operation needs fresh authentication and the sign-in behind the token is too old or lacks the account’s strongest bound factor (RFC 9470 §3). `max_age` and the `WWW-Authenticate` challenge say how fresh the next sign-in must be.

## `forbidden`

**Code** `forbidden` · **Status** 403 · **Title** Forbidden

The caller is authenticated but may not perform the operation.

## `approval-required`

**Code** `approval_required` · **Status** 403 · **Title** Approval required

The admin operation is a security operation and runs only with a fresh approval bound to it. The request did not run.

## `delegated-token-refused`

**Code** `delegated_token_refused` · **Status** 403 · **Title** Delegated token refused

The token is an act-chain token (RFC 8693 `act`), and the operation changes a credential, an identifier, the contact address or a linked account, or deletes the account: only the person may do that (ADR-019 Decision 7).

## `disabled-by-realm`

**Code** `disabled_by_realm` · **Status** 403 · **Title** Disabled by realm

The realm’s policy does not let a person do this themselves, such as deleting the account or changing the sign-in address. An admin can.

## `resource-outside-ceiling`

**Code** `resource_outside_ceiling` · **Status** 403 · **Title** Resource outside ceiling

The access token does not reach a resource a credential was asked for: no object of its `authorization_details` has all of the `resources` in its `locations` (ADR-014 §9).

## `permission-outside-ceiling`

**Code** `permission_outside_ceiling` · **Status** 403 · **Title** Permission outside ceiling

The access token does not hold a permission a credential was asked for: no object of its `authorization_details` that reaches the `resources` has all of the `permissions` in its `actions` (ADR-014 §9).

## `outside-registered-rights`

**Code** `outside_registered_rights` · **Status** 403 · **Title** Outside registered rights

The agent type is not registered for what a credential was asked for, or is not any more. Only an operator changes that.

## `no-identity`

**Code** `no_identity` · **Status** 403 · **Title** No identity

The server has no identity on the platform to get a credential from for this agent.

## `binding-not-assigned`

**Code** `binding_not_assigned` · **Status** 403 · **Title** Binding not assigned

The agent’s identity on the platform is not assigned to the agent’s present owner (ADR-014 §13).

## `account-not-listed`

**Code** `account_not_listed` · **Status** 403 · **Title** Account not listed

The resource is on an account of the platform that the agent’s owner did not list (ADR-016 §2).

## `approval-only`

**Code** `approval_only` · **Status** 403 · **Title** Approval only

The agent’s owner keeps the resource closed to agents until they approve a request for it (ADR-016 §3).

## `not-found`

**Code** `not_found` · **Status** 404 · **Title** Not found

The resource does not exist, or the caller may not know that it exists.

## `method-not-allowed`

**Code** `method_not_allowed` · **Status** 405 · **Title** Method not allowed

The resource does not support the method.

## `conflict`

**Code** `conflict` · **Status** 409 · **Title** Conflict

The request conflicts with the current state of the resource.

## `approval-unavailable`

**Code** `approval_unavailable` · **Status** 409 · **Title** Approval unavailable

The security operation needs another admin's approval, a second admin's where the realm makes it mandatory, and no other admin can give one now: none is eligible (ADR-019 Decision 7). Nothing was filed and the operation did not run. The detail points at the break-glass runbook.

## `plan-changed`

**Code** `plan_changed` · **Status** 409 · **Title** Plan changed

The import plan the request names by its digest is no longer the plan of the file against the realm: the realm, or the file, changed since the dry run. Nothing was applied; plan the import again and review what changed.

## `already-exists`

**Code** `already_exists` · **Status** 409 · **Title** Already exists

A resource with the same unique value already exists.

## `email-already-verified`

**Code** `email_already_verified` · **Status** 409 · **Title** Email address already verified

The email address is already verified.

## `verification-token-used`

**Code** `verification_token_used` · **Status** 409 · **Title** Verification token used

The email verification token has already been used.

## `last-credential`

**Code** `last_credential` · **Status** 409 · **Title** Last credential

The change would leave the account with no way to sign in, such as removing the only passkey of a passkey-only account.

## `second-factor-required`

**Code** `second_factor_required` · **Status** 409 · **Title** Second factor required

The change would remove the last second factor while the realm’s policy requires one for the account.

## `verification-token-expired`

**Code** `verification_token_expired` · **Status** 410 · **Title** Verification token expired

The email verification token has expired.

## `cursor-expired`

**Code** `cursor_expired` · **Status** 410 · **Title** Cursor expired

The `cursor` of an event stream has missed an event: retention has deleted an event after it, of a category the read covers. Read again from `earliest` and accept the gap.

## `interaction-expired`

**Code** `interaction_expired` · **Status** 410 · **Title** Interaction expired

The interaction is unknown, expired or finished, the flow cookie does not belong to it, or a finish came after the browser session its sign-in started had ended. The answer does not say which.

## `already-shown`

**Code** `already_shown` · **Status** 410 · **Title** Already shown

What the read asks for is not shown now: a new recovery-code set’s codes after the first read took them, or once their step is no longer current (#650); the TOTP set-up’s QR code or key once its step is no longer current (#654); where a device’s request came from, as text, once its confirmation is no longer current (#661). The interaction goes on.

## `request-timeout`

**Code** `request_timeout` · **Status** 408 · **Title** Request timeout

The request did not arrive whole within the time the server waits for it.

## `precondition-failed`

**Code** `precondition_failed` · **Status** 412 · **Title** Precondition failed

The `If-Match` value does not match the current `ETag` of the resource.

## `content-too-large`

**Code** `content_too_large` · **Status** 413 · **Title** Content too large

The request body is larger than the server accepts.

## `uri-too-long`

**Code** `uri_too_long` · **Status** 414 · **Title** URI too long

A segment of the request path is longer than the server accepts.

## `unsupported-media-type`

**Code** `unsupported_media_type` · **Status** 415 · **Title** Unsupported media type

The media type of the request body is not one the operation accepts.

## `misdirected-request`

**Code** `misdirected_request` · **Status** 421 · **Title** Misdirected request

The server does not answer for the host the request names, or not for this operation on that host.

## `unprocessable-content`

**Code** `unprocessable_content` · **Status** 422 · **Title** Unprocessable content

The request is well formed, but its content cannot be applied, such as a merge patch whose result fails the schema of the resource.

## `weak-password`

**Code** `weak_password` · **Status** 422 · **Title** Weak password

The new password does not meet the password policy. `reasons` lists why (`too_short`, `too_long`, `blocklisted`, `too_weak`, and `breached` for a password on the breach list). Outside the account API, `errors` carries a message for each, then any feedback, under `/password`.

## `sandbox-ceiling`

**Code** `sandbox_ceiling` · **Status** 422 · **Title** Sandbox ceiling

The realm is a sandbox realm, whose environment ceiling is staging or production, never development. `errors` names `/posture/maxEnvironmentLaxity`.

## `precondition-required`

**Code** `precondition_required` · **Status** 428 · **Title** Precondition required

The update needs an `If-Match` header.

## `too-many-requests`

**Code** `too_many_requests` · **Status** 429 · **Title** Too many requests

The caller has sent too many requests. `Retry-After`, when present, says when to try again.

## `request-header-fields-too-large`

**Code** `request_header_fields_too_large` · **Status** 431 · **Title** Request header fields too large

The request headers are larger than the server accepts.

## `internal-error`

**Code** `internal_error` · **Status** 500 · **Title** Internal error

The server failed. `trace_id` finds the failure in the server log. Also sent with any other 5xx status that has no code of its own.

## `upstream-unavailable`

**Code** `upstream_unavailable` · **Status** 502 · **Title** Upstream unavailable

The platform gave no credential that can be handed out: it did not answer, does not know the resource, takes no more calls for now or refused. No credential works because of this request.

## `service-unavailable`

**Code** `service_unavailable` · **Status** 503 · **Title** Service unavailable

The server cannot answer now, for example while a dependency is down or it is too busy. `Retry-After`, when present, says when to try again.
