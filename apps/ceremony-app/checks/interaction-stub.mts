/**
 * A stand-in for the Interaction API, for the checks that run the built
 * ceremony app: the browser checks (`serve.mts`) and CI's `ceremony-smoke`
 * job, which runs this file in a container of its own.
 *
 * Its interactions are each of a realm with a full brand block (its name and
 * footer, a logo of the realm origin, brand colours, footer links):
 *
 * - the contract's example interaction (`EXAMPLE_INTERACTION_ID`), at its
 *   identifier step, in a realm with dark mode on;
 * - `DARK_MODE_OFF_ID`, the same step in a realm that turned dark mode off;
 * - `UNKNOWN_STEP_ID`, at a step no ceremony app has a screen for;
 * - `PASSWORD_ID`, at the password step, with "Not you?" (the identifier
 *   step) beside it, and `PASSWORD_REFUSED_ID`, the same step after a wrong
 *   password (`invalid_credentials`);
 * - `LANGUAGE_ID`, at the identifier step of the interaction whose language
 *   the picker's flow chooses (#1365), whose address leads to
 *   `LANGUAGE_PASSWORD_ID`, its password step;
 * - `AGAIN_ID`, at the identifier step of a sign-in the app asked for again
 *   over a browser that is signed in (`add_account` beside it);
 * - `PATHS_ID`, at the identifier step with the paths the screen may show
 *   beside it: "Forgot password?" and "Create account". "Try another way"
 *   lists a recovery code there, which finds an account with no address
 *   whose passkey was lost (#655); the password is never beside the
 *   identifier step.
 * - `PASSWORD_RESET_OFFERED_ID`, at the password step with "Forgot
 *   password?" (`password_reset`) beside it, as the engine offers it while
 *   the realm lets the client reset (#645).
 * - The consent step (#630), each with "Not you?" and "Use another account"
 *   beside it: `CONSENT_ID`, a client of a Client ID Metadata Document with a
 *   sensitive and a dangerous scope and a resource the request named;
 *   `CONSENT_UNVERIFIED_ID`, an unverified client new to the realm, whose
 *   code goes to the host it names, asking for no scope, whose declared name
 *   holds markup and a bidirectional override (which the auth server strips:
 *   the screen must show it as plain text all the same); `CONSENT_SHARED_ID`,
 *   a homograph host under a shared-hosting suffix and on no allowlist, so
 *   with its whole client id URL (#917), a native app's redirect, the
 *   operator's audience and the remember box unchecked;
 *   `CONSENT_AGENT_ID`, an AI agent an admin registered, whose code goes to
 *   this device, with a lifespan, as while the Authority Tree is off;
 *   `CONSENT_TREE_ID`, the same agent with the whole ceiling of its tree (#1714):
 *   the agents it may start, its depth and its end, a binding code, rights of two
 *   systems, and its own words, markup among them (#1695);
 *   `CONSENT_RIGHTS_ID`, one with as many rights as a request holds;
 *   `CONSENT_RESUMED_ID`, one that continues a tree the person allowed before;
 *   and `CONSENT_FEDERATION_ID`, a federation client with a trust mark.
 * - A registration (#640, #644): `SIGN_UP_ID`, its address step with "I have
 *   an account" (the `sign_in` marker) beside it; `PASSKEY_OFFER_ID`, a
 *   registration that starts with a passkey (`webauthn_create`, the address
 *   step beside it); `SIGN_UP_CODE_ID` and `SIGN_UP_CODE_HELD_ID`, the code
 *   step a new address and one an account holds reach, the same read;
 *   `SIGN_UP_CODE_REFUSED_ID`, the same step after a wrong code; and
 *   `NEW_PASSWORD_ID`, the new account's password, with
 *   `NEW_PASSWORD_TOO_SHORT_ID`, `NEW_PASSWORD_TOO_LONG_ID`,
 *   `NEW_PASSWORD_BLOCKLISTED_ID` and `NEW_PASSWORD_TOO_WEAK_ID` after a
 *   password the engine refused for that reason.
 * - The same new-password screen at the end of a reset
 *   (`NEW_PASSWORD_RESET_ID`) and for a forced update
 *   (`NEW_PASSWORD_UPDATE_ID`, #645), and that update right after a
 *   recovery code, with the notice that the code was used
 *   (`NEW_PASSWORD_AFTER_CODE_ID`, #650).
 * - The password reset (#645): `RESET_START_ID`, "Forgot password", the
 *   reset's start when no address is held; `RESET_CODE_ID`,
 *   `RESET_CODE_UNKNOWN_ID`, `RESET_CODE_PASSKEY_ID` and
 *   `RESET_CODE_TOTP_ID`, the code step an address an account holds, an
 *   unknown one, a passkey account's and a TOTP account's reach, the same
 *   read; `RESET_CODE_REFUSED_ID`, the same step after a wrong code;
 *   `RESET_PASSKEY_ID` and `RESET_TOTP_ID`, the factor page a passkey and a
 *   TOTP account reach next, a recovery code beside it and no email code,
 *   and `RESET_TOTP_REFUSED_ID`, the TOTP's after a wrong code; and
 *   `RESET_NEW_PASSWORD_TOO_SHORT_ID` and
 *   `RESET_NEW_PASSWORD_BLOCKLISTED_ID`, the reset's new password after the
 *   engine refused one as too short and as listed.
 * - The forced password update (#635, #645), each with "Not you?" beside
 *   it: `UPDATE_CODE_ID`, the code that proves the mailbox first;
 *   `UPDATE_BREACHED_ID`, `UPDATE_ADMIN_ID` and `UPDATE_REPORT_ID`, the new
 *   password with each cause the read may name (a listed password, an
 *   admin's request, the person's report); and `UPDATE_BLOCKLISTED_ID`, the
 *   listed password's after a new one the engine refused as listed.
 * - An account's verification after its first right password (#638):
 *   `VERIFY_CODE_ID`, the six-digit code step with "Not you?" beside it, and
 *   `VERIFY_CODE_EXPIRED_ID`, the same step after an expired code.
 * - The passkey screens (#652), each passkey's options for the RP ID
 *   `localhost`, which a browser at `http://localhost:4430` (the front, by
 *   name) can use, and a page at `127.0.0.1` cannot: `PASSKEY_FIRST_ID`, the
 *   passkey-first sign-in, with the password, the address, a recovery code,
 *   "Forgot password?" and "Create account" beside it, and
 *   `PASSKEY_FIRST_REFUSED_ID`, the same after a refused passkey;
 *   `PASSWORD_PASSKEY_ID`, the password step with the passkey beside it;
 *   `PASSKEY_ACCOUNT_ID`, a passkey-bound account's passkey after its
 *   password, with "Not you?" and a recovery code beside it;
 *   `PASSKEY_ALONE_ID`, the passkey alone, as after a recovery code bound a
 *   new one (#655); `ENROL_ID`, the passkey offered after a sign-in, and
 *   `ENROL_REFUSED_ID`, the same after a refused one; and
 *   `ENROL_REQUIRED_ID`, the new passkey a recovery code binds in place of
 *   a lost one, which nothing skips. `PASSKEY_OFFER_ID` (above) holds the
 *   registration's creation options.
 * - The bot challenge (#643): `CHALLENGE_ID`, the built-in proof of work,
 *   `CHALLENGE_FAILED_ID`, the same step after a refused answer, with a new
 *   puzzle, and `CHALLENGE_HOSTED_ID`, a hosted provider the reference app
 *   cannot run; `CHALLENGE_TURNSTILE_ID` and `CHALLENGE_HCAPTCHA_ID`, the
 *   two hosted providers it frames from the challenge host (#1021), before
 *   a registration and before a sign-in's password.
 *
 * - The confirmation of an RP-initiated logout (#708): `LOGOUT_ID`, asked
 *   for by an app with a verified domain, on a browser with two accounts,
 *   and `LOGOUT_ONE_ID`, asked for by a request that named no app, on a
 *   browser with one.
 * - The account chooser (#658), each with "Use another account" beside it:
 *   `SELECT_ACCOUNT_ID`, on a browser with two accounts;
 *   `SELECT_ACCOUNT_ONE_ID` and `SELECT_ACCOUNT_WORK_ID`, the same step once
 *   one of the two was signed out, each with the other left;
 *   `SELECT_ACCOUNT_GONE_ID`, the step after an answer that named an account
 *   no longer signed in; `SELECT_ACCOUNT_FAILED_ID`, whose list the service
 *   cannot answer (`503`); `SELECT_ACCOUNT_ENDED_ID`, which ended once its
 *   page was drawn, so its list and its answers are `410`; and
 *   `SELECT_ACCOUNT_EMPTY_ID`, a browser whose accounts were all signed out
 *   since, whose list is `410` and whose "Use another account" still works.
 * - The recovery codes (#650): `RECOVERY_CODE_ID`, "use a recovery code" with
 *   "Not you?" beside it, and `RECOVERY_CODE_REFUSED_ID`, the same step after
 *   a refused code; `RECOVERY_CODES_ID`, a new set whose codes every read
 *   answers, so each check sees them, and `RECOVERY_CODES_SHOWN_ID`, a set a
 *   read took, whose reads answer `410 already_shown`; and
 *   `RECOVERY_CODES_ONCE_ID` and `RECOVERY_CODES_ONCE_NO_JS_ID`, sets shown
 *   once as the auth server shows them: the first personal read or download
 *   takes the codes, and the step's read says `shown` from then on. One check
 *   takes each.
 * - The TOTP screens (#654): `TOTP_ID`, a sign-in's code after the password,
 *   with "Not you?" and a recovery code beside it, and `TOTP_REFUSED_ID`, the
 *   same step after a refused code; `TOTP_SETUP_ID`, the required set-up of
 *   an authenticator app, with "Not you?" beside it, and
 *   `TOTP_SETUP_REFUSED_ID`, the same step after a refused first code.
 * - The account set-up (#1388): `SETUP_ID`, the page a set-up link opens,
 *   offering a passkey and a password; `SETUP_REFUSED_ID`, the same after a
 *   refused password, `SETUP_PASSKEY_REFUSED_ID`, after a refused passkey;
 *   `SETUP_PASSKEY_ID`, a set-up that offers a passkey
 *   only (a link with no address).
 * - The profile details (#1506): `PROFILE_ID`, the last step of the sign-up
 *   whose password is `PROFILE_PASSWORD`, with a required field and optional
 *   ones of every type; `PROFILE_REFUSED_ID`, the same after a refused value;
 *   `PROFILE_UPSTREAM_ID`, the first sign-in through a provider, with the
 *   values it sent; and `PROFILE_REQUESTED_ID` and `PROFILE_MISSING_ID`, a
 *   later sign-in's, asked for by an admin and for a required field with no
 *   value.
 * - The approval (#622): `APPROVAL_ID`, another admin's request with a note,
 *   the second of two approvals; `APPROVAL_OWN_ID`, the reader's own request,
 *   the first of two, with no note; `APPROVAL_REFUSED_ID`, the same as the
 *   first after a refused passkey; `APPROVAL_EXPIRED_ID`, a request whose
 *   time ran out as its page loaded. Each read expires five minutes after it
 *   is made, the expired one a second before.
 * - The approval of a change the person asked for on their own account
 *   (#1665): `ACCOUNT_APPROVAL_ID`, more rights for their AI agent;
 *   `ACCOUNT_APPROVAL_REFUSED_ID`, the same after a refused passkey; and
 *   `ACCOUNT_APPROVAL_EXPIRED_ID`, one whose time ran out as its page loaded.
 * - The admin enrolment (#622): `ADMIN_ENROLMENT_ID`, the step a right
 *   enrolment token starts, and `ADMIN_ENROLMENT_REFUSED_ID`, the same after
 *   a refused passkey.
 *
 * - A wallet (#620): `WALLET_OFFERED_ID`, the first sign-in page of a realm
 *   that accepts wallets, "Sign in with your wallet" above the address;
 *   `WALLET_ID`, the page it leads to; `WALLET_OTHER_ID` and `WALLET_HERE_ID`,
 *   the wait for a wallet on another device (its QR code) and on this one
 *   (its link), whose wallet never answers, so each check sees them;
 *   `WALLET_ANSWERED_ID`, the first of the two once the wallet answered;
 *   `WALLET_NO_CODE_ID` and `WALLET_NO_LINK_ID`, a request each cannot show;
 *   and `WALLET_RESULTS`, how a sign-in ended: signed in, refused, too late,
 *   and wallets no longer accepted. A link: `WALLET_LINK_ID`, its page,
 *   `WALLET_LINK_HERE_ID`, the wait, and `WALLET_LINK_RESULTS`, how it ended.
 * - The device authorization grant (#661): `DEVICE_CODE_ID`, the code entry,
 *   `DEVICE_CODE_REFUSED_ID`, the same step after a code that named nothing,
 *   and `DEVICE_CODE_THROTTLED_ID`, after a form post that was throttled;
 *   `DEVICE_CONFIRM_ID`, the confirmation of a verified app's request whose
 *   location, network and user agent are known, `DEVICE_CONFIRM_UNKNOWN_ID`,
 *   an unverified app's of which nothing is, and `DEVICE_CONFIRM_FAILED_ID`,
 *   whose personal data the service cannot answer (`503`); and
 *   `DEVICE_CONSENT_ID`, the consent that follows, which names no redirect
 *   and offers no switch of account. Each confirmation was asked for two
 *   minutes before it is read.
 * - The upstream identity providers (#639, #670), "Example Corp" and
 *   "Partner ID": `UPSTREAM_OFFERED_ID`, the identifier step with both beside
 *   it; `UPSTREAM_REFUSED`, the `upstream` step after a sign-in with "Partner
 *   ID" that was not completed, one id for each of its errors;
 *   `UPSTREAM_LINK_ID`, whether a new identity starts an account or joins
 *   one, `UPSTREAM_LINK_EXISTING_ID`, the same with no new account offered,
 *   and `UPSTREAM_LINK_REFUSED`, one id for each reason the link was refused;
 *   and `UPSTREAM_LINKING_ID`, the sign-in to the account it joins.
 * - The realm's own texts (#1599): `TEXTS_ID`, the identifier step of a realm
 *   that wrote its own heading (`strings.title`) and its own text for messages
 *   of the page, one of which the page cannot format and one with markup; and
 *   `TEXTS_CONSENT_ID`, a consent whose read carries texts all the same, which
 *   the auth server never sends: the app must ignore them. `POST
 *   /__checks/page-settings` (the stub's own, not the API's) takes what the
 *   admin console's checks answer of a realm (its brand, logos and texts), and
 *   answers the id of a new interaction whose step read carries them, as the
 *   auth server reads them from the realm's policies; its logos are at the
 *   auth server's path, `/interaction/v1-rc.0/brand/logo/{sha256}`.
 * - `READ_LIMITED_ID` and `READ_DOWN_ID`, whose every request is refused,
 *   with `429` and `503`.
 *
 * Any other id has ended (`410`), as the API answers it, among them
 * `REGISTRATION_CLOSED_ID`: a registration that started while sign-up was
 * allowed, which the engine ends (`interaction_expired`) once the realm or
 * the client stops allowing it. A `prompt=create` they do not allow never
 * starts an interaction: `/oauth/authorize` answers the client with an OAuth
 * error.
 *
 * It answers what the sign-in screens post, as a stateless stand-in: a form
 * post gets a `303`, and a JSON answer the `redirect` result to the same
 * page, since the stub keeps no interaction's step from one request to the
 * next. A form post whose answer leaves the realm origin (the client) gets
 * the page that leads on to it instead, as the auth server answers one
 * (`leave-page.ts`): a `303` there is refused by the page's
 * `form-action 'self'` in Chromium and WebKit. An answer is checked as the API checks one: the step's CSRF value,
 * and a `type` that is the step or an alternative the read offers.
 *
 * - The identifier: `throttled@example.com` is throttled (`429`, with
 *   `Retry-After: 30`), `unavailable@example.com` finds the service down
 *   (`503`), and any other address goes on to the password step. A JSON
 *   answer gets the refusal as a problem document; a form post at an
 *   identifier step that offers no alternatives, as the example
 *   interaction's, gets `303` to that step with the refusal
 *   as its notice (`THROTTLED_ID`, `UNAVAILABLE_ID`), as the auth server
 *   answers one (#1369). Every other refused form post, which no flow
 *   sends, gets the problem document.
 * - The password: `correct horse battery staple` signs in, which sends the
 *   browser to the client (`CLIENT_CALLBACK`); `listed horse battery
 *   staple`, a password on the breach list, leads to the forced update's
 *   code (`UPDATE_CODE_ID`); any other is refused.
 * - "Not you?" and "Use another account" start the sign-in again, at the
 *   example interaction, and so does "I have an account"; "Create account"
 *   leads to the registration's address step. "Forgot password?" beside the
 *   password, whose sign-in holds the address, leads to the reset's code
 *   for it (`RESET_CODE_ID`), and beside the identifier step to "Forgot
 *   password" (`RESET_START_ID`).
 * - "Forgot password": `alice@example.com` leads to `RESET_CODE_ID`,
 *   `passkey@example.com` to `RESET_CODE_PASSKEY_ID`, `totp@example.com` to
 *   `RESET_CODE_TOTP_ID`, and any other address to `RESET_CODE_UNKNOWN_ID`,
 *   the same page; the throttled and unavailable addresses answer as at the
 *   identifier step.
 * - The registration's address: `alice@example.com`, an address an account
 *   holds, leads to `SIGN_UP_CODE_HELD_ID`, and any other address to
 *   `SIGN_UP_CODE_ID`, the same page; the throttled and unavailable
 *   addresses answer as at the identifier step.
 * - The code: `12345678` (a registration's) goes on to the new password, and
 *   `123456` (a verification's) to the client; any other code is refused, and
 *   an answer with no code (a resend) leads back to the same page. A reset's
 *   code (`recovery`) is `24681357`: it goes on to the reset's new password,
 *   or to the factor page of a passkey or a TOTP account; an unknown
 *   address's is refused whatever is typed, since no mail went out. The
 *   forced update's goes on to its new password (`UPDATE_BREACHED_ID`), and
 *   any other code brings its step back.
 * - The reset's factor: the TOTP code `135790` goes on to the reset's new
 *   password, any other is refused (`RESET_TOTP_REFUSED_ID`); a recovery
 *   code there goes on to the reset's new password as well, used once as
 *   below, and so does the account's passkey.
 * - A sign-in's TOTP code (#654): `135790` signs in, which sends the browser
 *   to the client; `USED_TOTP_CODE`, a code the TOTP accepted already, and
 *   any other are refused alike (`TOTP_REFUSED_ID`), as the engine refuses
 *   them; `THROTTLED_TOTP_CODE` is throttled (`429`, `Retry-After: 30`). A
 *   recovery code beside it signs in. The set-up's first code: `135790`
 *   adds the app, which leads to its first set of recovery codes
 *   (`RECOVERY_CODES_ID`); any other is refused (`TOTP_SETUP_REFUSED_ID`),
 *   and `THROTTLED_TOTP_CODE` is throttled.
 * - A passkey (#652): the stub reads the response as the browser made it,
 *   not its signature: a response whose client data names the read's
 *   challenge, the ceremony's type and an origin on `localhost`, and, for a
 *   sign-in, authenticator data for the RP ID `localhost` with user presence
 *   and user verification, is right; any other is refused, on the page's
 *   refused state where it has one. A right passkey signs in, which sends
 *   the browser to the client; an offered passkey created, and the
 *   registration's, lead to a new set of recovery codes
 *   (`RECOVERY_CODES_ID`); the new passkey a recovery code binds leads to
 *   the passkey alone (`PASSKEY_ALONE_ID`). An answer with no response
 *   declines the offered passkey, which sends the browser to the client,
 *   and is refused (`400`) where the passkey is required; a name longer
 *   than 64 characters is refused (`400`).
 * - "Cancel sign-in" (`/cancel`) sends the browser to the client with
 *   `access_denied`, as the API does; the cancel of an approval or an admin
 *   enrolment leads to the realm's error page as the auth server names how
 *   it ended (`approval_finished` with `result=cancelled`,
 *   `admin_enrolment_finished` with `enrolled=false`).
 * - An approval (#622): `deny` declines, and a right passkey with `approve`
 *   approves; each leads to the error page's `approval_finished` with its
 *   result. A wrong passkey leads to `APPROVAL_REFUSED_ID`; `approve`
 *   without a response, `deny` with one and any other decision are refused
 *   (`400`). One of the person's own account (#1665) ends the same way with
 *   `operation_of=account`, its wrong passkey at `ACCOUNT_APPROVAL_REFUSED_ID`.
 * - The admin enrolment (#622): `POST /auth/admin-enrolment` (the auth
 *   server's start, which the front sends here) takes a form post from the
 *   front's origin alone (`403` otherwise): the token
 *   `ADMIN_ENROLMENT_TOKEN` leads to `ADMIN_ENROLMENT_ID`, any other to the
 *   error page's `admin_enrolment_refused`. At the step a right passkey
 *   leads to `admin_enrolment_finished` with `enrolled=true`, a wrong one to
 *   `ADMIN_ENROLMENT_REFUSED_ID`; an answer with no response or with a
 *   member the step does not take is refused (`400`).
 * - A wallet (#620): the `wallet` step with neither an account nor a device
 *   leads to its page (`WALLET_ID`); with both, to the wait for the device
 *   named (`WALLET_ANSWERED_ID` for `other`, `WALLET_HERE_ID` for `this`);
 *   with one alone it is refused (`400`), and `throttled@example.com` is
 *   throttled. The wait's own answer signs in at `WALLET_ANSWERED_ID`, goes
 *   on to the linked page at `WALLET_LINK_HERE_ID`, as after the wallet
 *   brought the browser back, and shows the same page anywhere else. A
 *   result's answer goes to the client after `signed_in`, back to the start
 *   of a new try after a refusal or a late answer, and else to the sign-in's
 *   first step, or, for a link, to the error page's `account_finished` with
 *   `result=closed`. A link's cancel leads there with `result=cancelled`.
 * - An upstream provider (#639, #670): `example-corp` comes back with an
 *   identity no account holds, at `UPSTREAM_LINK_ID`; `partner-id` declines,
 *   at the `upstream` step's page for it (`UPSTREAM_REFUSED`); any other
 *   provider is refused (`400`). The link: `create` signs the new account
 *   in, which sends the browser to the client, where the read offers it
 *   (`400` elsewhere); `link` leads to the sign-in to the person's account
 *   (`UPSTREAM_LINKING_ID`); a refused link takes no answer (`400`).
 * - The device's code (#661), read as the auth server reads it (capitals,
 *   spaces and dashes aside): `USER_CODE` leads to the confirmation;
 *   `WRONG_USER_CODE`, `EXPIRED_USER_CODE`, `USED_USER_CODE` and any other
 *   code to `DEVICE_CODE_REFUSED_ID`, alike; `THROTTLED_USER_CODE` is
 *   throttled (`429`, `Retry-After: 900`), and a form post of it gets `303`
 *   to `DEVICE_CODE_THROTTLED_ID`. The confirmation: `confirm` leads to the
 *   consent (`DEVICE_CONSENT_ID`), `deny` to the error page's
 *   `device_finished`, as the consent's `allow` and `deny` do; any other
 *   decision is refused (`400`). `GET /device` (the auth server's start,
 *   which the front sends here) leads to the code entry, and with a
 *   `user_code`, as a `verification_uri_complete` has one, to the
 *   confirmation, or for a code that names nothing to the code entry with
 *   its error.
 * - The language picker (`/locale`, #1365): with the CSRF value, a language
 *   tag in the contract's form is kept for the interaction, and a form post
 *   gets `303` back to its page (JSON, the read as it now is); the step
 *   reads return it as `chosenLocale`. `LANGUAGE_ID` and
 *   `LANGUAGE_PASSWORD_ID` are one interaction at two steps, as the auth
 *   server keeps one across its steps: a choice on either holds for both.
 *   Another CSRF value is refused (`403`), and another tag (`400`), and
 *   nothing is kept.
 * - The new password: shorter than 15 characters is refused as `too_short`,
 *   longer than 64 as `too_long`, `password1234567890` as `blocklisted` and
 *   `aaaaaaaaaaaaaaaa` as `too_weak`; any other goes to the client. A
 *   refusal leads to the page of the read's purpose for it: a reset has
 *   pages for `too_short` and `blocklisted`, a forced update for
 *   `blocklisted`; a refusal its purpose has no page for leads to the
 *   registration's.
 * - The bot challenge: a `captcha_token` that solves the read's puzzle goes on
 *   to the registration's address step; any other is refused, with a new
 *   puzzle (`CHALLENGE_FAILED_ID`). A hosted provider's step takes its
 *   provider's `HOSTED_CHALLENGE_TOKENS` token alone: Turnstile's goes on to
 *   the registration's address step, hCaptcha's to the password step
 *   (`PASSWORD_ID`); any other is refused (`400`).
 * - The consent: Allow sends the browser to the client with a code
 *   (`CLIENT_CALLBACK`), Deny with `access_denied` (`CLIENT_DENIED`); any
 *   other decision, or a `remember` other than `true`, is refused (`400`).
 * - A recovery code: each of `RECOVERY_CODES` signs in once, which sends the
 *   browser to the client, read as the engine reads it (capitals, spaces
 *   and dashes aside); a code used already or any other is refused, and
 *   `THROTTLED_RECOVERY_CODE` is throttled (`429`, `Retry-After: 30`).
 * - A new set's confirmation: `acknowledged` sends the browser to the
 *   client; an answer without it is refused (`400`), as nothing skips it.
 * - The sign-out: each decision leads to the realm's error page as the auth
 *   server sends a sign-out with nowhere to return (`logout_finished`):
 *   `logout` signed out of this account while the other stays (`LOGOUT_ID`,
 *   two accounts) or signed out (`LOGOUT_ONE_ID`, one), `logout_all` signed
 *   out of all accounts, `stay` still signed in; any other decision is
 *   refused (`400`).
 * - The account chooser: an account its list holds sends the browser to the
 *   client, with no password; the decision `sign_out` leads to the page with
 *   the account left, or, from the last one, to the sign-in's first step
 *   (the example interaction); an account it does not list, to
 *   `SELECT_ACCOUNT_GONE_ID`; any other decision is refused (`400`).
 *
 * The reset's code and factor steps name the address that reached them;
 * the forced update's steps and the reset's new password name
 * `alice@example.com`.
 *
 * Its personal read (`/personal`) answers the password and consent steps with
 * the account `alice@example.com`, the sign-out with the accounts on the
 * browser (`alice@example.com` first, the one signed out), the account chooser with the same
 * two, each with its reference, and the sign-in asked for again with the
 * same account as the identifier step's `login_hint`. The code and
 * new-password steps name the transaction's address: `alice@example.com`, or
 * `new@example.com` for a registration's new address. "Use a recovery code"
 * names `alice@example.com`; a new set's read answers its codes, and its
 * download (`/recovery-codes`) the same codes as a text file, as above. The
 * TOTP steps name `totp@example.com`, and the set-up's read its key
 * (`TOTP_SECRET`) and `otpauth://` URI; the set-up's QR read (`/qr-code`)
 * answers the image the auth server draws for that URI
 * (`totp-qr-code.svg`), and its key read (`/totp-key`) the key as plain
 * text; any other step's reads answer `410 already_shown`. An approval's
 * personal read answers its operation, the requester's note, whose request it
 * is and how many approvals it has; the admin enrolment's, the new passkey's
 * user. The wait for a wallet on this device names the link that opens it,
 * and its status read (`/wallet-status`) is `ready` at `WALLET_ANSWERED_ID`,
 * `pending` at any other wait and `moved` at any other step; the wait for a
 * wallet on another device draws its QR code (`wallet-qr-code.svg`). The
 * result `signed_in` refuses its personal read (`403`), as in a browser that
 * did not start the sign-in, so its page stays to be looked at: with the
 * read, its script answers it at once. A device confirmation's personal read
 * names the location, the network and the user agent of the request, or none
 * of them, and its text read (`/device-details`) the same as plain text; any
 * other step's answers `410 already_shown`. Every personal read, download, QR
 * read, key read and status read answers `Cache-Control: no-store`.
 *
 * Node built-ins only, run with Node's type stripping. Run as a program, it
 * listens on `PORT` (default 4431) and `HOST` (default 127.0.0.1).
 */
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';

/** The contract's example interaction id (`EXAMPLE_INTERACTION_ID`). */
export const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

/** An interaction of a realm with dark mode off. */
export const DARK_MODE_OFF_ID = 'ZGFyay1tb2RlLW9mZi1yZWFsbS1pbnRlcmFjdGlvbi0';
export const TEXTS_ID = 'b3duLXRleHRzLXJlYWxtLWludGVyYWN0aW9uLS0tLS0';
export const TEXTS_CONSENT_ID = 'b3duLXRleHRzLWNvbnNlbnQtaW50ZXJhY3Rpb24tLS0';

/** An interaction at a step the ceremony app has no screen for. */
export const UNKNOWN_STEP_ID = 'dW5rbm93bi1zdGVwLWludGVyYWN0aW9uLWlkLW9mLTM';

/** An interaction at the password step. */
export const PASSWORD_ID = 'cGFzc3dvcmQtc3RlcC1pbnRlcmFjdGlvbi1vZi0zMmI';

/**
 * The interaction whose language the picker's flow chooses (#1365), at its
 * identifier step, and the same interaction at its password step, where the
 * address leads: the choice made on one holds for both.
 */
export const LANGUAGE_ID = 'bGFuZ3VhZ2UtY2hvaWNlLWludGVyYWN0aW9uLTMyYi0';
export const LANGUAGE_PASSWORD_ID =
  'bGFuZ3VhZ2UtY2hvaWNlLXBhc3N3b3JkLTMyLWJ5dGU';

/** An interaction at the password step after a wrong password. */
export const PASSWORD_REFUSED_ID =
  'cGFzc3dvcmQtcmVmdXNlZC1pbnRlcmFjdGlvbi0zMmI';

/**
 * The example interaction's identifier step after a form post the server
 * refused (#1369): too many attempts, with a wait of 30 seconds, and a
 * service that could not answer. The read carries the refusal as its notice.
 */
export const THROTTLED_ID = 'dGhyb3R0bGVkLWlkZW50aWZpZXItaW50ZXJhY3Rpb24';
export const UNAVAILABLE_ID = 'dW5hdmFpbGFibGUtaWRlbnRpZmllci1zdGVwLW9mMzI';

/** An interaction at the identifier step of a sign-in asked for again. */
export const AGAIN_ID = 'c2lnbi1pbi1hZ2Fpbi1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the identifier step with every path beside it. */
export const PATHS_ID = 'c2lnbi1pbi1wYXRocy1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the consent step of a verified client. */
export const CONSENT_ID = 'Y29uc2VudC12ZXJpZmllZC1pbnRlcmFjdGlvbi0zMmI';

/** An interaction at the consent step of an unverified client. */
export const CONSENT_UNVERIFIED_ID =
  'Y29uc2VudC11bnZlcmlmaWVkLWludGVyYWN0aW9uLTM';

/** An interaction at the consent step of a homograph host on a shared-hosting suffix. */
export const CONSENT_SHARED_ID = 'Y29uc2VudC1zaGFyZWQtaG9zdC1pbnRlcmFjdGlvbi0';

/** An interaction at the consent step of an AI agent client. */
export const CONSENT_AGENT_ID = 'Y29uc2VudC1hZ2VudC1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the consent step of an agent whose approval starts a tree. */
export const CONSENT_TREE_ID = 'Y29uc2VudC1hZ2VudC10cmVlLWludGVyYWN0aW9uLTM';

/** An interaction at the consent step of an agent that asks for as much as a request holds. */
export const CONSENT_RIGHTS_ID = 'Y29uc2VudC1hZ2VudC1yaWdodHMtaW50ZXJhY3Rpb24';

/** An interaction at the consent step of an agent that goes on with a tree of before. */
export const CONSENT_RESUMED_ID = 'Y29uc2VudC1hZ2VudC1yZXN1bWVkLWludGVyYWN0aW8';

/** An interaction at the consent step of a federation client. */
export const CONSENT_FEDERATION_ID =
  'Y29uc2VudC1mZWRlcmF0aW9uLWludGVyYWN0aW9uLTM';

/** An interaction at a registration's address step, with "I have an account" beside it. */
export const SIGN_UP_ID = 'c2lnbi11cC1hZGRyZXNzLWludGVyYWN0aW9uLTMyYi0';

/** An interaction at a registration that starts with a passkey, the address step beside it. */
export const PASSKEY_OFFER_ID = 'cGFzc2tleS1maXJzdC1zaWduLXVwLWludGVyYWN0aW8';

/** The passkey-first sign-in (#652), and the same after a refused passkey. */
export const PASSKEY_FIRST_ID = 'cGFzc2tleS1maXJzdC1zaWduLWluLW9mLTMyLWJ5dGU';
export const PASSKEY_FIRST_REFUSED_ID =
  'cGFzc2tleS1maXJzdC1yZWZ1c2VkLW9mLTMyLWJ5dGU';

/** The password step with the passkey beside it: a sign-in with a `login_hint` (#652). */
export const PASSWORD_PASSKEY_ID =
  'cGFzc3dvcmQtcGFzc2tleS1vZmZlcmVkLW9mLTMyLWI';

/** A passkey-bound account's passkey after its password, and the passkey alone (#652). */
export const PASSKEY_ACCOUNT_ID = 'cGFzc2tleS1hY2NvdW50LWludGVyYWN0aW9uLW9mMzI';
export const PASSKEY_ALONE_ID = 'cGFzc2tleS1hbG9uZS1pbnRlcmFjdGlvbi1vZi0zMi0';

/** The passkey offered after a sign-in, the same after a refused one, and a required one (#652). */
export const ENROL_ID = 'cGFzc2tleS1lbnJvbG1lbnQtb2ZmZXJlZC1vZi0zMmI';
export const ENROL_REFUSED_ID = 'cGFzc2tleS1lbnJvbG1lbnQtcmVmdXNlZC1vZi0zMmI';
export const ENROL_REQUIRED_ID = 'cGFzc2tleS1lbnJvbG1lbnQtcmVxdWlyZWQtb2YzMmI';

/** An interaction at a registration's code step, for a new address. */
export const SIGN_UP_CODE_ID = 'c2lnbi11cC1jb2RlLW5ldy1hZGRyZXNzLWludGVyLS0';

/** An interaction at a registration's code step, for an address an account holds: the same read. */
export const SIGN_UP_CODE_HELD_ID =
  'c2lnbi11cC1jb2RlLWhlbGQtYWRkcmVzcy1pbnRlci0';

/** An interaction at a registration's code step after a wrong code. */
export const SIGN_UP_CODE_REFUSED_ID =
  'c2lnbi11cC1jb2RlLXJlZnVzZWQtaW50ZXJhY3Rpb24';

/** An interaction at a new account's password step. */
export const NEW_PASSWORD_ID = 'bmV3LXBhc3N3b3JkLXJlZ2lzdGVyLWludGVyYWN0aW8';

/** The same step after the engine refused a password for each reason. */
export const NEW_PASSWORD_TOO_SHORT_ID =
  'bmV3LXBhc3N3b3JkLXRvby1zaG9ydC1pbnRlcmFjdGk';
export const NEW_PASSWORD_TOO_LONG_ID =
  'bmV3LXBhc3N3b3JkLXRvby1sb25nLWludGVyYWN0aW8';
export const NEW_PASSWORD_BLOCKLISTED_ID =
  'bmV3LXBhc3N3b3JkLWJsb2NrbGlzdGVkLWludGVyYWM';
export const NEW_PASSWORD_TOO_WEAK_ID =
  'bmV3LXBhc3N3b3JkLXRvby13ZWFrLWludGVyYWN0aW8';

/** An interaction at the new-password step at the end of a reset. */
export const NEW_PASSWORD_RESET_ID =
  'bmV3LXBhc3N3b3JkLXJlc2V0LWludGVyYWN0aW9uLTM';

/** An interaction at the new-password step of a forced update. */
export const NEW_PASSWORD_UPDATE_ID =
  'bmV3LXBhc3N3b3JkLXVwZGF0ZS1pbnRlcmFjdGlvbi0';

/**
 * The same forced update right after a recovery code the answer took: its
 * read carries the notice `recovery_code_used` (#650).
 */
export const NEW_PASSWORD_AFTER_CODE_ID =
  'bmV3LXBhc3N3b3JkLWFmdGVyLWNvZGUtaW50ZXJhY3Q';

/** An interaction at an unverified account's code step, after its first right password. */
export const VERIFY_CODE_ID = 'dmVyaWZpY2F0aW9uLWNvZGUtaW50ZXJhY3Rpb24tMzI';

/** The same step after an expired code. */
export const VERIFY_CODE_EXPIRED_ID =
  'dmVyaWZpY2F0aW9uLWNvZGUtZXhwaXJlZC1pbnRlci0';

/** An interaction at the bot challenge, the built-in proof of work. */
export const CHALLENGE_ID = 'Ym90LWNoYWxsZW5nZS1pbnRlcmFjdGlvbi1vZi0zMmI';

/** The same step after a refused answer, with a new puzzle. */
export const CHALLENGE_FAILED_ID =
  'Ym90LWNoYWxsZW5nZS1mYWlsZWQtaW50ZXJhY3Rpb24';

/** An interaction at a bot challenge of a hosted provider. */
export const CHALLENGE_HOSTED_ID =
  'Ym90LWNoYWxsZW5nZS1ob3N0ZWQtaW50ZXJhY3Rpb24';

/** An interaction at a hosted Turnstile challenge, before a registration (#1021). */
export const CHALLENGE_TURNSTILE_ID =
  'aG9zdGVkLXR1cm5zdGlsZS1zaWduLXVwLWludGVyYWM';

/** An interaction at a hosted hCaptcha challenge, before a sign-in's password (#1021). */
export const CHALLENGE_HCAPTCHA_ID =
  'aG9zdGVkLWhjYXB0Y2hhLXNpZ24taW4taW50ZXJhY3Q';

/** The token each hosted provider's stand-in script hands the frame, which the stub takes. */
export const HOSTED_CHALLENGE_TOKENS = {
  turnstile: 'ui-checks.turnstile-token',
  hcaptcha: 'ui-checks.hcaptcha-token',
} as const;

/** An interaction at the sign-out's confirm step, of a verified app, on a browser with two accounts. */
export const LOGOUT_ID = 'bG9nb3V0LWNvbmZpcm0tdHdvLWFjY291bnRzLWludGU';

/** An interaction at the sign-out's confirm step, of no app, on a browser with one account. */
export const LOGOUT_ONE_ID = 'bG9nb3V0LWNvbmZpcm0tb25lLWFjY291bnQtaW50ZXI';

/** An interaction at the account chooser, on a browser with two accounts (#658). */
export const SELECT_ACCOUNT_ID = 'c2VsZWN0LWFjY291bnQtdHdvLWludGVyYWN0aW9uLW8';

/** The same step once the second of the two was signed out, and once the first was. */
export const SELECT_ACCOUNT_ONE_ID =
  'c2VsZWN0LWFjY291bnQtb25lLWludGVyYWN0aW9uLW8';
export const SELECT_ACCOUNT_WORK_ID =
  'c2VsZWN0LWFjY291bnQtd29yay1pbnRlcmFjdGlvbi0';

/** The same step after an answer that named an account no longer signed in. */
export const SELECT_ACCOUNT_GONE_ID =
  'c2VsZWN0LWFjY291bnQtZ29uZS1pbnRlcmFjdGlvbi0';

/** A chooser whose list the service cannot answer. */
export const SELECT_ACCOUNT_FAILED_ID =
  'c2VsZWN0LWFjY291bnQtZmFpbGVkLWludGVyYWN0aW8';

/** A chooser that ended once its page was drawn: its list and its answers are `410`. */
export const SELECT_ACCOUNT_ENDED_ID =
  'c2VsZWN0LWFjY291bnQtZW5kZWQtaW50ZXJhY3Rpb24';

/** A chooser on a browser with no account left: its list is `410`, and its answers work. */
export const SELECT_ACCOUNT_EMPTY_ID =
  'c2VsZWN0LWFjY291bnQtZW1wdHktaW50ZXJhY3Rpb24';

/** An interaction at "use a recovery code", with "Not you?" beside it. */
export const RECOVERY_CODE_ID = 'cmVjb3ZlcnktY29kZS1zdGVwLWludGVyYWN0aW9uLTM';

/** The same step after a refused code. */
export const RECOVERY_CODE_REFUSED_ID =
  'cmVjb3ZlcnktY29kZS1yZWZ1c2VkLWludGVyYWN0aW8';

/** An interaction at a new recovery-code set, whose codes every read answers. */
export const RECOVERY_CODES_ID = 'cmVjb3ZlcnktY29kZXMtbmV3LXNldC1pbnRlcmFjdGk';

/** The same step once a read took its codes. */
export const RECOVERY_CODES_SHOWN_ID =
  'cmVjb3ZlcnktY29kZXMtc2hvd24taW50ZXJhY3Rpb24';

/** Two new sets whose codes are shown once, as the auth server shows them: one per check. */
export const RECOVERY_CODES_ONCE_ID =
  'cmVjb3ZlcnktY29kZXMtb25jZS1qcy1pbnRlcmFjdGk';
export const RECOVERY_CODES_ONCE_NO_JS_ID =
  'cmVjb3ZlcnktY29kZXMtb25jZS1uby1qcy1pbnRlcmE';

/** A sign-in's TOTP code after the password, with "Not you?" and a recovery code beside it (#654). */
export const TOTP_ID = 'dG90cC1jb2RlLXNpZ24taW4taW50ZXJhY3Rpb24tMzI';

/** The same step after a refused code. */
export const TOTP_REFUSED_ID = 'dG90cC1jb2RlLXJlZnVzZWQtaW50ZXJhY3Rpb24tMzI';

/** The required set-up of an authenticator app, with "Not you?" beside it. */
export const TOTP_SETUP_ID = 'dG90cC1zZXR1cC1yZXF1aXJlZC1pbnRlcmFjdGlvbjM';

/** The same step after a refused first code. */
export const TOTP_SETUP_REFUSED_ID =
  'dG90cC1zZXR1cC1yZWZ1c2VkLWludGVyYWN0aW9uLTM';

/** The set-up of an account an admin created, offering a passkey and a password (#1388). */
export const SETUP_ID = 'YWNjb3VudC1zZXR1cC1ib3RoLWludGVyYWN0aW9uLTM';

/** The same step after a refused password. */
export const SETUP_REFUSED_ID = 'YWNjb3VudC1zZXR1cC1yZWZ1c2VkLWludGVyYWN0LTM';

/** The same step after a refused passkey. */
export const SETUP_PASSKEY_REFUSED_ID =
  'YWNjb3VudC1zZXR1cC1wYXNza2V5LXJlZnVzZWQtLS0';

/** A set-up that offers a passkey only: its link held no address. */
export const SETUP_PASSKEY_ID = 'YWNjb3VudC1zZXR1cC1wYXNza2V5LWludGVyYWN0LTM';

/** The person's profile details (#1506), last in a sign-up. */
export const PROFILE_ID = 'cHJvZmlsZS1zaWduLXVwLWludGVyYWN0aW9uLW9mcy0';

/** The same step after a refused value. */
export const PROFILE_REFUSED_ID = 'cHJvZmlsZS1yZWZ1c2VkLWludGVyYWN0aW9uLTMyYi0';

/** The details at a first sign-in through a provider, which sent some of them. */
export const PROFILE_UPSTREAM_ID =
  'cHJvZmlsZS11cHN0cmVhbS1pbnRlcmFjdGlvbi0zMi0';

/** The details at a later sign-in: an admin asked for them. */
export const PROFILE_REQUESTED_ID =
  'cHJvZmlsZS1yZXF1ZXN0ZWQtaW50ZXJhY3Rpb24tMy0';

/** The details at a later sign-in: a required field has no value. */
export const PROFILE_MISSING_ID = 'cHJvZmlsZS1taXNzaW5nLWludGVyYWN0aW9uLTMyYi0';

/**
 * The approval (#622): another admin's request with a note, the reader's own, the first after a
 * refused passkey, and one that expired as its page loaded.
 */
export const APPROVAL_ID = 'YXBwcm92YWwtb2YtYW5vdGhlci1hZG1pbnMtcmVxdWV';
export const APPROVAL_OWN_ID = 'YXBwcm92YWwtb2YteW91ci1vd24tcmVxdWVzdC1pbnR';
export const APPROVAL_REFUSED_ID =
  'YXBwcm92YWwtcmVmdXNlZC1wYXNza2V5LWludGVyYWN';
export const APPROVAL_EXPIRED_ID =
  'YXBwcm92YWwtZXhwaXJlZC1yZXF1ZXN0LWludGVyYWN';

/**
 * The approval of a change the person asked for on their own account (#1665), the same after a
 * refused passkey, and one that expired as its page loaded.
 */
export const ACCOUNT_APPROVAL_ID =
  'YWNjb3VudC1hcHByb3ZhbC1vd24tY2hhbmdlLTMyYnk';
export const ACCOUNT_APPROVAL_REFUSED_ID =
  'YWNjb3VudC1hcHByb3ZhbC1yZWZ1c2VkLXBhc3NrZXk';
export const ACCOUNT_APPROVAL_EXPIRED_ID =
  'YWNjb3VudC1hcHByb3ZhbC1leHBpcmVkLXJlcXVlc3Q';

/** The admin enrolment's step (#622), and the same after a refused passkey. */
export const ADMIN_ENROLMENT_ID = 'YWRtaW4tZW5yb2xtZW50LXN0ZXAtaW50ZXJhY3Rpb24';
export const ADMIN_ENROLMENT_REFUSED_ID =
  'YWRtaW4tZW5yb2xtZW50LXJlZnVzZWQtaW50ZXJhY3R';

/** The enrolment token the stub's start takes, as the break-glass CLI prints one in its link. */
export const ADMIN_ENROLMENT_TOKEN =
  'YWRtaW4tZW5yb2xtZW50LXRva2VuLW9mLTMyLXJhbmR';

/** Where the ceremony app's enrolment page posts its token: the auth server's start. */
export const ADMIN_ENROLMENT_START = '/auth/admin-enrolment';

/** An interaction at the password step with "Forgot password?" beside it (#645). */
export const PASSWORD_RESET_OFFERED_ID =
  'cGFzc3dvcmQtc3RlcC1yZXNldC1vZmZlcmVkLW9mMzI';

/** An interaction at "Forgot password": a reset with no address held. */
export const RESET_START_ID = 'cmVzZXQtc3RhcnQtaW50ZXJhY3Rpb24tb2YtMzItYnk';

/** The reset's code step, as an address an account holds, an unknown one, a passkey account's and a TOTP account's reach it: the same read. */
export const RESET_CODE_ID = 'cmVzZXQtY29kZS1rbm93bi1hZGRyZXNzLW9mLTMyYnk';
export const RESET_CODE_UNKNOWN_ID =
  'cmVzZXQtY29kZS11bmtub3duLWFkZHJlc3Mtb2YtMzI';
export const RESET_CODE_PASSKEY_ID =
  'cmVzZXQtY29kZS1wYXNza2V5LWFjY291bnQtb2YtMzI';
export const RESET_CODE_TOTP_ID = 'cmVzZXQtY29kZS10b3RwLWFjY291bnQtb2YtMzItYnk';

/** The reset's code step after a wrong code. */
export const RESET_CODE_REFUSED_ID =
  'cmVzZXQtY29kZS1yZWZ1c2VkLWludGVyYWN0aW9uLTM';

/** The reset's factor page: a passkey account's, a TOTP account's, and the TOTP's after a wrong code. */
export const RESET_PASSKEY_ID = 'cmVzZXQtZmFjdG9yLXBhc3NrZXktaW50ZXJhY3Rpb24';
export const RESET_TOTP_ID = 'cmVzZXQtZmFjdG9yLXRvdHAtaW50ZXJhY3Rpb24tMzI';
export const RESET_TOTP_REFUSED_ID =
  'cmVzZXQtZmFjdG9yLXRvdHAtcmVmdXNlZC1pbnRlci0';

/** The reset's new password after the engine refused one as too short, and as listed. */
export const RESET_NEW_PASSWORD_TOO_SHORT_ID =
  'cmVzZXQtbmV3LXBhc3N3b3JkLXRvby1zaG9ydC1pbnQ';
export const RESET_NEW_PASSWORD_BLOCKLISTED_ID =
  'cmVzZXQtbmV3LXBhc3N3b3JkLWJsb2NrbGlzdGVkLWk';

/** The forced update's code, which proves the mailbox before the new password. */
export const UPDATE_CODE_ID = 'dXBkYXRlLWNvZGUtaW50ZXJhY3Rpb24tb2YtMzItYnk';

/** The forced update's new password, by its cause: a listed password, an admin, the person's report. */
export const UPDATE_BREACHED_ID = 'dXBkYXRlLWJyZWFjaGVkLWludGVyYWN0aW9uLW9mLTM';
export const UPDATE_ADMIN_ID = 'dXBkYXRlLWFkbWluLWludGVyYWN0aW9uLW9mLTMyLWI';
export const UPDATE_REPORT_ID = 'dXBkYXRlLXVzZXItcmVwb3J0LWludGVyYWN0aW9uLTM';

/** The listed password's update after a new password the engine refused as listed. */
export const UPDATE_BLOCKLISTED_ID =
  'dXBkYXRlLWJsb2NrbGlzdGVkLWludGVyYWN0aW9uLTM';

/** A registration the engine ended once sign-up stopped being allowed: ended, as any unknown id. */
export const REGISTRATION_CLOSED_ID =
  'cmVnaXN0cmF0aW9uLWNsb3NlZC1pbnRlcmFjdGlvbi0';

/** The first sign-in page of a realm that accepts wallets, and the page its button leads to (#620). */
export const WALLET_OFFERED_ID = 'c3RhcnQtd2FsbGV0LW9mZmVyZWQtaW50ZXJhY3Rpb24';
export const WALLET_ID = 'd2FsbGV0LXN0ZXAtc2lnbi1pbi1pbnRlcmFjdGlvbi0';

/** The wait for a wallet on another device, the same once it answered, and on this device. */
export const WALLET_OTHER_ID = 'd2FsbGV0LXJlcXVlc3Qtb3RoZXItZGV2aWNlLWludGU';
export const WALLET_ANSWERED_ID = 'd2FsbGV0LXJlcXVlc3Qtb3RoZXItYW5zd2VyZWQtaW4';
export const WALLET_HERE_ID = 'd2FsbGV0LXJlcXVlc3QtdGhpcy1kZXZpY2UtaW50ZXI';

/** A wallet's request too large for a QR code, and one whose link a page must not open. */
export const WALLET_NO_CODE_ID = 'd2FsbGV0LXJlcXVlc3QtdG9vLWxhcmdlLWludGVyYWM';
export const WALLET_NO_LINK_ID = 'd2FsbGV0LXJlcXVlc3Qtbm8tbGluay1pbnRlcmFjdGk';

/** The page that links a wallet's credential to the signed-in account, and its wait. */
export const WALLET_LINK_ID = 'd2FsbGV0LWxpbmstc3RlcC1pbnRlcmFjdGlvbi1vZi0';
export const WALLET_LINK_HERE_ID =
  'd2FsbGV0LWxpbmstcmVxdWVzdC10aGlzLWRldmljZS0';

/** The code entry of the device authorization grant (#661), after a refused code, and once throttled. */
export const DEVICE_CODE_ID = 'ZGV2aWNlLWNvZGUtZW50cnktaW50ZXJhY3Rpb24tMzI';
export const DEVICE_CODE_REFUSED_ID =
  'ZGV2aWNlLWNvZGUtcmVmdXNlZC1pbnRlcmFjdGlvbi0';
export const DEVICE_CODE_THROTTLED_ID =
  'ZGV2aWNlLWNvZGUtdGhyb3R0bGVkLWludGVyYWN0aW8';

/** A device's confirmation: all of its request known, nothing known, and a read that fails. */
export const DEVICE_CONFIRM_ID = 'ZGV2aWNlLWNvbmZpcm0tdmVyaWZpZWQtaW50ZXJhY3Q';
export const DEVICE_CONFIRM_UNKNOWN_ID =
  'ZGV2aWNlLWNvbmZpcm0tdW5rbm93bi1pbnRlcmFjdGk';
export const DEVICE_CONFIRM_FAILED_ID =
  'ZGV2aWNlLWNvbmZpcm0tZmFpbGVkLWludGVyYWN0aW8';

/** The consent that follows a confirmed device. */
export const DEVICE_CONSENT_ID = 'ZGV2aWNlLWNvbnNlbnQtaW50ZXJhY3Rpb24tb2YtMzI';

/** How a wallet sign-in ended, by its outcome. */
export const WALLET_RESULTS = {
  signed_in: 'd2FsbGV0LXNpZ25lZC1pbi1pbnRlcmFjdGlvbi1vZi0',
  rejected: 'd2FsbGV0LXJlamVjdGVkLWludGVyYWN0aW9uLW9mLTM',
  expired: 'd2FsbGV0LWV4cGlyZWQtaW50ZXJhY3Rpb24tb2YtMzI',
  unavailable: 'd2FsbGV0LXVuYXZhaWxhYmxlLWludGVyYWN0aW9uLW8',
} as const;

/** How a wallet link ended, by its outcome. */
export const WALLET_LINK_RESULTS = {
  linked: 'd2FsbGV0LWxpbmtlZC1pbnRlcmFjdGlvbi1vZi0zMi0',
  rebound: 'd2FsbGV0LXJlYm91bmQtaW50ZXJhY3Rpb24tb2YtMzI',
  conflict: 'd2FsbGV0LWNvbmZsaWN0LWludGVyYWN0aW9uLW9mLTM',
  rejected: 'd2FsbGV0LWxpbmstcmVqZWN0ZWQtaW50ZXJhY3Rpb24',
  expired: 'd2FsbGV0LWxpbmstZXhwaXJlZC1pbnRlcmFjdGlvbi0',
  unavailable: 'd2FsbGV0LWxpbmstdW5hdmFpbGFibGUtaW50ZXJhY3Q',
} as const;

/** The identifier step with two upstream identity providers beside it (#639). */
export const UPSTREAM_OFFERED_ID =
  'c3RhcnQtcHJvdmlkZXJzLW9mZmVyZWQtLS0tLS0tLS0';

/** The `upstream` step after a sign-in a provider did not complete (#639, #1081), by its error. */
export const UPSTREAM_REFUSED = {
  provider_declined: 'dXBzdHJlYW0tZGVjbGluZWQtLS0tLS0tLS0tLS0tLS0',
  provider_error: 'dXBzdHJlYW0tZXJyb3ItLS0tLS0tLS0tLS0tLS0tLS0',
  provider_unavailable: 'dXBzdHJlYW0tdW5hdmFpbGFibGUtLS0tLS0tLS0tLS0',
  unknown_identity: 'dXBzdHJlYW0tdW5rbm93bi1pZGVudGl0eS0tLS0tLS0',
  too_many_requests: 'dXBzdHJlYW0tdGhyb3R0bGVkLS0tLS0tLS0tLS0tLS0',
  service_unavailable: 'dXBzdHJlYW0tc2VydmljZS11bmF2YWlsYWJsZS0tLS0',
} as const;

/** What a new upstream identity joins (#670): with a new account offered, and without. */
export const UPSTREAM_LINK_ID = 'dXBzdHJlYW0tbGluay1zdGVwLS0tLS0tLS0tLS0tLS0';
export const UPSTREAM_LINK_EXISTING_ID =
  'dXBzdHJlYW0tbGluay1leGlzdGluZy1vbmx5LS0tLS0';

/** The same step once the link was refused, which only its cancel ends, by its error. */
export const UPSTREAM_LINK_REFUSED = {
  already_linked: 'dXBzdHJlYW0tYWxyZWFkeS1saW5rZWQtLS0tLS0tLS0',
  provider_linked: 'dXBzdHJlYW0tcHJvdmlkZXItbGlua2VkLS0tLS0tLS0',
  account_unavailable: 'dXBzdHJlYW0tYWNjb3VudC11bmF2YWlsYWJsZS0tLS0',
} as const;

/** The sign-in to the account the provider is linked to (`upstreamLink`, #670). */
export const UPSTREAM_LINKING_ID =
  'dXBzdHJlYW0tbGlua2luZy1zaWduLWluLS0tLS0tLS0';

/** An interaction whose step read is refused with `429`, and one with `503`. */
export const READ_LIMITED_ID = 'c3RlcC1yZWFkLWxpbWl0ZWQtLS0tLS0tLS0tLS0tLS0';
export const READ_DOWN_ID = 'c3RlcC1yZWFkLWFwaS1kb3duLS0tLS0tLS0tLS0tLS0';

/** The link that opens the wallet on this device, as the personal read gives it (#620). */
export const WALLET_INVOCATION_URI =
  'openid4vp://?client_id=x509_san_dns%3Aauth.example.com&request_uri=https%3A%2F%2Fauth.example.com%2Foid4vp%2Frequest%2Fc3R1Yi13YWxsZXQtcmVxdWVzdC1zdGF0ZS1vZi0zMi0&request_uri_method=post';

/**
 * The realm's error page as the auth server names how an account ceremony no
 * app started ended (`account_finished`, #709), such as a wallet link.
 */
const accountEnd = (result: 'closed' | 'cancelled') =>
  `/ui/error?code=account_finished&trace_id=stub-api-trace&result=${result}`;

/** Where the realm origin serves the stub's logos (`serve.mts`). */
export const LOGO_PATH = '/brand/logo.svg';
export const DARK_LOGO_PATH = '/brand/logo-dark.svg';
/** Where the auth server serves a realm's logo, by its SHA-256 (#1599). */
const LOGO_PREFIX = '/interaction/v1-rc.0/brand/logo/';
/** The stub's own path that starts a sign-in of a realm with the settings posted (#1599). */
export const PAGE_SETTINGS_START = '/__checks/page-settings';

/** Where a right password sends the browser: the client, on an origin of its own (`serve.mts`). */
export const CLIENT_CALLBACK =
  'http://127.0.0.1:4433/callback?code=stub-authorization-code';

/** The realm's error page after a sign-out, as the auth server names it (`logout_finished`, #708). */
const SIGNED_OUT_PAGE =
  '/ui/error?code=logout_finished&trace_id=stub-api-trace&signed_out=true';

/** Where a denied consent sends the browser: the client, with `access_denied`. */
export const CLIENT_DENIED =
  'http://127.0.0.1:4433/callback?error=access_denied';

/** The account the stub's personal reads name. */
export const ACCOUNT = 'alice@example.com';

/** The password that signs in. */
export const PASSWORD = 'correct horse battery staple';

/** A password on the breach list: it signs in to the forced update (#635). */
export const LISTED_PASSWORD = 'listed horse battery staple';

/** The addresses "Forgot password" knows besides the account's: a passkey account's, a TOTP account's. */
export const PASSKEY_ACCOUNT = 'passkey@example.com';
export const TOTP_ACCOUNT = 'totp@example.com';

/** An address no account holds, as a reset's checks type it. */
export const UNKNOWN_ACCOUNT = 'nobody@example.com';

/** The code a reset's mail holds, and the forced update's. */
export const RESET_CODE = '24681357';

/** The TOTP code the reset's factor page, a sign-in's code and the set-up take. */
export const TOTP_CODE = '135790';

/** A TOTP code the account's TOTP accepted already: refused as a wrong one is (#653). */
export const USED_TOTP_CODE = '864200';

/** A TOTP code whose answer is throttled. */
export const THROTTLED_TOTP_CODE = '000000';

/** The set-up's key, as the personal read gives it, and the URI its QR code holds. */
export const TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
export const TOTP_URI = `otpauth://totp/Example:totp%40example.com?secret=${TOTP_SECRET}&issuer=Example&algorithm=SHA1&digits=6&period=30`;

/**
 * The set-up's QR code: the auth server's image of `TOTP_URI`, drawn once
 * with its encoder (`apps/auth-server/src/app/helpers/qr-code.ts`), as the
 * stub runs on Node built-ins alone.
 */
const TOTP_QR_CODE = readFileSync(
  new URL('./totp-qr-code.svg', import.meta.url),
  'utf8'
);

/** The QR code of a wallet's request: the auth server's image of `WALLET_INVOCATION_URI`, drawn the same way. */
const WALLET_QR_CODE = readFileSync(
  new URL('./wallet-qr-code.svg', import.meta.url),
  'utf8'
);

/** The address a registration names when no account holds it. */
export const NEW_ACCOUNT = 'new@example.com';

/** The code a registration's mail holds, and a verification's. */
export const SIGN_UP_CODE = '12345678';
export const VERIFY_CODE = '123456';

/** A new password the engine refuses as listed, and one it refuses as too weak. */
export const BLOCKLISTED_PASSWORD = 'password1234567890';
export const WEAK_PASSWORD = 'aaaaaaaaaaaaaaaa';

/** A new account's password whose sign-up goes on to the profile details (#1506). */
export const PROFILE_PASSWORD = 'tell us more about yourself';

/** The new set's ten codes, which also sign in, each once. */
export const RECOVERY_CODES: readonly string[] = [
  'b4xm-q7rd-n2kc-w5tz',
  'h3vp-z6ga-m4yl-e7sq',
  'r5tj-c2wn-k7fx-p3du',
  'm6ze-t4bh-q2vr-y5ka',
  'w7cn-e3pq-u5dg-z2lm',
  'f2ky-r6ux-a4tw-n7bh',
  'q5gd-l3mz-v7ec-t2ry',
  'y4ua-p5kt-h6zn-c3wf',
  'e7rb-w2dy-f3qm-k6vx',
  'n3lh-b7cs-y2ua-r4gp',
];

/** A recovery code the stub takes every time, so that each walk of a replay signs in with it. */
export const REPLAYED_RECOVERY_CODE = 'j8pw-4mtx-k3vb-s6hc';

/** A recovery code the stub answers as throttled. */
export const THROTTLED_RECOVERY_CODE = 'tttt-tttt-tttt-tttt';

/** The code a device shows (#661), as it shows it. */
export const USER_CODE = 'WDJB-MJHT';

/** Codes that name nothing: one no device was given, one that ran out and one used already. */
export const WRONG_USER_CODE = 'BCDF-GHJK';
export const EXPIRED_USER_CODE = 'KLMN-PQRS';
export const USED_USER_CODE = 'TVWX-ZBCD';

/** A code whose entry is throttled. */
export const THROTTLED_USER_CODE = 'ZZZZ-ZZZZ';

/** The auth server's start of a code entry, which a device shows as its verification URI (#660). */
export const DEVICE_START = '/device';

/** The new-password policy's lengths, as the step's params say them. */
const MIN_LENGTH = 15;
const MAX_LENGTH = 64;

/** The bot challenge's puzzles: a challenge (base64url text) and a difficulty the checks solve fast. */
const PUZZLE = {
  challenge: 'c3R1Yi1ib3QtY2hhbGxlbmdlLW9mLTMyLXJhbmRvbS0',
  difficulty: 12,
};
const NEW_PUZZLE = {
  challenge: 'c3R1Yi1ib3QtY2hhbGxlbmdlLXRoZS1zZWNvbmQtb24',
  difficulty: 12,
};

const step = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;
const IDENTIFIER = step('identifier');
const PASSWORD_STEP = step('password');
const CONSENT = step('consent');
const EMAIL_CODE = step('email_code');
const NEW_PASSWORD = step('new_password');
const CAPTCHA = step('captcha');
const LOGOUT_CONFIRM = step('logout_confirm');
const SELECT_ACCOUNT = step('select_account');
const RECOVERY_CODE = step('recovery_code');
const RECOVERY_CODES_STEP = step('recovery_codes');
const DEVICE_CODE = step('device_code');
const DEVICE_CONFIRM = step('device_confirm');
const PASSWORD_RESET = step('password_reset');
const WEBAUTHN_GET = step('webauthn_get');
const WEBAUTHN_CREATE = step('webauthn_create');
const TOTP = step('totp');
const TOTP_SETUP = step('totp_setup');
const ACCOUNT_SETUP = step('account_setup');
const PROFILE = step('profile');
const APPROVAL = step('approval');
const ADMIN_ENROLMENT = step('admin_enrolment');
const WALLET = step('wallet');
const WALLET_LINK = step('wallet_link');
const WALLET_PRESENTATION = step('wallet_presentation');
const WALLET_RESULT = step('wallet_result');
const UPSTREAM = step('upstream');
const UPSTREAM_LINK = step('upstream_link');

/**
 * The RP ID of every passkey the stub asks for: a browser at
 * `http://localhost:4430` can use it, as an IP address is never an RP ID.
 */
export const PASSKEY_RP_ID = 'localhost';

/** The challenge of every passkey ceremony the stub asks for. */
const PASSKEY_CHALLENGE = 'c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ';

/** A sign-in ceremony's params, as the engine makes them (`webauthn_get`). */
const ASSERTION_PARAMS = {
  challenge: PASSKEY_CHALLENGE,
  rpId: PASSKEY_RP_ID,
  timeout: 300000,
  userVerification: 'required',
};

/** The params of an approval of a change of the person's own account (#1665). */
const ACCOUNT_APPROVAL_PARAMS = { ...ASSERTION_PARAMS, operationOf: 'account' };

/** A registration ceremony's creation options, as the engine makes them (`webauthn_create`). */
const CREATION_OPTIONS = {
  challenge: PASSKEY_CHALLENGE,
  rp: { id: PASSKEY_RP_ID, name: 'Example realm' },
  pubKeyCredParams: [
    { type: 'public-key', alg: -8 },
    { type: 'public-key', alg: -7 },
    { type: 'public-key', alg: -257 },
  ],
  timeout: 300000,
  authenticatorSelection: {
    residentKey: 'required',
    userVerification: 'required',
  },
  attestation: 'none',
};

/** The user handle of the account a passkey is created for, as base64url. */
const USER_HANDLE = 'c3R1Yi1wYXNza2V5LXVzZXItaGFuZGxlLW9mLTMyYi0';

/** A refused answer's trace id, as the reads carry it. */
const TRACE_ID = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';

/** The CSRF value of every step view the stub serves. */
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';

/** A realm's brand block, as the contract shapes it (`Brand`). */
function brand(darkMode: 'enabled' | 'disabled') {
  return {
    logo: {
      light: { url: LOGO_PATH, width: 160, height: 40 },
      dark: { url: DARK_LOGO_PATH, width: 160, height: 40 },
    },
    // Blue in place of the app's primary: the pages load the brand stylesheet.
    colors: { light: { primary: '#1d4ed8' }, dark: { primary: '#2563eb' } },
    font: 'system',
    links: {
      terms: 'https://example.com/terms',
      privacy: 'https://example.com/privacy',
      help: 'https://example.com/help',
    },
    strings: {
      en: {
        name: 'Example realm',
        footer: 'Example realm is run by Example Ltd.',
      },
    },
    darkMode,
  };
}

/**
 * A realm's own texts, in the page's language and in another: one the page shows, one with markup
 * it takes out, one it cannot format, so QAuth's own shows, and one of the consent.
 */
const OWN_TEXTS = {
  en: {
    'ceremony.title': 'Welcome to Example',
    'ceremony.sign-in.identifier.label': 'Your work <b>email</b>',
    'ceremony.sign-in.identifier.submit': 'Go on {nowhere',
    'ceremony.consent.heading': 'Nothing to see here',
    'ceremony.consent.title': 'Nothing to see here',
  },
  de: { 'ceremony.sign-in.identifier.label': 'E-Mail-Adresse' },
};

interface StepRead {
  readonly step: string;
  readonly alternatives: readonly string[];
  readonly [member: string]: unknown;
}

/** A step read at `name`, with `alternatives` and any other members. */
function stepRead(
  name: string,
  darkMode: 'enabled' | 'disabled',
  alternatives: readonly string[] = [],
  extra: Record<string, unknown> = {}
): StepRead {
  return {
    step: step(name),
    alternatives: alternatives.map(step),
    params: {},
    csrf: CSRF,
    brand: brand(darkMode),
    expiresAt: '2099-01-01T00:00:00Z',
    ...extra,
  };
}

/** A consent step read: its client (`ClientDisplay`) and its params, with the account switches beside it. */
function consentRead(
  client: Record<string, unknown>,
  params: Record<string, unknown>
): StepRead {
  return stepRead('consent', 'enabled', ['identifier', 'add_account'], {
    params: {
      [CONSENT]: {
        scopes: [],
        resources: [],
        remember_default: true,
        ...params,
      },
    },
    client,
  });
}

/** The ceiling of a tree of which an operator and a request say the least. */
const SMALL_TREE = { agents: [], max_depth: 4, continues: false, rights: [] };

/** A ceiling with every member the consent step has. */
const TREE = {
  ...SMALL_TREE,
  agents: [
    { client_id: 'release-agent', name: 'Example Agent' },
    { client_id: 'https://reviewer.example.com/oauth/client.json' },
    { client_id: 'tester', name: 'Example Tester' },
  ],
  ends_at: '2099-01-31T09:30:00Z',
  binding_code: 'K7PX29QD',
  purpose: 'Open the <b>release</b> PR',
  task: 'pr-open',
  session_ref: 'widgets, terminal 2',
  rights: [
    {
      adapters: ['code-host'],
      locations: [
        'https://git.example.com/acme/widgets',
        'https://git.example.com/acme/gears',
      ],
      actions: ['contents:read', 'pull_requests:write'],
    },
    {
      adapters: ['ci', 'deploys'],
      locations: ['https://ci.example.com/acme'],
      actions: ['runs:read'],
    },
  ],
};

/** As much as the 4096 bytes of `authorization_details` hold: the longest place and action first. */
const MANY_RIGHTS = [
  {
    adapters: ['code-host'],
    locations: [`https://git.example.com/${'acme-widgets/'.repeat(37)}v2.0.0/`],
    actions: [`contents:${'read-and-'.repeat(13)}v2`],
  },
  ...Array.from({ length: 7 }, (_, group) => ({
    adapters: ['code-host'],
    locations: Array.from(
      { length: 5 },
      (_, n) => `https://git.example.com/acme/part-${group}${n}`
    ),
    actions: Array.from({ length: 6 }, (_, n) => `part-${group}${n}:write`),
  })),
];

/** The consent step of an AI agent, with the ceiling of the tree its approval starts when it starts one. */
function agentRead(tree?: Record<string, unknown>): StepRead {
  const agents = (tree?.['agents'] ?? []) as { client_id: string }[];
  return consentRead(
    {
      kind: 'admin_registered',
      verifiedDomain: {
        host: 'agent.example.com',
        registrableDomain: 'example.com',
        sharedHosting: false,
      },
      redirect: { target: 'this_device' },
      declaredName: 'Example Agent',
      newClient: false,
    },
    {
      scopes: [
        {
          scope: 'openid',
          text: 'Verify your identity',
          sensitive: false,
          dangerous: false,
        },
        {
          scope: 'agent:exec',
          text: 'Run tasks for you',
          sensitive: false,
          dangerous: true,
        },
      ],
      ...(agents.length === 0
        ? {}
        : {
            resources: ['https://api.example.com/notes'],
            audience: agents.map((agent) => agent.client_id),
          }),
      agent: {
        max_lifespan: 2_592_000,
        ...(tree === undefined ? {} : { tree }),
      },
    }
  );
}

const CONSENT_READS: readonly (readonly [string, StepRead])[] = [
  [
    CONSENT_ID,
    consentRead(
      {
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        redirect: { target: 'host', host: 'notes.example.com' },
        declaredName: 'Example Notes',
        newClient: false,
      },
      {
        scopes: [
          {
            scope: 'openid',
            text: 'Verify your identity',
            sensitive: false,
            dangerous: false,
          },
          {
            scope: 'notes:read',
            text: 'Read your notes',
            sensitive: true,
            dangerous: false,
          },
          {
            scope: 'write:notes',
            text: 'Change and delete your notes',
            sensitive: false,
            dangerous: true,
          },
        ],
        resources: ['https://api.notes.example.com/'],
      }
    ),
  ],
  [
    CONSENT_UNVERIFIED_ID,
    consentRead(
      {
        kind: 'unverified',
        redirect: { target: 'host', host: 'notes-helper.example.net' },
        // What the auth server never sends (it strips both): the screen shows it as plain text.
        declaredName: '<b>Notes Helper</b>\u202Eexe.txt',
        newClient: true,
      },
      {}
    ),
  ],
  [
    CONSENT_SHARED_ID,
    consentRead(
      {
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.xn--pple-43d.pages.dev',
          registrableDomain: 'xn--pple-43d.pages.dev',
          sharedHosting: true,
        },
        clientIdUrl:
          'https://notes.xn--pple-43d.pages.dev/~notes/oauth/client.json',
        redirect: { target: 'app', scheme: 'com.example.notes' },
        declaredName: 'Apple Notes',
        newClient: false,
      },
      {
        scopes: [
          {
            scope: 'email',
            text: 'View your email address',
            sensitive: false,
            dangerous: false,
          },
          { scope: 'notes:sync', sensitive: false, dangerous: false },
        ],
        audience: ['https://api.example.com'],
        remember_default: false,
      }
    ),
  ],
  [CONSENT_AGENT_ID, agentRead()],
  [CONSENT_TREE_ID, agentRead(TREE)],
  [CONSENT_RIGHTS_ID, agentRead({ ...SMALL_TREE, rights: MANY_RIGHTS })],
  [CONSENT_RESUMED_ID, agentRead({ ...TREE, continues: true })],
  [
    CONSENT_FEDERATION_ID,
    consentRead(
      {
        kind: 'federation',
        federation: {
          entityId: 'https://rp.example.org',
          trustMarks: [
            {
              id: 'https://trust.example.org/marks/certified',
              issuer: 'https://trust.example.org',
            },
          ],
        },
        redirect: { target: 'host', host: 'rp.example.org' },
        declaredName: 'Example Research Portal',
        newClient: false,
      },
      {
        scopes: [
          {
            scope: 'openid',
            text: 'Verify your identity',
            sensitive: false,
            dangerous: false,
          },
          {
            scope: 'profile',
            text: 'View your basic profile information',
            sensitive: false,
            dangerous: false,
          },
        ],
      }
    ),
  ],
];

/** A code step's read: a registration's eight digits, or a verification's six. */
function codeRead(
  length: 6 | 8,
  resendAfter: number,
  alternatives: readonly string[],
  extra: Record<string, unknown> = {}
): StepRead {
  return stepRead('email_code', 'enabled', alternatives, {
    params: {
      [EMAIL_CODE]: {
        purpose: 'verify_account',
        length,
        expires_in: 600,
        resend_after: resendAfter,
      },
    },
    ...extra,
  });
}

/** A reset's code step (`recovery`, eight digits), or the forced update's with "Not you?" beside it. */
function resetCodeRead(
  alternatives: readonly string[],
  extra: Record<string, unknown> = {}
): StepRead {
  return stepRead('email_code', 'enabled', alternatives, {
    params: {
      [EMAIL_CODE]: {
        purpose: 'recovery',
        length: 8,
        expires_in: 600,
        resend_after: 60,
      },
    },
    ...extra,
  });
}

/** A reset's factor step: `name` with a recovery code beside it, and no email code. */
function factorRead(
  name: 'webauthn_get' | 'totp',
  extra: Record<string, unknown> = {}
): StepRead {
  return stepRead(name, 'enabled', ['recovery_code'], {
    params:
      name === 'totp'
        ? { [TOTP]: { digits: 6 } }
        : { [WEBAUTHN_GET]: ASSERTION_PARAMS },
    ...extra,
  });
}

/** A sign-in's `totp` step: "Not you?" and a recovery code beside it (#654). */
function totpRead(extra: Record<string, unknown> = {}): StepRead {
  return stepRead('totp', 'enabled', ['recovery_code', 'identifier'], {
    params: { [TOTP]: { digits: 6 } },
    ...extra,
  });
}

/** The required `totp_setup` step, "Not you?" beside it: the fixed parameters (#654). */
function totpSetupRead(extra: Record<string, unknown> = {}): StepRead {
  return stepRead('totp_setup', 'enabled', ['identifier'], {
    params: { [TOTP_SETUP]: { algorithm: 'SHA1', digits: 6, period: 30 } },
    ...extra,
  });
}

/** A `webauthn_get` step read with `alternatives` beside it (#652). */
function assertionRead(
  alternatives: readonly string[],
  extra: Record<string, unknown> = {}
) {
  return stepRead('webauthn_get', 'enabled', alternatives, {
    params: { [WEBAUTHN_GET]: ASSERTION_PARAMS },
    ...extra,
  });
}

/** A `webauthn_create` step read, offered or required, with `alternatives` beside it (#652). */
function creationRead(
  optional: boolean,
  alternatives: readonly string[] = [],
  extra: Record<string, unknown> = {}
): StepRead {
  return stepRead('webauthn_create', 'enabled', alternatives, {
    params: { [WEBAUTHN_CREATE]: { optional, options: CREATION_OPTIONS } },
    ...extra,
  });
}

/**
 * A new-password step's read for `purpose`, with the engine's `reasons` after
 * a refusal; a forced update's `cause` and "Not you?" beside it, when given.
 */
function newPasswordRead(
  purpose: 'register' | 'reset' | 'update_required',
  reasons?: readonly string[],
  update: {
    readonly cause?: string;
    readonly alternatives?: readonly string[];
  } = {}
): StepRead {
  return stepRead('new_password', 'enabled', update.alternatives ?? [], {
    params: {
      [NEW_PASSWORD]: {
        purpose,
        min_length: MIN_LENGTH,
        max_length: MAX_LENGTH,
        ...(update.cause === undefined ? {} : { cause: update.cause }),
        ...(reasons === undefined ? {} : { reasons }),
      },
    },
    ...(reasons === undefined
      ? {}
      : {
          error: 'password_rejected',
          trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
        }),
  });
}

/** The wait for a wallet (#620), for a sign-in or a link, on this device or another one. */
function walletWaitRead(
  purpose: 'sign_in' | 'link',
  device: 'this' | 'other',
  presentable = true
): StepRead {
  const alternatives =
    purpose === 'sign_in' ? ['wallet', 'sign_in'] : ['wallet_link'];
  return stepRead('wallet_presentation', 'enabled', alternatives, {
    params: {
      [WALLET_PRESENTATION]: {
        purpose,
        device,
        presentable,
        poll_interval: 1,
        expires_at: '2030-01-01T00:00:00Z',
      },
    },
  });
}

/** How a wallet's presentation ended (#620): a sign-in that did not complete offers another way. */
function walletResultRead(
  purpose: 'sign_in' | 'link',
  outcome: string
): StepRead {
  const alternatives =
    purpose === 'sign_in' && outcome !== 'signed_in' ? ['sign_in'] : [];
  return stepRead('wallet_result', 'enabled', alternatives, {
    params: { [WALLET_RESULT]: { purpose, outcome } },
  });
}

/** A new recovery-code set's read, its codes shown already or not. */
function codesRead(shown: boolean): StepRead {
  return stepRead('recovery_codes', 'enabled', [], {
    params: {
      [RECOVERY_CODES_STEP]: { count: 10, ...(shown ? { shown: true } : {}) },
    },
  });
}

/** A chooser's read (#658): no account is in it, and "Use another account" is beside it. */
function chooserRead(extra: Record<string, unknown> = {}): StepRead {
  return stepRead('select_account', 'enabled', ['identifier'], {
    params: { [SELECT_ACCOUNT]: {} },
    ...extra,
  });
}

/** The bot challenge's read: the built-in proof of work's `puzzle`, or a hosted provider. */
function challengeRead(
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
): StepRead {
  return stepRead('captcha', 'enabled', [], {
    params: { [CAPTCHA]: params },
    ...extra,
  });
}

/** The realm's profile fields the person edits (#1506): one of each type, the first required. */
const PROFILE_FIELDS = [
  {
    name: 'jobTitle',
    label: 'Job title',
    help: 'As it stands on your badge.',
    type: 'text',
    required: true,
    min_length: 2,
    max_length: 60,
  },
  {
    name: 'department',
    label: 'Department',
    type: 'choice',
    required: false,
    options: [
      { value: 'eng', label: 'Engineering' },
      { value: 'sales', label: 'Sales' },
      { value: 'support', label: 'Support' },
    ],
  },
  {
    name: 'startDate',
    label: 'Start date',
    help: 'Your first day at work here.',
    type: 'date',
    required: false,
    min: '2000-01-01',
  },
  {
    name: 'nickname',
    label: 'Nickname',
    type: 'text',
    required: false,
    max_length: 255,
  },
] as const;

/** A profile step's read (#1506), with the refused fields when given. */
function profileRead(
  purpose: 'sign_up' | 'first_upstream' | 'requested' | 'missing',
  rejected?: readonly { readonly field: string; readonly code: string }[]
): StepRead {
  return stepRead('profile', 'enabled', [], {
    params: {
      [PROFILE]: {
        purpose,
        fields: PROFILE_FIELDS,
        ...(rejected === undefined ? {} : { rejected }),
      },
    },
    ...(rejected === undefined
      ? {}
      : { error: 'profile_rejected', trace_id: TRACE_ID }),
  });
}

/**
 * An account set-up's read (#1388): a password with the policy's bounds,
 * unless `passkeyOnly`, and a passkey ceremony; the refused password's
 * reasons when given.
 */
function setupRead(
  passkeyOnly: boolean,
  reasons?: readonly string[],
  extra: Record<string, unknown> = {}
): StepRead {
  return stepRead('account_setup', 'enabled', [], {
    params: {
      [ACCOUNT_SETUP]: {
        ...(passkeyOnly
          ? {}
          : {
              password: {
                min_length: MIN_LENGTH,
                max_length: MAX_LENGTH,
                ...(reasons === undefined ? {} : { reasons }),
              },
            }),
        options: CREATION_OPTIONS,
      },
    },
    ...(reasons === undefined
      ? {}
      : { error: 'password_rejected', trace_id: TRACE_ID }),
    ...extra,
  });
}

/** The device's code entry (#661), with `extra` members. */
function deviceCodeRead(extra: Record<string, unknown> = {}): StepRead {
  return stepRead('device_code', 'enabled', [], {
    params: { [DEVICE_CODE]: { length: 8 } },
    ...extra,
  });
}

/** The app on the device, by a domain the server verified: a device's request names no redirect. */
const TV_CLIENT = {
  kind: 'admin_registered',
  verifiedDomain: {
    host: 'tv.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Example TV',
  newClient: false,
};

/** A device's confirmation, for the app `client`; `readOf` says when the device asked. */
function deviceConfirmRead(client: Record<string, unknown>): StepRead {
  return stepRead('device_confirm', 'enabled', [], {
    params: { [DEVICE_CONFIRM]: { user_code: USER_CODE } },
    client,
  });
}
/** The realm's upstream identity providers, and the one the refusals and the links are of (#639). */
const EXAMPLE_CORP = { provider: 'example-corp', name: 'Example Corp' };
const PARTNER_ID = { provider: 'partner-id', name: 'Partner ID' };
const PROVIDERS = [EXAMPLE_CORP, PARTNER_ID];

/** The `upstream` step after `error`, with the first page's other ways beside it (#1081). */
function upstreamRead(error: string): StepRead {
  return stepRead(
    'upstream',
    'enabled',
    ['identifier', 'recovery_code', 'password_reset', 'register'],
    {
      params: {
        [UPSTREAM]: { providers: PROVIDERS, error_provider: PARTNER_ID },
      },
      error,
      trace_id: TRACE_ID,
    }
  );
}

/** The `upstream_link` step (#670); with an `error`, the link was refused. */
function upstreamLinkRead(create: boolean, error?: string): StepRead {
  return stepRead('upstream_link', 'enabled', [], {
    params: { [UPSTREAM_LINK]: { provider: EXAMPLE_CORP, create } },
    ...(error === undefined ? {} : { error, trace_id: TRACE_ID }),
  });
}

const INTERACTIONS: ReadonlyMap<string, StepRead> = new Map([
  [
    UPSTREAM_OFFERED_ID,
    stepRead(
      'identifier',
      'enabled',
      ['upstream', 'password_reset', 'register'],
      {
        params: { [UPSTREAM]: { providers: PROVIDERS } },
      }
    ),
  ],
  ...Object.entries(UPSTREAM_REFUSED).map(
    ([error, id]) => [id, upstreamRead(error)] as const
  ),
  [UPSTREAM_LINK_ID, upstreamLinkRead(true)],
  [UPSTREAM_LINK_EXISTING_ID, upstreamLinkRead(false)],
  ...Object.entries(UPSTREAM_LINK_REFUSED).map(
    ([error, id]) => [id, upstreamLinkRead(false, error)] as const
  ),
  [
    UPSTREAM_LINKING_ID,
    stepRead('identifier', 'enabled', [], { upstreamLink: EXAMPLE_CORP }),
  ],
  [DEVICE_CODE_ID, deviceCodeRead()],
  [
    DEVICE_CODE_REFUSED_ID,
    deviceCodeRead({ error: 'invalid_user_code', trace_id: 'stub-api-trace' }),
  ],
  [
    DEVICE_CODE_THROTTLED_ID,
    deviceCodeRead({ notice: 'throttled', retryAfter: 900 }),
  ],
  [DEVICE_CONFIRM_ID, deviceConfirmRead(TV_CLIENT)],
  [
    DEVICE_CONFIRM_UNKNOWN_ID,
    deviceConfirmRead({
      kind: 'unverified',
      declaredName: 'Example CLI',
      newClient: true,
    }),
  ],
  [DEVICE_CONFIRM_FAILED_ID, deviceConfirmRead(TV_CLIENT)],
  [
    DEVICE_CONSENT_ID,
    stepRead('consent', 'enabled', [], {
      params: {
        [CONSENT]: {
          scopes: [
            {
              scope: 'openid',
              text: 'Verify your identity',
              sensitive: false,
              dangerous: false,
            },
            { scope: 'offline_access', sensitive: false, dangerous: false },
          ],
          resources: [],
          remember_default: true,
        },
      },
      client: TV_CLIENT,
    }),
  ],
  [INTERACTION_ID, stepRead('identifier', 'enabled')],
  [
    THROTTLED_ID,
    stepRead('identifier', 'enabled', [], {
      notice: 'throttled',
      retryAfter: 30,
    }),
  ],
  [
    UNAVAILABLE_ID,
    stepRead('identifier', 'enabled', [], { notice: 'unavailable' }),
  ],
  [DARK_MODE_OFF_ID, stepRead('identifier', 'disabled')],
  [
    TEXTS_ID,
    stepRead('identifier', 'enabled', [], {
      brand: {
        ...brand('enabled'),
        strings: { en: { name: 'Example realm', title: 'Sign in to Example' } },
      },
      textOverrides: OWN_TEXTS,
    }),
  ],
  [
    TEXTS_CONSENT_ID,
    { ...(CONSENT_READS[0]?.[1] as StepRead), textOverrides: OWN_TEXTS },
  ],
  [UNKNOWN_STEP_ID, stepRead('not_a_step', 'enabled')],
  [PASSWORD_ID, stepRead('password', 'enabled', ['identifier'])],
  [LANGUAGE_ID, stepRead('identifier', 'enabled')],
  [LANGUAGE_PASSWORD_ID, stepRead('password', 'enabled', ['identifier'])],
  [
    PASSWORD_REFUSED_ID,
    stepRead('password', 'enabled', ['identifier'], {
      error: 'invalid_credentials',
      trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
    }),
  ],
  [AGAIN_ID, stepRead('identifier', 'enabled', ['add_account'])],
  [
    PATHS_ID,
    stepRead('identifier', 'enabled', [
      'password_reset',
      'recovery_code',
      'register',
    ]),
  ],
  ...CONSENT_READS,
  [SIGN_UP_ID, stepRead('identifier', 'enabled', ['sign_in'])],
  [PASSKEY_OFFER_ID, creationRead(false, ['identifier', 'sign_in'])],
  [
    PASSKEY_FIRST_ID,
    assertionRead([
      'password',
      'identifier',
      'recovery_code',
      'password_reset',
      'register',
    ]),
  ],
  [
    PASSKEY_FIRST_REFUSED_ID,
    assertionRead(
      ['password', 'identifier', 'recovery_code', 'password_reset', 'register'],
      {
        error: 'invalid_credentials',
        trace_id: TRACE_ID,
      }
    ),
  ],
  [
    PASSWORD_PASSKEY_ID,
    stepRead('password', 'enabled', ['webauthn_get', 'identifier'], {
      params: { [WEBAUTHN_GET]: ASSERTION_PARAMS },
    }),
  ],
  [PASSKEY_ACCOUNT_ID, assertionRead(['identifier', 'recovery_code'])],
  [PASSKEY_ALONE_ID, assertionRead([])],
  [ENROL_ID, creationRead(true)],
  [
    ENROL_REFUSED_ID,
    creationRead(true, [], {
      error: 'invalid_credentials',
      trace_id: TRACE_ID,
    }),
  ],
  [ENROL_REQUIRED_ID, creationRead(false)],
  [SIGN_UP_CODE_ID, codeRead(8, 60, [])],
  [SIGN_UP_CODE_HELD_ID, codeRead(8, 60, [])],
  [
    SIGN_UP_CODE_REFUSED_ID,
    codeRead(8, 0, [], {
      error: 'invalid_credentials',
      trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
    }),
  ],
  [NEW_PASSWORD_ID, newPasswordRead('register')],
  [NEW_PASSWORD_TOO_SHORT_ID, newPasswordRead('register', ['too_short'])],
  [NEW_PASSWORD_TOO_LONG_ID, newPasswordRead('register', ['too_long'])],
  [NEW_PASSWORD_BLOCKLISTED_ID, newPasswordRead('register', ['blocklisted'])],
  [NEW_PASSWORD_TOO_WEAK_ID, newPasswordRead('register', ['too_weak'])],
  [NEW_PASSWORD_RESET_ID, newPasswordRead('reset')],
  [NEW_PASSWORD_UPDATE_ID, newPasswordRead('update_required')],
  [
    NEW_PASSWORD_AFTER_CODE_ID,
    { ...newPasswordRead('update_required'), notice: 'recovery_code_used' },
  ],
  [VERIFY_CODE_ID, codeRead(6, 60, ['identifier'])],
  [
    VERIFY_CODE_EXPIRED_ID,
    codeRead(6, 0, ['identifier'], {
      error: 'code_expired',
      trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
    }),
  ],
  [CHALLENGE_ID, challengeRead({ provider: 'pow', ...PUZZLE })],
  [
    CHALLENGE_FAILED_ID,
    challengeRead(
      { provider: 'pow', ...NEW_PUZZLE },
      {
        error: 'captcha_failed',
        trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
      }
    ),
  ],
  [
    CHALLENGE_HOSTED_ID,
    challengeRead({
      provider: 'hosted',
      name: 'example-captcha',
      site_key: 'example-site-key',
    }),
  ],
  [
    CHALLENGE_TURNSTILE_ID,
    challengeRead({
      provider: 'hosted',
      name: 'turnstile',
      site_key: 'ui-checks-site-key',
    }),
  ],
  [
    CHALLENGE_HCAPTCHA_ID,
    challengeRead({
      provider: 'hosted',
      name: 'hcaptcha',
      site_key: 'ui-checks-site-key',
    }),
  ],
  [
    LOGOUT_ID,
    stepRead('logout_confirm', 'enabled', [], {
      params: { [LOGOUT_CONFIRM]: {} },
      client: {
        kind: 'admin_registered',
        verifiedDomain: {
          host: 'notes.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        declaredName: 'Example Notes',
        newClient: false,
      },
    }),
  ],
  [
    LOGOUT_ONE_ID,
    stepRead('logout_confirm', 'enabled', [], {
      params: { [LOGOUT_CONFIRM]: {} },
    }),
  ],
  ...[
    SELECT_ACCOUNT_ID,
    SELECT_ACCOUNT_ONE_ID,
    SELECT_ACCOUNT_WORK_ID,
    SELECT_ACCOUNT_FAILED_ID,
    SELECT_ACCOUNT_ENDED_ID,
    SELECT_ACCOUNT_EMPTY_ID,
  ].map((id) => [id, chooserRead()] as const),
  [
    SELECT_ACCOUNT_GONE_ID,
    chooserRead({
      error: 'account_unavailable',
      trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
    }),
  ],
  [RECOVERY_CODE_ID, stepRead('recovery_code', 'enabled', ['identifier'])],
  [
    RECOVERY_CODE_REFUSED_ID,
    stepRead('recovery_code', 'enabled', ['identifier'], {
      error: 'invalid_credentials',
      trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
    }),
  ],
  ...[
    RECOVERY_CODES_ID,
    RECOVERY_CODES_ONCE_ID,
    RECOVERY_CODES_ONCE_NO_JS_ID,
  ].map((id) => [id, codesRead(false)] as const),
  [RECOVERY_CODES_SHOWN_ID, codesRead(true)],
  [
    PASSWORD_RESET_OFFERED_ID,
    stepRead('password', 'enabled', ['identifier', 'password_reset']),
  ],
  [RESET_START_ID, stepRead('password_reset', 'enabled')],
  ...[
    RESET_CODE_ID,
    RESET_CODE_UNKNOWN_ID,
    RESET_CODE_PASSKEY_ID,
    RESET_CODE_TOTP_ID,
  ].map((id) => [id, resetCodeRead([])] as const),
  [
    RESET_CODE_REFUSED_ID,
    resetCodeRead([], { error: 'invalid_credentials', trace_id: TRACE_ID }),
  ],
  [RESET_PASSKEY_ID, factorRead('webauthn_get')],
  [RESET_TOTP_ID, factorRead('totp')],
  [
    RESET_TOTP_REFUSED_ID,
    factorRead('totp', { error: 'invalid_credentials', trace_id: TRACE_ID }),
  ],
  [TOTP_ID, totpRead()],
  [
    TOTP_REFUSED_ID,
    totpRead({ error: 'invalid_credentials', trace_id: TRACE_ID }),
  ],
  [TOTP_SETUP_ID, totpSetupRead()],
  [
    TOTP_SETUP_REFUSED_ID,
    totpSetupRead({ error: 'invalid_credentials', trace_id: TRACE_ID }),
  ],
  [SETUP_ID, setupRead(false)],
  [SETUP_REFUSED_ID, setupRead(false, ['too_short'])],
  [
    SETUP_PASSKEY_REFUSED_ID,
    setupRead(false, undefined, {
      error: 'invalid_credentials',
      trace_id: TRACE_ID,
    }),
  ],
  [SETUP_PASSKEY_ID, setupRead(true)],
  [PROFILE_ID, profileRead('sign_up')],
  [
    PROFILE_REFUSED_ID,
    profileRead('sign_up', [{ field: 'jobTitle', code: 'too_short' }]),
  ],
  [PROFILE_UPSTREAM_ID, profileRead('first_upstream')],
  [PROFILE_REQUESTED_ID, profileRead('requested')],
  [PROFILE_MISSING_ID, profileRead('missing')],
  ...[APPROVAL_ID, APPROVAL_OWN_ID, APPROVAL_EXPIRED_ID].map(
    (id) =>
      [
        id,
        stepRead('approval', 'enabled', [], {
          params: { [APPROVAL]: ASSERTION_PARAMS },
        }),
      ] as const
  ),
  [
    APPROVAL_REFUSED_ID,
    stepRead('approval', 'enabled', [], {
      params: { [APPROVAL]: ASSERTION_PARAMS },
      error: 'invalid_credentials',
      trace_id: TRACE_ID,
    }),
  ],
  ...[ACCOUNT_APPROVAL_ID, ACCOUNT_APPROVAL_EXPIRED_ID].map(
    (id) =>
      [
        id,
        stepRead('approval', 'enabled', [], {
          params: { [APPROVAL]: ACCOUNT_APPROVAL_PARAMS },
        }),
      ] as const
  ),
  [
    ACCOUNT_APPROVAL_REFUSED_ID,
    stepRead('approval', 'enabled', [], {
      params: { [APPROVAL]: ACCOUNT_APPROVAL_PARAMS },
      error: 'invalid_credentials',
      trace_id: TRACE_ID,
    }),
  ],
  [
    ADMIN_ENROLMENT_ID,
    stepRead('admin_enrolment', 'enabled', [], {
      params: { [ADMIN_ENROLMENT]: { options: CREATION_OPTIONS } },
    }),
  ],
  [
    ADMIN_ENROLMENT_REFUSED_ID,
    stepRead('admin_enrolment', 'enabled', [], {
      params: { [ADMIN_ENROLMENT]: { options: CREATION_OPTIONS } },
      error: 'invalid_credentials',
      trace_id: TRACE_ID,
    }),
  ],
  [RESET_NEW_PASSWORD_TOO_SHORT_ID, newPasswordRead('reset', ['too_short'])],
  [
    RESET_NEW_PASSWORD_BLOCKLISTED_ID,
    newPasswordRead('reset', ['blocklisted']),
  ],
  [UPDATE_CODE_ID, resetCodeRead(['identifier'])],
  [WALLET_OFFERED_ID, stepRead('identifier', 'enabled', ['wallet'])],
  [WALLET_ID, stepRead('wallet', 'enabled', ['sign_in'])],
  [WALLET_LINK_ID, stepRead('wallet_link', 'enabled')],
  [WALLET_OTHER_ID, walletWaitRead('sign_in', 'other')],
  [WALLET_ANSWERED_ID, walletWaitRead('sign_in', 'other')],
  [WALLET_HERE_ID, walletWaitRead('sign_in', 'this')],
  [WALLET_NO_CODE_ID, walletWaitRead('sign_in', 'other', false)],
  [WALLET_NO_LINK_ID, walletWaitRead('sign_in', 'this', false)],
  [WALLET_LINK_HERE_ID, walletWaitRead('link', 'this')],
  ...Object.entries(WALLET_RESULTS).map(
    ([outcome, id]) => [id, walletResultRead('sign_in', outcome)] as const
  ),
  ...Object.entries(WALLET_LINK_RESULTS).map(
    ([outcome, id]) => [id, walletResultRead('link', outcome)] as const
  ),
  ...(
    [
      [UPDATE_BREACHED_ID, 'breached'],
      [UPDATE_ADMIN_ID, 'admin'],
      [UPDATE_REPORT_ID, 'user_report'],
    ] as const
  ).map(
    ([id, cause]) =>
      [
        id,
        newPasswordRead('update_required', undefined, {
          cause,
          alternatives: ['identifier'],
        }),
      ] as const
  ),
  [
    UPDATE_BLOCKLISTED_ID,
    newPasswordRead('update_required', ['blocklisted'], {
      cause: 'breached',
      alternatives: ['identifier'],
    }),
  ],
]);

/** The sets whose codes are shown once: a read takes them (`StubState.taken`). */
const SHOWN_ONCE: ReadonlySet<string> = new Set([
  RECOVERY_CODES_ONCE_ID,
  RECOVERY_CODES_ONCE_NO_JS_ID,
]);

/**
 * What a stub keeps from one request to the next: the codes a sign-in used, the sets read, the
 * language chosen for each interaction (#1365).
 */
interface StubState {
  readonly usedCodes: Set<string>;
  readonly taken: Set<string>;
  readonly chosen: Map<string, string>;
  /** The step reads made from a realm's page settings, and the logos they name by SHA-256 (#1599). */
  readonly branded: Map<string, StepRead>;
  readonly logos: Map<string, Buffer>;
}

/** The interaction an id's read is a step of: the language flow's two ids are one (#1365). */
function interactionOf(id: string): string {
  return id === LANGUAGE_PASSWORD_ID ? LANGUAGE_ID : id;
}

/**
 * How long each approval has left when its read is made (#622): an approval's interaction ends
 * with the approval, at most five minutes after its link was opened.
 */
const APPROVAL_TIME_LEFT: ReadonlyMap<string, number> = new Map([
  [APPROVAL_ID, 300_000],
  [APPROVAL_OWN_ID, 300_000],
  [APPROVAL_REFUSED_ID, 300_000],
  [APPROVAL_EXPIRED_ID, -1_000],
  [ACCOUNT_APPROVAL_ID, 300_000],
  [ACCOUNT_APPROVAL_REFUSED_ID, 300_000],
  [ACCOUNT_APPROVAL_EXPIRED_ID, -1_000],
]);

/** `read`, a device's confirmation, as if the device had asked a little over two minutes ago. */
function askedForAgo(read: StepRead): StepRead {
  const params = (read['params'] as Record<string, object>)[DEVICE_CONFIRM];
  const requestedAt = new Date(Date.now() - 125_000).toISOString();
  return {
    ...read,
    params: { [DEVICE_CONFIRM]: { ...params, requested_at: requestedAt } },
  };
}

/**
 * The read of `id` as it stands: a set shown once says `shown` once a read took it, an approval's
 * expires five minutes from now (`APPROVAL_TIME_LEFT`), a device asked two minutes ago
 * (`askedForAgo`), and a read
 * names the language chosen for its interaction (`chosenLocale`, #1365).
 */
function readOf(id: string, state: StubState): StepRead | undefined {
  const known = INTERACTIONS.get(id) ?? state.branded.get(id);
  const left = APPROVAL_TIME_LEFT.get(id);
  const read =
    known !== undefined && SHOWN_ONCE.has(id) && state.taken.has(id)
      ? codesRead(true)
      : known !== undefined && left !== undefined
        ? { ...known, expiresAt: new Date(Date.now() + left).toISOString() }
        : known?.step === DEVICE_CONFIRM
          ? askedForAgo(known)
          : known;
  const chosen = state.chosen.get(interactionOf(id));
  return read === undefined || chosen === undefined
    ? read
    : { ...read, chosenLocale: chosen };
}

/**
 * The codes of the set `id`, read once more: the codes, or `undefined` when
 * the set's step is another or its codes were shown (`410 already_shown`).
 * A set shown once is taken by this read.
 */
function takeCodes(
  id: string,
  state: StubState
): readonly string[] | undefined {
  if (id === RECOVERY_CODES_ID) return RECOVERY_CODES;
  if (!SHOWN_ONCE.has(id) || state.taken.has(id)) return undefined;
  state.taken.add(id);
  return RECOVERY_CODES;
}

/**
 * The operation the stub's approvals approve (#622), as its renderer shows a key rotation: a
 * value it acts on, a value it changes beside the one it replaces, and one it empties.
 */
const KEY_ROTATION = {
  id: 'keys.rotate',
  headline: 'Rotate the signing key signing-1',
  fields: [
    { label: 'Key', value: 'signing-1' },
    { label: 'Retire the old key after', value: '7 days', before: '30 days' },
    { label: 'Comment', value: '', before: 'Yearly rotation' },
  ],
};

/**
 * The change the stub's account approvals approve (#1665): a person lets their AI agent do more,
 * with a scope, a location and an action added, and a limit it raises.
 */
const AGENT_CEILING_RAISE = {
  id: 'account.agents.rootCeiling.raise',
  headline: 'Let your agent release-bot do more',
  fields: [
    { label: 'Agent', value: 'release-bot' },
    { label: 'Scope added', value: 'repo:write' },
    { label: 'Location added', value: 'https://api.example.com/releases' },
    { label: 'Action added', value: 'publish' },
    { label: 'Longest run', value: '8 hours', before: '1 hour' },
  ],
};

/** The accounts the chooser lists, each with its opaque reference, as the personal read has them (#658). */
const ALICE_LISTED = {
  account: 'c3R1Yi1hY2NvdW50LXJlZmVyZW5jZS1hbGljZS0zMmI',
  identifier: ACCOUNT,
  current: true,
};
const WORK_LISTED = {
  account: 'c3R1Yi1hY2NvdW50LXJlZmVyZW5jZS13b3JrLS0zMmI',
  identifier: 'alice@work.example',
  current: false,
};

/** Each chooser's list. The rest of them answer no list: `NO_LIST`. */
const CHOOSER_LISTS: ReadonlyMap<string, readonly (typeof ALICE_LISTED)[]> =
  new Map([
    [SELECT_ACCOUNT_ID, [ALICE_LISTED, WORK_LISTED]],
    [SELECT_ACCOUNT_ONE_ID, [ALICE_LISTED]],
    [SELECT_ACCOUNT_WORK_ID, [{ ...WORK_LISTED, current: true }]],
    [SELECT_ACCOUNT_GONE_ID, [ALICE_LISTED]],
  ]);

/** The choosers and the device confirmation whose personal read is refused, by status. */
const NO_LIST: ReadonlyMap<string, readonly [status: number, code: string]> =
  new Map([
    [SELECT_ACCOUNT_FAILED_ID, [503, 'temporarily_unavailable']],
    [SELECT_ACCOUNT_ENDED_ID, [410, 'interaction_expired']],
    [SELECT_ACCOUNT_EMPTY_ID, [410, 'interaction_expired']],
    [DEVICE_CONFIRM_FAILED_ID, [503, 'temporarily_unavailable']],
  ]);

/** Where a device's request came from (#661), as the contract's example has it. */
const DEVICE_DETAILS = {
  location: { country: 'DE', region: 'Bavaria' },
  network: { asn: 64500, name: 'Example Broadband' },
  user_agent: 'ExampleTV/4.2 (Linux; Android 14)',
};

/** The same as the auth server serves it as text, and of a request it knows nothing about. */
const DEVICE_DETAILS_TEXT =
  'Location (approximate): Bavaria, Germany\n' +
  'Network (name given by its owner): Example Broadband, AS64500\n' +
  'User agent (sent by the device, not checked): ExampleTV/4.2 (Linux; Android 14)\n';
const NO_DEVICE_DETAILS_TEXT =
  'Location (approximate): unknown\n' +
  'Network (name given by its owner): unknown\n' +
  'User agent (sent by the device, not checked): unknown\n';

/** The personal data of each interaction's step, by id; an empty object for the rest. */
const PERSONAL: ReadonlyMap<string, Record<string, unknown>> = new Map<
  string,
  Record<string, unknown>
>([
  [PASSWORD_ID, { identifier: ACCOUNT }],
  [UPSTREAM_LINK_ID, { account: 'a…@example.com' }],
  [UPSTREAM_LINK_EXISTING_ID, { account: 'a…@example.com' }],
  [PASSWORD_REFUSED_ID, { identifier: ACCOUNT }],
  [AGAIN_ID, { login_hint: ACCOUNT }],
  ...CONSENT_READS.map(([id]) => [id, { identifier: ACCOUNT }] as const),
  [SIGN_UP_CODE_ID, { identifier: NEW_ACCOUNT }],
  [SIGN_UP_CODE_HELD_ID, { identifier: ACCOUNT }],
  [SIGN_UP_CODE_REFUSED_ID, { identifier: NEW_ACCOUNT }],
  ...[
    NEW_PASSWORD_ID,
    NEW_PASSWORD_TOO_SHORT_ID,
    NEW_PASSWORD_TOO_LONG_ID,
    NEW_PASSWORD_BLOCKLISTED_ID,
    NEW_PASSWORD_TOO_WEAK_ID,
  ].map((id) => [id, { identifier: NEW_ACCOUNT }] as const),
  ...[
    NEW_PASSWORD_RESET_ID,
    NEW_PASSWORD_UPDATE_ID,
    NEW_PASSWORD_AFTER_CODE_ID,
    VERIFY_CODE_ID,
    VERIFY_CODE_EXPIRED_ID,
  ].map((id) => [id, { identifier: ACCOUNT }] as const),
  [
    LOGOUT_ID,
    {
      accounts: [
        { identifier: ACCOUNT, current: true },
        { identifier: 'alice@work.example', current: false },
      ],
    },
  ],
  [LOGOUT_ONE_ID, { accounts: [{ identifier: ACCOUNT, current: true }] }],
  [DEVICE_CONFIRM_ID, DEVICE_DETAILS],
  ...[...CHOOSER_LISTS].map(([id, accounts]) => [id, { accounts }] as const),
  [RECOVERY_CODE_ID, { identifier: ACCOUNT }],
  [RECOVERY_CODE_REFUSED_ID, { identifier: ACCOUNT }],
  // The passkey steps (#652): the account a passkey is asked of, and the user entity of a new one.
  ...[PASSWORD_PASSKEY_ID, PASSKEY_ACCOUNT_ID].map(
    (id) => [id, { identifier: ACCOUNT }] as const
  ),
  ...[ENROL_ID, ENROL_REFUSED_ID].map(
    (id) =>
      [
        id,
        {
          identifier: ACCOUNT,
          user: { id: USER_HANDLE, name: ACCOUNT, displayName: ACCOUNT },
          excludeCredentials: [],
        },
      ] as const
  ),
  [
    PASSKEY_OFFER_ID,
    {
      user: {
        id: USER_HANDLE,
        name: 'Passkey account',
        displayName: 'Passkey account',
      },
      excludeCredentials: [],
    },
  ],
  [
    ENROL_REQUIRED_ID,
    {
      user: {
        id: USER_HANDLE,
        name: 'Passkey account',
        displayName: 'Passkey account',
      },
      // The lost passkey, which the browser is asked not to create again.
      excludeCredentials: [
        { type: 'public-key', id: 'bG9zdC1wYXNza2V5LWNyZWRlbnRpYWwtaWQ' },
      ],
    },
  ],
  // The link that opens the wallet on this device (#620): personal data, read by the browser alone.
  ...[WALLET_HERE_ID, WALLET_LINK_HERE_ID].map(
    (id) => [id, { invocation_uri: WALLET_INVOCATION_URI }] as const
  ),
  // The reset's code names the address typed, known or not (#645).
  [RESET_CODE_UNKNOWN_ID, { identifier: UNKNOWN_ACCOUNT }],
  ...[RESET_CODE_PASSKEY_ID, RESET_PASSKEY_ID].map(
    (id) => [id, { identifier: PASSKEY_ACCOUNT }] as const
  ),
  ...[
    RESET_CODE_TOTP_ID,
    RESET_TOTP_ID,
    RESET_TOTP_REFUSED_ID,
    TOTP_ID,
    TOTP_REFUSED_ID,
  ].map((id) => [id, { identifier: TOTP_ACCOUNT }] as const),
  // The set-up's key and its URI: personal data, which only the personal read answers (#654).
  ...[TOTP_SETUP_ID, TOTP_SETUP_REFUSED_ID].map(
    (id) =>
      [
        id,
        {
          identifier: TOTP_ACCOUNT,
          secret: TOTP_SECRET,
          otpauth_uri: TOTP_URI,
        },
      ] as const
  ),
  // The account set-up (#1388): the address its password signs in with, and the passkey's user.
  ...[SETUP_ID, SETUP_REFUSED_ID, SETUP_PASSKEY_REFUSED_ID].map(
    (id) =>
      [
        id,
        {
          identifier: ACCOUNT,
          user: { id: USER_HANDLE, name: ACCOUNT, displayName: ACCOUNT },
        },
      ] as const
  ),
  [
    SETUP_PASSKEY_ID,
    {
      user: {
        id: USER_HANDLE,
        name: 'New account',
        displayName: 'New account',
      },
    },
  ],
  // The profile details (#1506): what is known of each field, or what a refused answer typed.
  [PROFILE_ID, { identifier: NEW_ACCOUNT, values: {} }],
  [
    PROFILE_REFUSED_ID,
    { identifier: NEW_ACCOUNT, values: { jobTitle: 'x', nickname: 'Ali' } },
  ],
  [
    PROFILE_UPSTREAM_ID,
    { values: { jobTitle: 'Site engineer', department: 'eng' } },
  ],
  [
    PROFILE_REQUESTED_ID,
    {
      identifier: ACCOUNT,
      values: { jobTitle: 'Site engineer', startDate: '2024-02-29' },
    },
  ],
  [PROFILE_MISSING_ID, { identifier: ACCOUNT, values: { nickname: 'Ali' } }],
  // The approval (#622): the operation as its renderer showed it, and the requester's note.
  ...[APPROVAL_ID, APPROVAL_REFUSED_ID, APPROVAL_EXPIRED_ID].map(
    (id) =>
      [
        id,
        {
          operation: KEY_ROTATION,
          note: {
            type: 'quote',
            source: 'requester',
            text: 'Rotating after the <b>incident</b> review. Approve before 18:00, please.',
          },
          ownRequest: false,
          approvalsRequired: 2,
          approvalsGiven: 1,
        },
      ] as const
  ),
  [
    APPROVAL_OWN_ID,
    {
      operation: KEY_ROTATION,
      ownRequest: true,
      approvalsRequired: 2,
      approvalsGiven: 0,
    },
  ],
  // A change of the person's own account (#1665): they asked, and no one else approves.
  ...[
    ACCOUNT_APPROVAL_ID,
    ACCOUNT_APPROVAL_REFUSED_ID,
    ACCOUNT_APPROVAL_EXPIRED_ID,
  ].map(
    (id) =>
      [
        id,
        {
          operation: AGENT_CEILING_RAISE,
          ownRequest: true,
          approvalsRequired: 1,
          approvalsGiven: 0,
        },
      ] as const
  ),
  ...[ADMIN_ENROLMENT_ID, ADMIN_ENROLMENT_REFUSED_ID].map(
    (id) =>
      [
        id,
        {
          user: {
            id: USER_HANDLE,
            name: 'admin@example.com',
            displayName: 'admin@example.com',
          },
        },
      ] as const
  ),
  ...[
    PASSWORD_RESET_OFFERED_ID,
    RESET_CODE_ID,
    RESET_CODE_REFUSED_ID,
    RESET_NEW_PASSWORD_TOO_SHORT_ID,
    RESET_NEW_PASSWORD_BLOCKLISTED_ID,
    UPDATE_CODE_ID,
    UPDATE_BREACHED_ID,
    UPDATE_ADMIN_ID,
    UPDATE_REPORT_ID,
    UPDATE_BLOCKLISTED_ID,
  ].map((id) => [id, { identifier: ACCOUNT }] as const),
]);

const PREFIX = '/interaction/v1-rc.0/';

const page = (id: string) => `/ui/interaction/${id}`;

/** What an answer leads to: a page or the client, or a problem the API would answer. */
type Outcome =
  | { readonly kind: 'go'; readonly location: string }
  | {
      readonly kind: 'problem';
      readonly status: number;
      readonly retryAfter?: number;
    };

/** Whether `token` solves `puzzle`: a nonce whose `<challenge>:<nonce>` digest starts with enough zero bits. */
function solves(
  puzzle: { challenge: string; difficulty: number },
  token: unknown
): boolean {
  if (typeof token !== 'string' || !/^(0|[1-9][0-9]{0,15})$/.test(token))
    return false;
  const digest = createHash('sha256')
    .update(`${puzzle.challenge}:${token}`)
    .digest();
  let bits = 0;
  for (const byte of digest) {
    if (byte !== 0) {
      bits += Math.clz32(byte) - 24;
      break;
    }
    bits += 8;
  }
  return bits >= puzzle.difficulty;
}

type RefusalReason = 'too_short' | 'too_long' | 'blocklisted' | 'too_weak';

/** The page of each refusal, by the step's purpose: a registration has one for each reason. */
const REFUSED_PAGES: Readonly<
  Record<string, Partial<Record<RefusalReason, string>>>
> = {
  register: {
    too_short: NEW_PASSWORD_TOO_SHORT_ID,
    too_long: NEW_PASSWORD_TOO_LONG_ID,
    blocklisted: NEW_PASSWORD_BLOCKLISTED_ID,
    too_weak: NEW_PASSWORD_TOO_WEAK_ID,
  },
  reset: {
    too_short: RESET_NEW_PASSWORD_TOO_SHORT_ID,
    blocklisted: RESET_NEW_PASSWORD_BLOCKLISTED_ID,
  },
  update_required: { blocklisted: UPDATE_BLOCKLISTED_ID },
};

/**
 * The new-password step's answer, judged as the stub's engine judges it: a
 * refusal leads to its purpose's page for the reason, or to the
 * registration's when the purpose has none.
 */
function newPasswordOutcome(
  password: unknown,
  purpose: string | undefined
): Outcome {
  if (typeof password !== 'string') return { kind: 'problem', status: 400 };
  const length = Array.from(password).length;
  const reason: RefusalReason | undefined =
    length < MIN_LENGTH
      ? 'too_short'
      : length > MAX_LENGTH
        ? 'too_long'
        : password === BLOCKLISTED_PASSWORD
          ? 'blocklisted'
          : password === WEAK_PASSWORD
            ? 'too_weak'
            : undefined;
  if (reason === undefined) {
    // This one's realm asks a new account for its profile details (#1506).
    return {
      kind: 'go',
      location:
        password === PROFILE_PASSWORD ? page(PROFILE_ID) : CLIENT_CALLBACK,
    };
  }
  const refused =
    REFUSED_PAGES[purpose ?? 'register']?.[reason] ??
    REFUSED_PAGES['register']?.[reason];
  return { kind: 'go', location: page(refused ?? NEW_PASSWORD_TOO_SHORT_ID) };
}

/** A recovery code as the engine reads it: capitals, spaces and dashes aside. */
const normalCode = (code: string) => code.toLowerCase().replace(/[\s-]/g, '');

/**
 * The `recovery_code` step's answer: each of the set's codes signs in once,
 * which leads to `next`.
 */
function recoveryCodeOutcome(
  typed: unknown,
  state: StubState,
  next: string
): Outcome {
  if (typeof typed !== 'string') return { kind: 'problem', status: 400 };
  const code = normalCode(typed);
  if (code === normalCode(THROTTLED_RECOVERY_CODE)) {
    return { kind: 'problem', status: 429, retryAfter: 30 };
  }
  if (code === normalCode(REPLAYED_RECOVERY_CODE))
    return { kind: 'go', location: next };
  if (
    !RECOVERY_CODES.some((known) => normalCode(known) === code) ||
    state.usedCodes.has(code)
  ) {
    return { kind: 'go', location: page(RECOVERY_CODE_REFUSED_ID) };
  }
  state.usedCodes.add(code);
  return { kind: 'go', location: next };
}

/** The reset's code page each address "Forgot password" knows reaches; any other reaches `RESET_CODE_UNKNOWN_ID`. */
const RESET_CODE_PAGES: ReadonlyMap<string, string> = new Map([
  [ACCOUNT, RESET_CODE_ID],
  [PASSKEY_ACCOUNT, RESET_CODE_PASSKEY_ID],
  [TOTP_ACCOUNT, RESET_CODE_TOTP_ID],
]);

/** Where a reset's right code leads: the factor page of an account with one, else the new password. */
const AFTER_RESET_CODE: ReadonlyMap<string, string> = new Map([
  [RESET_CODE_PASSKEY_ID, RESET_PASSKEY_ID],
  [RESET_CODE_TOTP_ID, RESET_TOTP_ID],
]);

/** Bytes of base64url `text`, or an empty buffer for anything else. */
function fromBase64url(text: unknown): Buffer {
  return typeof text === 'string'
    ? Buffer.from(text, 'base64url')
    : Buffer.alloc(0);
}

/**
 * Whether `answer` is a passkey response to `read`'s ceremony, as the
 * browser makes one: client data that names the read's challenge, the
 * ceremony's type and an origin on `localhost`; and for a sign-in,
 * authenticator data for the RP ID with user presence and user
 * verification. Its signature is not checked: the stub holds no passkey.
 */
function passkeyRight(
  read: StepRead,
  answer: Record<string, unknown>
): boolean {
  let response: { type?: unknown; response?: Record<string, unknown> };
  try {
    response = JSON.parse(
      String(answer['webauthn_response'])
    ) as typeof response;
  } catch {
    return false;
  }
  const inner = response.response ?? {};
  let client: { type?: unknown; challenge?: unknown; origin?: unknown };
  try {
    client = JSON.parse(
      fromBase64url(inner['clientDataJSON']).toString('utf8')
    ) as typeof client;
  } catch {
    return false;
  }
  const get = read.step === WEBAUTHN_GET;
  if (
    response.type !== 'public-key' ||
    client.type !== (get ? 'webauthn.get' : 'webauthn.create')
  )
    return false;
  if (client.challenge !== PASSKEY_CHALLENGE) return false;
  if (
    typeof client.origin !== 'string' ||
    new URL(client.origin).hostname !== PASSKEY_RP_ID
  )
    return false;
  if (!get) return fromBase64url(inner['attestationObject']).length > 0;
  const data = fromBase64url(inner['authenticatorData']);
  const rpIdHash = createHash('sha256').update(PASSKEY_RP_ID).digest();
  // Flags: user present (0x01) and user verified (0x04).
  return (
    data.length >= 37 &&
    data.subarray(0, 32).equals(rpIdHash) &&
    ((data[32] ?? 0) & 0x05) === 0x05
  );
}

/** Where a right passkey leads from each passkey step; a sign-in's goes to the client. */
const AFTER_PASSKEY: ReadonlyMap<string, string> = new Map([
  [RESET_PASSKEY_ID, page(NEW_PASSWORD_RESET_ID)],
  [ENROL_ID, page(RECOVERY_CODES_ID)],
  [ENROL_REFUSED_ID, page(RECOVERY_CODES_ID)],
  [PASSKEY_OFFER_ID, page(RECOVERY_CODES_ID)],
  [ENROL_REQUIRED_ID, page(PASSKEY_ALONE_ID)],
]);

/** The page a refused passkey leads to from each passkey step; the same page for the rest. */
const PASSKEY_REFUSED: ReadonlyMap<string, string> = new Map([
  [PASSKEY_FIRST_ID, PASSKEY_FIRST_REFUSED_ID],
  [PASSWORD_PASSKEY_ID, PASSKEY_FIRST_REFUSED_ID],
  [ENROL_ID, ENROL_REFUSED_ID],
]);

/** What a passkey answer to `id` leads to (#652). */
function passkeyOutcome(
  id: string,
  read: StepRead,
  answer: Record<string, unknown>
): Outcome {
  const nickname = answer['nickname'];
  if (
    nickname !== undefined &&
    (typeof nickname !== 'string' || nickname.length > 64)
  ) {
    return { kind: 'problem', status: 400 };
  }
  if (answer['webauthn_response'] === undefined) {
    // No response declines an offered passkey; nothing skips a required one, or a sign-in's.
    const params = (read['params'] as Record<string, { optional?: boolean }>)[
      WEBAUTHN_CREATE
    ];
    return read.step === WEBAUTHN_CREATE && params?.optional === true
      ? { kind: 'go', location: CLIENT_CALLBACK }
      : { kind: 'problem', status: 400 };
  }
  if (!passkeyRight({ ...read, step: answer['type'] as string }, answer)) {
    return { kind: 'go', location: page(PASSKEY_REFUSED.get(id) ?? id) };
  }
  return { kind: 'go', location: AFTER_PASSKEY.get(id) ?? CLIENT_CALLBACK };
}

/**
 * What the profile details' answer leads to (#1506): the job title needs at
 * least two characters, unless the account holds one the answer leaves alone;
 * anything else goes on to the client. A form post carries each value as
 * `values.<name>`, and a blank one is left out, as the auth server reads it.
 */
function profileOutcome(id: string, answer: Record<string, unknown>): Outcome {
  const posted = Object.entries(answer).flatMap(([member, value]) =>
    member.startsWith('values.') && String(value).trim() !== ''
      ? [[member.slice('values.'.length), value] as const]
      : []
  );
  const values = answer['values'] ?? Object.fromEntries(posted);
  const names: readonly string[] = PROFILE_FIELDS.map(({ name }) => name);
  if (
    typeof values !== 'object' ||
    values === null ||
    Object.entries(values).some(
      ([name, value]) => !names.includes(name) || typeof value !== 'string'
    )
  ) {
    return { kind: 'problem', status: 400 };
  }
  const known = PERSONAL.get(id)?.['values'] as
    | Record<string, string>
    | undefined;
  const title =
    (values as Record<string, string>)['jobTitle'] ?? known?.['jobTitle'] ?? '';
  return {
    kind: 'go',
    location:
      title.trim().length < 2 ? page(PROFILE_REFUSED_ID) : CLIENT_CALLBACK,
  };
}

/**
 * What an account set-up's answer leads to (#1388): exactly one of a password
 * and a passkey the step offers; a password the policy refuses shows the
 * step again with why, a wrong passkey the same page; a saved one goes on to
 * the sign-in, at the address step.
 */
function setupOutcome(
  id: string,
  read: StepRead,
  answer: Record<string, unknown>
): Outcome {
  const password = answer['new_password'];
  const response = answer['webauthn_response'];
  if ((password === undefined) === (response === undefined))
    return { kind: 'problem', status: 400 };
  if (password !== undefined) {
    if (typeof password !== 'string' || id === SETUP_PASSKEY_ID) {
      return { kind: 'problem', status: 400 };
    }
    const length = Array.from(password).length;
    const refused =
      length < MIN_LENGTH ||
      length > MAX_LENGTH ||
      password === BLOCKLISTED_PASSWORD ||
      password === WEAK_PASSWORD;
    return {
      kind: 'go',
      location: page(refused ? SETUP_REFUSED_ID : INTERACTION_ID),
    };
  }
  if (!passkeyRight({ ...read, step: ACCOUNT_SETUP }, answer)) {
    return {
      kind: 'go',
      location: page(id === SETUP_PASSKEY_ID ? id : SETUP_PASSKEY_REFUSED_ID),
    };
  }
  return { kind: 'go', location: page(INTERACTION_ID) };
}

/** Whether `read` asks for the approval of a change of the person's own account (#1665). */
const approvesOwnChange = (read: StepRead) =>
  (read['params'] as Record<string, { operationOf?: string }>)[APPROVAL]
    ?.operationOf === 'account';

/** The realm's error page as the auth server names how the approval `read` asks for ended (#622). */
const approvalEnd = (
  read: StepRead,
  result: 'approved' | 'denied' | 'cancelled'
) =>
  `/ui/error?code=approval_finished&trace_id=stub-api-trace&result=${result}${
    approvesOwnChange(read) ? '&operation_of=account' : ''
  }`;

/** The realm's error page as the auth server names how an admin enrolment ended (#622). */
const enrolmentEnd = (enrolled: boolean) =>
  `/ui/error?code=admin_enrolment_finished&trace_id=stub-api-trace&enrolled=${enrolled}`;

/** The realm's error page for an enrolment token that started nothing (#622). */
const ENROLMENT_REFUSED_PAGE =
  '/ui/error?code=admin_enrolment_refused&trace_id=stub-api-trace';

/**
 * What an approval's answer leads to (#622): `deny` with no response declines; `approve` with a
 * right passkey approves, a wrong one shows the step refused; anything else is refused.
 */
function approvalOutcome(
  read: StepRead,
  answer: Record<string, unknown>
): Outcome {
  const decision = answer['decision'];
  const response = answer['webauthn_response'];
  if (decision === 'deny' && response === undefined) {
    return { kind: 'go', location: approvalEnd(read, 'denied') };
  }
  if (decision !== 'approve' || response === undefined)
    return { kind: 'problem', status: 400 };
  if (!passkeyRight({ ...read, step: WEBAUTHN_GET }, answer)) {
    return {
      kind: 'go',
      location: page(
        approvesOwnChange(read)
          ? ACCOUNT_APPROVAL_REFUSED_ID
          : APPROVAL_REFUSED_ID
      ),
    };
  }
  return { kind: 'go', location: approvalEnd(read, 'approved') };
}

/** The members an admin enrolment's answer takes (#622): the step's answer is closed. */
const ENROLMENT_MEMBERS: ReadonlySet<string> = new Set([
  'type',
  'csrf',
  'webauthn_response',
]);

/**
 * What an admin enrolment's answer leads to (#622): a right new passkey enrols, a wrong one shows
 * the step refused; an answer without one, or with a member the step does not take, is refused.
 */
function enrolmentOutcome(
  read: StepRead,
  answer: Record<string, unknown>
): Outcome {
  if (
    answer['webauthn_response'] === undefined ||
    Object.keys(answer).some((member) => !ENROLMENT_MEMBERS.has(member))
  ) {
    return { kind: 'problem', status: 400 };
  }
  if (!passkeyRight({ ...read, step: WEBAUTHN_CREATE }, answer)) {
    return { kind: 'go', location: page(ADMIN_ENROLMENT_REFUSED_ID) };
  }
  return { kind: 'go', location: enrolmentEnd(true) };
}

/** The params of a wallet step's read, by the step (#620). */
function walletParams(read: StepRead): { purpose?: string; outcome?: string } {
  return (
    (read['params'] as Record<string, object> | undefined)?.[read.step] ?? {}
  );
}

/** What an answer to a wallet step leads to (#620), or `undefined` for any other step's. */
function walletOutcome(
  id: string,
  read: StepRead,
  answer: Record<string, unknown>
): Outcome | undefined {
  const type = answer['type'];
  const device = answer['device'];
  if (type === WALLET) {
    const hint = answer['login_hint'];
    if (hint === undefined && device === undefined)
      return { kind: 'go', location: page(WALLET_ID) };
    if (
      typeof hint !== 'string' ||
      hint === '' ||
      (device !== 'this' && device !== 'other')
    ) {
      return { kind: 'problem', status: 400 };
    }
    if (hint === 'throttled@example.com')
      return { kind: 'problem', status: 429, retryAfter: 30 };
    return {
      kind: 'go',
      location: page(device === 'this' ? WALLET_HERE_ID : WALLET_ANSWERED_ID),
    };
  }
  if (type === WALLET_LINK) {
    if (device === undefined)
      return { kind: 'go', location: page(WALLET_LINK_ID) };
    return device === 'this'
      ? { kind: 'go', location: page(WALLET_LINK_HERE_ID) }
      : { kind: 'problem', status: 400 };
  }
  if (type === WALLET_PRESENTATION) {
    if (id === WALLET_ANSWERED_ID)
      return { kind: 'go', location: CLIENT_CALLBACK };
    return {
      kind: 'go',
      location: page(
        id === WALLET_LINK_HERE_ID ? WALLET_LINK_RESULTS.linked : id
      ),
    };
  }
  if (type !== WALLET_RESULT) return undefined;
  const { purpose, outcome } = walletParams(read);
  if (outcome === 'signed_in') return { kind: 'go', location: CLIENT_CALLBACK };
  if (outcome === 'rejected' || outcome === 'expired') {
    return {
      kind: 'go',
      location: page(purpose === 'link' ? WALLET_LINK_ID : WALLET_ID),
    };
  }
  return {
    kind: 'go',
    location: purpose === 'link' ? accountEnd('closed') : page(INTERACTION_ID),
  };
}

/** What the account chooser's own answer does (#658): the account, or its sign-out. */
function chooserOutcome(id: string, answer: Record<string, unknown>): Outcome {
  const { account, decision = 'select' } = answer;
  if (
    typeof account !== 'string' ||
    (decision !== 'select' && decision !== 'sign_out')
  ) {
    return { kind: 'problem', status: 400 };
  }
  const listed = CHOOSER_LISTS.get(id) ?? [];
  if (!listed.some((entry) => entry.account === account)) {
    return { kind: 'go', location: page(SELECT_ACCOUNT_GONE_ID) };
  }
  if (decision === 'select') return { kind: 'go', location: CLIENT_CALLBACK };
  // The account left, or the sign-in when none is.
  if (listed.length === 1)
    return { kind: 'go', location: page(INTERACTION_ID) };
  return {
    kind: 'go',
    location: page(
      account === ALICE_LISTED.account
        ? SELECT_ACCOUNT_WORK_ID
        : SELECT_ACCOUNT_ONE_ID
    ),
  };
}

/** Where a device's code entry that ended sends the browser: the realm's error page. */
function deviceEnd(result: 'approved' | 'denied'): Outcome {
  return {
    kind: 'go',
    location: `/ui/error?code=device_finished&trace_id=stub-api-trace&result=${result}`,
  };
}

/** The page a device's code leads to (#661): the confirmation, or the code entry with its error. */
function deviceCodePage(typed: unknown): string {
  const letters = (code: unknown) =>
    String(code).replace(/[ -]/g, '').toUpperCase();
  return page(
    letters(typed) === letters(USER_CODE)
      ? DEVICE_CONFIRM_ID
      : DEVICE_CODE_REFUSED_ID
  );
}

/** What the stub does with an answer of the device grant's steps, or its consent; else `undefined`. */
function deviceOutcome(
  id: string,
  read: StepRead,
  answer: Record<string, unknown>
): Outcome | undefined {
  const { decision } = answer;
  if (read.step === DEVICE_CODE) {
    const code = answer['user_code'];
    if (
      typeof code !== 'string' ||
      code.length > 32 ||
      !/^[A-Za-z -]+$/.test(code)
    ) {
      return { kind: 'problem', status: 400 };
    }
    return code.toUpperCase().replace(/ /g, '-') === THROTTLED_USER_CODE
      ? { kind: 'problem', status: 429, retryAfter: 900 }
      : { kind: 'go', location: deviceCodePage(code) };
  }
  if (read.step === DEVICE_CONFIRM) {
    if (decision === 'confirm')
      return { kind: 'go', location: page(DEVICE_CONSENT_ID) };
    return decision === 'deny'
      ? deviceEnd('denied')
      : { kind: 'problem', status: 400 };
  }
  if (id !== DEVICE_CONSENT_ID) return undefined;
  if (decision === 'allow') return deviceEnd('approved');
  return decision === 'deny'
    ? deviceEnd('denied')
    : { kind: 'problem', status: 400 };
}

/** What an answer to an upstream step leads to (#639, #670), or `undefined` for any other step's. */
function upstreamOutcome(
  read: StepRead,
  answer: Record<string, unknown>
): Outcome | undefined {
  const refused: Outcome = { kind: 'problem', status: 400 };
  if (answer['type'] === UPSTREAM) {
    // The provider's own pages are skipped: the browser is back from them at once.
    switch (answer['provider']) {
      case EXAMPLE_CORP.provider:
        return { kind: 'go', location: page(UPSTREAM_LINK_ID) };
      case PARTNER_ID.provider:
        return {
          kind: 'go',
          location: page(UPSTREAM_REFUSED.provider_declined),
        };
      default:
        return refused;
    }
  }
  if (answer['type'] !== UPSTREAM_LINK) return undefined;
  if (read['error'] !== undefined) return refused;
  if (answer['decision'] === 'link')
    return { kind: 'go', location: page(UPSTREAM_LINKING_ID) };
  const { create } =
    (read['params'] as Record<string, { create: boolean }>)[UPSTREAM_LINK] ??
    {};
  return answer['decision'] === 'create' && create === true
    ? { kind: 'go', location: CLIENT_CALLBACK }
    : refused;
}

/** What the stub does with `answer` to the interaction `id`, at `read`. */
function outcomeOf(
  id: string,
  read: StepRead,
  answer: Record<string, unknown>,
  state: StubState
): Outcome {
  const type = answer['type'];
  if (answer['csrf'] !== CSRF) return { kind: 'problem', status: 403 };
  if (
    typeof type !== 'string' ||
    (type !== read.step && !read.alternatives.includes(type))
  ) {
    return { kind: 'problem', status: 400 };
  }
  const wallet = walletOutcome(id, read, answer);
  if (wallet !== undefined) return wallet;
  const device = deviceOutcome(id, read, answer);
  if (device !== undefined) return device;
  const upstream = upstreamOutcome(read, answer);
  if (upstream !== undefined) return upstream;
  const registration = read.alternatives.includes(step('sign_in'));
  if (type === PASSWORD_RESET) {
    // Beside the password the sign-in holds the address: the code goes to it.
    if (read.step === PASSWORD_STEP)
      return { kind: 'go', location: page(RESET_CODE_ID) };
    if (read.step !== PASSWORD_RESET)
      return { kind: 'go', location: page(RESET_START_ID) };
    const hint = answer['login_hint'];
    if (hint === 'throttled@example.com')
      return { kind: 'problem', status: 429, retryAfter: 30 };
    if (hint === 'unavailable@example.com')
      return { kind: 'problem', status: 503 };
    if (typeof hint !== 'string' || hint === '')
      return { kind: 'problem', status: 400 };
    // Every address reaches the same code page (#645): only the mail differs.
    return {
      kind: 'go',
      location: page(RESET_CODE_PAGES.get(hint) ?? RESET_CODE_UNKNOWN_ID),
    };
  }
  // The address beside a passkey-first sign-in (#652) is the identifier step's.
  const passkeyFirst =
    read.step === WEBAUTHN_GET && read.alternatives.includes(PASSWORD_STEP);
  // And so is the one on the page of a refused upstream sign-in (#1081).
  const addressForm = read.step === IDENTIFIER || read.step === UPSTREAM;
  if (type === IDENTIFIER && (addressForm || registration || passkeyFirst)) {
    const hint = answer['login_hint'];
    if (hint === 'throttled@example.com')
      return { kind: 'problem', status: 429, retryAfter: 30 };
    if (hint === 'unavailable@example.com')
      return { kind: 'problem', status: 503 };
    // A new address and one an account holds reach the same code page (#640).
    if (registration) {
      return {
        kind: 'go',
        location: page(
          hint === ACCOUNT ? SIGN_UP_CODE_HELD_ID : SIGN_UP_CODE_ID
        ),
      };
    }
    // The language flow's interaction goes on to its own password step (#1365).
    if (id === LANGUAGE_ID)
      return { kind: 'go', location: page(LANGUAGE_PASSWORD_ID) };
    return { kind: 'go', location: page(PASSWORD_ID) };
  }
  if (type === EMAIL_CODE) {
    const otp = answer['otp'];
    // No code: a resend, which brings the same step back.
    if (otp === undefined || otp === '')
      return { kind: 'go', location: page(id) };
    const code = (
      read['params'] as Record<string, { length?: number; purpose?: string }>
    )[EMAIL_CODE];
    if (code?.purpose === 'recovery') {
      if (id === UPDATE_CODE_ID) {
        return {
          kind: 'go',
          location: page(otp === RESET_CODE ? UPDATE_BREACHED_ID : id),
        };
      }
      // No mail went to an unknown address: every code is wrong there.
      if (otp !== RESET_CODE || id === RESET_CODE_UNKNOWN_ID) {
        return { kind: 'go', location: page(RESET_CODE_REFUSED_ID) };
      }
      return {
        kind: 'go',
        location: page(AFTER_RESET_CODE.get(id) ?? NEW_PASSWORD_RESET_ID),
      };
    }
    const length = code?.length;
    if (length === 8) {
      return otp === SIGN_UP_CODE
        ? { kind: 'go', location: page(NEW_PASSWORD_ID) }
        : { kind: 'go', location: page(SIGN_UP_CODE_REFUSED_ID) };
    }
    return otp === VERIFY_CODE
      ? { kind: 'go', location: CLIENT_CALLBACK }
      : { kind: 'go', location: page(VERIFY_CODE_EXPIRED_ID) };
  }
  if (type === NEW_PASSWORD) {
    const params = (read['params'] as Record<string, { purpose?: string }>)[
      NEW_PASSWORD
    ];
    return newPasswordOutcome(answer['new_password'], params?.purpose);
  }
  if (type === RECOVERY_CODE) {
    // Beside a reset's factor, a recovery code stands in for it, and the reset goes on; beside a
    // sign-in's TOTP code, which offers "Not you?", it signs in.
    const atFactor =
      read.step === WEBAUTHN_GET ||
      (read.step === TOTP && !read.alternatives.includes(IDENTIFIER));
    return recoveryCodeOutcome(
      answer['recovery_code'],
      state,
      atFactor ? page(NEW_PASSWORD_RESET_ID) : CLIENT_CALLBACK
    );
  }
  if (type === WEBAUTHN_GET || type === WEBAUTHN_CREATE)
    return passkeyOutcome(id, read, answer);
  if (type === ACCOUNT_SETUP) return setupOutcome(id, read, answer);
  if (type === PROFILE) return profileOutcome(id, answer);
  if (type === APPROVAL) return approvalOutcome(read, answer);
  if (type === ADMIN_ENROLMENT) return enrolmentOutcome(read, answer);
  if (type === TOTP && read.alternatives.includes(IDENTIFIER)) {
    // A sign-in's code (#654): a used code is refused as a wrong one is.
    if (answer['otp'] === THROTTLED_TOTP_CODE) {
      return { kind: 'problem', status: 429, retryAfter: 30 };
    }
    return answer['otp'] === TOTP_CODE
      ? { kind: 'go', location: CLIENT_CALLBACK }
      : { kind: 'go', location: page(TOTP_REFUSED_ID) };
  }
  if (type === TOTP) {
    return {
      kind: 'go',
      location: page(
        answer['otp'] === TOTP_CODE
          ? NEW_PASSWORD_RESET_ID
          : RESET_TOTP_REFUSED_ID
      ),
    };
  }
  if (type === TOTP_SETUP) {
    // The first code adds the app, and its first set of recovery codes follows (#654).
    if (answer['otp'] === THROTTLED_TOTP_CODE) {
      return { kind: 'problem', status: 429, retryAfter: 30 };
    }
    return {
      kind: 'go',
      location: page(
        answer['otp'] === TOTP_CODE ? RECOVERY_CODES_ID : TOTP_SETUP_REFUSED_ID
      ),
    };
  }
  if (type === RECOVERY_CODES_STEP) {
    // The confirmation: nothing skips it.
    const acknowledged = answer['acknowledged'];
    return acknowledged === 'true' || acknowledged === true
      ? { kind: 'go', location: CLIENT_CALLBACK }
      : { kind: 'problem', status: 400 };
  }
  if (
    type === CAPTCHA &&
    (id === CHALLENGE_TURNSTILE_ID || id === CHALLENGE_HCAPTCHA_ID)
  ) {
    const turnstile = id === CHALLENGE_TURNSTILE_ID;
    const token = turnstile
      ? HOSTED_CHALLENGE_TOKENS.turnstile
      : HOSTED_CHALLENGE_TOKENS.hcaptcha;
    return answer['captcha_token'] === token
      ? { kind: 'go', location: page(turnstile ? SIGN_UP_ID : PASSWORD_ID) }
      : { kind: 'problem', status: 400 };
  }
  if (type === CAPTCHA) {
    const puzzle = id === CHALLENGE_FAILED_ID ? NEW_PUZZLE : PUZZLE;
    return solves(puzzle, answer['captcha_token'])
      ? { kind: 'go', location: page(SIGN_UP_ID) }
      : { kind: 'go', location: page(CHALLENGE_FAILED_ID) };
  }
  if (type === step('register'))
    return { kind: 'go', location: page(SIGN_UP_ID) };
  if (type === CONSENT && read.step === CONSENT) {
    const remember = answer['remember'];
    if (
      remember !== undefined &&
      remember !== 'true' &&
      typeof remember !== 'boolean'
    ) {
      return { kind: 'problem', status: 400 };
    }
    if (answer['decision'] === 'allow')
      return { kind: 'go', location: CLIENT_CALLBACK };
    if (answer['decision'] === 'deny')
      return { kind: 'go', location: CLIENT_DENIED };
    return { kind: 'problem', status: 400 };
  }
  if (type === SELECT_ACCOUNT) return chooserOutcome(id, answer);
  if (type === LOGOUT_CONFIRM) {
    const decision = answer['decision'];
    if (decision === 'logout') {
      // The auth server says which: another account stays on LOGOUT_ID's browser.
      return id === LOGOUT_ID
        ? {
            kind: 'go',
            location: `${SIGNED_OUT_PAGE.replace('signed_out=true', 'signed_out=false')}&accounts=one`,
          }
        : { kind: 'go', location: SIGNED_OUT_PAGE };
    }
    if (decision === 'logout_all')
      return { kind: 'go', location: `${SIGNED_OUT_PAGE}&accounts=all` };
    if (decision === 'stay') {
      return {
        kind: 'go',
        location: SIGNED_OUT_PAGE.replace(
          'signed_out=true',
          'signed_out=false'
        ),
      };
    }
    return { kind: 'problem', status: 400 };
  }
  if (type === PASSWORD_STEP) {
    if (answer['password'] === LISTED_PASSWORD)
      return { kind: 'go', location: page(UPDATE_CODE_ID) };
    return answer['password'] === PASSWORD
      ? { kind: 'go', location: CLIENT_CALLBACK }
      : { kind: 'go', location: page(PASSWORD_REFUSED_ID) };
  }
  // "Not you?", "Use another account" and "I have an account": a new interaction, at its first step.
  if (
    type === IDENTIFIER ||
    type === step('add_account') ||
    type === step('sign_in')
  ) {
    return { kind: 'go', location: page(INTERACTION_ID) };
  }
  return { kind: 'go', location: page(UNKNOWN_STEP_ID) };
}

/** The problem document the API answers with `status`. */
function problem(
  response: ServerResponse,
  status: number,
  code: string,
  retryAfter?: number
) {
  response.writeHead(status, {
    'content-type': 'application/problem+json',
    'cache-control': 'no-store',
    ...(retryAfter === undefined ? {} : { 'retry-after': String(retryAfter) }),
  });
  response.end(
    JSON.stringify({
      type: `https://docs.qauth.dev/reference/problem-types/#${code}`,
      title: code,
      status,
      code,
      trace_id: 'stub-api-trace',
    })
  );
}

const PROBLEM_CODES: Readonly<Record<number, string>> = {
  400: 'invalid_answer',
  403: 'forbidden',
  429: 'too_many_requests',
  503: 'temporarily_unavailable',
};

async function bodyOf(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/** Answer `POST …/{id}/answer`, as a form post or as JSON. */
async function answer(
  request: IncomingMessage,
  response: ServerResponse,
  id: string,
  read: StepRead,
  state: StubState
): Promise<void> {
  const text = await bodyOf(request);
  const json = (request.headers['content-type'] ?? '').startsWith(
    'application/json'
  );
  let fields: Record<string, unknown>;
  try {
    fields = json
      ? (JSON.parse(text) as Record<string, unknown>)
      : Object.fromEntries(new URLSearchParams(text));
  } catch {
    return problem(response, 400, 'invalid_answer');
  }
  const outcome = outcomeOf(id, read, fields ?? {}, state);
  const refusedPage =
    json || outcome.kind !== 'problem'
      ? undefined
      : refusedFormPage(read, outcome);
  if (refusedPage !== undefined) {
    response.writeHead(303, { location: page(refusedPage) });
    response.end();
    return;
  }
  if (outcome.kind === 'problem') {
    return problem(
      response,
      outcome.status,
      PROBLEM_CODES[outcome.status] ?? 'error',
      outcome.retryAfter
    );
  }
  if (json) {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(
      JSON.stringify({ result: 'redirect', location: outcome.location })
    );
    return;
  }
  if (/^https?:\/\//.test(outcome.location)) {
    response.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    });
    response.end(leavePage(outcome.location));
    return;
  }
  response.writeHead(303, { location: outcome.location });
  response.end();
}

/**
 * Where a form post that the stub refused with `429` or `503` goes back to
 * (#1369), at an identifier step that offers no alternatives, as the example
 * interaction's, or a throttled one at the device's code entry (#661): that
 * step, whose read carries the refusal as its notice. `undefined` for any
 * other step or refusal.
 */
function refusedFormPage(
  read: StepRead,
  outcome: Extract<Outcome, { kind: 'problem' }>
): string | undefined {
  if (read.step === DEVICE_CODE && outcome.status === 429)
    return DEVICE_CODE_THROTTLED_ID;
  if (read.step !== IDENTIFIER || read.alternatives.length > 0)
    return undefined;
  if (outcome.status === 429) return THROTTLED_ID;
  if (outcome.status === 503) return UNAVAILABLE_ID;
  return undefined;
}

/** Where the cancel of a step that ends on the realm's error page leads (#622); an approval's is `approvalEnd`. */
const CANCELLED_PAGES: ReadonlyMap<string, string> = new Map([
  [ADMIN_ENROLMENT, enrolmentEnd(false)],
  // A link's alone: a sign-in's wait offers no cancel, but another way to sign in (#620).
  [WALLET_LINK, accountEnd('cancelled')],
  [WALLET_PRESENTATION, accountEnd('cancelled')],
]);

/**
 * The cancel of an interaction: its CSRF value, then the client with `access_denied`; or, for an
 * approval, an admin enrolment or a wallet link, the error page that says nothing was decided,
 * stored or changed.
 */
async function cancel(
  request: IncomingMessage,
  response: ServerResponse,
  read: StepRead
): Promise<void> {
  const fields = new URLSearchParams(await bodyOf(request));
  if (fields.get('csrf') !== CSRF)
    return problem(response, 403, PROBLEM_CODES[403] ?? 'error');
  const ended =
    read.step === APPROVAL
      ? approvalEnd(read, 'cancelled')
      : CANCELLED_PAGES.get(read.step);
  if (ended !== undefined) {
    response.writeHead(303, { location: ended, 'cache-control': 'no-store' });
    response.end();
    return;
  }
  response.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  });
  response.end(leavePage(CLIENT_DENIED));
}

/** A language tag in the form the contract's `LocaleRequest.locale` takes. */
const LOCALE_TAG = /^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;

/**
 * The language picker's post (#1365): with the CSRF value and a tag in the contract's form, the
 * language is kept for the interaction, and a form post goes back to the page; JSON gets the
 * read as it now is. Anything else is refused and keeps nothing.
 */
async function chooseLocale(
  request: IncomingMessage,
  response: ServerResponse,
  id: string,
  state: StubState
): Promise<void> {
  const text = await bodyOf(request);
  const json = (request.headers['content-type'] ?? '').startsWith(
    'application/json'
  );
  let fields: Record<string, unknown>;
  try {
    fields = json
      ? (JSON.parse(text) as Record<string, unknown>)
      : Object.fromEntries(new URLSearchParams(text));
  } catch {
    return problem(response, 400, 'bad_request');
  }
  const locale = fields?.['locale'];
  if (
    typeof locale !== 'string' ||
    locale.length > 35 ||
    !LOCALE_TAG.test(locale)
  ) {
    return problem(response, 400, 'bad_request');
  }
  if (fields['csrf'] !== CSRF)
    return problem(response, 403, PROBLEM_CODES[403] ?? 'error');
  state.chosen.set(interactionOf(id), locale);
  if (json) {
    response.writeHead(200, {
      'content-type': 'application/json',
      'cache-control': 'no-store',
    });
    response.end(
      JSON.stringify({ result: 'step', interaction: readOf(id, state) })
    );
    return;
  }
  response.writeHead(303, { location: page(id), 'cache-control': 'no-store' });
  response.end();
}

/**
 * Whether a post comes from the origin the browser asked, as the auth server's realm-origin rule
 * decides it for a start (`required`): `Sec-Fetch-Site` alone when the browser sent it, since a
 * page whose referrer policy is `no-referrer` (the ceremony pages') posts `Origin: null`; else an
 * `Origin` of that host.
 */
function sameOrigin(request: IncomingMessage): boolean {
  const site = request.headers['sec-fetch-site'];
  if (site !== undefined) return site === 'same-origin';
  const origin = request.headers['origin'];
  const from =
    typeof origin === 'string' && URL.canParse(origin)
      ? new URL(origin).host
      : null;
  return from !== null && from === request.headers['host'];
}

/**
 * The admin enrolment's start (#622), as the auth server answers `POST /auth/admin-enrolment`: a
 * form post from the origin the browser asked (`403` otherwise, `sameOrigin`); the token
 * `ADMIN_ENROLMENT_TOKEN` goes to its step, any other to the refused page, alike whatever is wrong.
 */
async function startEnrolment(
  request: IncomingMessage,
  response: ServerResponse
): Promise<void> {
  if (!sameOrigin(request))
    return problem(response, 403, PROBLEM_CODES[403] ?? 'error');
  if (
    !(request.headers['content-type'] ?? '').startsWith(
      'application/x-www-form-urlencoded'
    )
  ) {
    return problem(response, 415, 'unsupported_media_type');
  }
  const token = new URLSearchParams(await bodyOf(request)).get('token');
  response.writeHead(303, {
    location:
      token === ADMIN_ENROLMENT_TOKEN
        ? page(ADMIN_ENROLMENT_ID)
        : ENROLMENT_REFUSED_PAGE,
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  });
  response.end();
}

/**
 * The start of a code entry (#660, #661), as the auth server answers `GET /device` for a browser
 * that is signed in: `303` to the code entry, or, with the `user_code` of a
 * `verification_uri_complete`, to what that code leads to. Neither page has the code in its URL.
 */
function startDevice(response: ServerResponse, query: URLSearchParams): void {
  const code = query.get('user_code');
  response.writeHead(303, {
    location: code === null ? page(DEVICE_CODE_ID) : deviceCodePage(code),
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  });
  response.end();
}

/** The page that leads on to `href`, another origin's: a refresh and a link, no script. */
function leavePage(href: string): string {
  const url = href
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;');
  return (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    `<meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0; url=${url}">` +
    `<title>Continue</title></head><body><main><p><a href="${url}" rel="noreferrer">Continue</a></p></main></body></html>`
  );
}

/** A realm's page settings, as the admin console's checks answer them (`/__checks/page-settings`). */
interface PageSettings {
  readonly brand: {
    readonly colors: Record<'light' | 'dark', Record<string, string> | null>;
    readonly font: string;
    readonly darkMode: boolean;
    readonly links: Record<string, string | null>;
    readonly strings: Record<string, Record<string, string>>;
  };
  readonly localization: {
    readonly overrides: Record<string, Record<string, string>>;
  };
  readonly logos: readonly {
    readonly scheme: 'light' | 'dark';
    readonly width: number;
    readonly height: number;
    readonly sha256: string;
    readonly image: string;
  }[];
}

/** The members of `record` that hold a value: the contract leaves out what the realm did not set. */
const setMembers = <T,>(record: Record<string, T | null>) =>
  Object.fromEntries(
    Object.entries(record).filter(([, value]) => value !== null)
  );

/**
 * `POST /__checks/page-settings`: a sign-in of the realm whose settings the body holds, at its
 * identifier step, as the auth server's step read carries them (`helpers/realm-brand.ts`).
 */
async function startBranded(
  request: IncomingMessage,
  response: ServerResponse,
  state: StubState
): Promise<void> {
  const { brand, localization, logos } = JSON.parse(
    await bodyOf(request)
  ) as PageSettings;
  const logo: Record<string, unknown> = {};
  for (const { scheme, width, height, sha256, image } of logos) {
    state.logos.set(sha256, Buffer.from(image, 'base64'));
    logo[scheme] = { url: `${LOGO_PREFIX}${sha256}`, width, height };
  }
  const id = randomBytes(32).toString('base64url');
  state.branded.set(
    id,
    stepRead('identifier', 'enabled', [], {
      brand: {
        ...(logo['light'] === undefined ? {} : { logo }),
        colors: setMembers(brand.colors),
        font: brand.font,
        links: setMembers(brand.links),
        strings: brand.strings,
        darkMode: brand.darkMode ? 'enabled' : 'disabled',
      },
      textOverrides: localization.overrides,
    })
  );
  response.writeHead(200, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
  response.end(JSON.stringify({ interactionId: id }));
}

/** The stub's server, not yet listening. */
export function createInteractionStub(): Server {
  const state: StubState = {
    usedCodes: new Set(),
    taken: new Set(),
    chosen: new Map(),
    branded: new Map(),
    logos: new Map(),
  };
  return createServer((request, response) => {
    const url = request.url ?? '';
    if (request.method === 'POST' && url === ADMIN_ENROLMENT_START) {
      startEnrolment(request, response).catch(() => {
        response.destroy();
      });
      return;
    }
    const [path, query] = url.split('?');
    if (request.method === 'GET' && path === DEVICE_START) {
      startDevice(response, new URLSearchParams(query));
      return;
    }
    if (request.method === 'POST' && url === PAGE_SETTINGS_START) {
      startBranded(request, response, state).catch(() => {
        response.destroy();
      });
      return;
    }
    if (request.method === 'GET' && url.startsWith(LOGO_PREFIX)) {
      const image = state.logos.get(url.slice(LOGO_PREFIX.length));
      if (image === undefined) return problem(response, 404, 'not_found');
      response.writeHead(200, {
        'content-type': 'image/png',
        'cache-control': 'public, max-age=31536000, immutable',
        'x-content-type-options': 'nosniff',
      });
      response.end(image);
      return;
    }
    const [id = '', operation] = url.startsWith(PREFIX)
      ? url.slice(PREFIX.length).split('/')
      : [];
    if (id === READ_LIMITED_ID)
      return problem(response, 429, 'too_many_requests', 30);
    if (id === READ_DOWN_ID)
      return problem(response, 503, 'temporarily_unavailable');
    const interaction = readOf(id, state);
    if (interaction !== undefined) {
      if (request.method === 'GET' && operation === undefined) {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(JSON.stringify(interaction));
        return;
      }
      if (request.method === 'GET' && operation === 'personal') {
        // Not the browser that started the sign-in: its page stays, and answers nothing by itself.
        if (id === WALLET_RESULTS.signed_in)
          return problem(response, 403, 'forbidden');
        const refused = NO_LIST.get(id);
        if (refused !== undefined) return problem(response, ...refused);
        let data = PERSONAL.get(id) ?? {};
        if (interaction.step === RECOVERY_CODES_STEP) {
          const codes = takeCodes(id, state);
          if (codes === undefined)
            return problem(response, 410, 'already_shown');
          data = { codes };
        }
        response.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
        });
        response.end(
          JSON.stringify({
            step: interaction.step,
            data: { [interaction.step]: data },
          })
        );
        return;
      }
      if (request.method === 'GET' && operation === 'recovery-codes') {
        // The download: the set's codes, one per line, as the auth server serves the file.
        const codes =
          interaction.step === RECOVERY_CODES_STEP
            ? takeCodes(id, state)
            : undefined;
        if (codes === undefined) return problem(response, 410, 'already_shown');
        response.writeHead(200, {
          'content-type': 'text/plain; charset=utf-8',
          'content-disposition': 'attachment; filename="recovery-codes.txt"',
          'cache-control': 'no-store',
        });
        response.end(codes.map((code) => `${code}\n`).join(''));
        return;
      }
      if (request.method === 'GET' && operation === 'totp-key') {
        // The set-up's key as plain text, as the auth server serves it; any other step shows none.
        if (interaction.step !== TOTP_SETUP)
          return problem(response, 410, 'already_shown');
        response.writeHead(200, {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
        });
        response.end(`${TOTP_SECRET}\n`);
        return;
      }
      if (request.method === 'GET' && operation === 'device-details') {
        // Where a device's request came from as plain text (#661); any other step shows none.
        if (interaction.step !== DEVICE_CONFIRM)
          return problem(response, 410, 'already_shown');
        response.writeHead(200, {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
        });
        response.end(
          id === DEVICE_CONFIRM_UNKNOWN_ID
            ? NO_DEVICE_DETAILS_TEXT
            : DEVICE_DETAILS_TEXT
        );
        return;
      }
      if (request.method === 'GET' && operation === 'wallet-status') {
        // How the wallet's presentation stands (#620): it completes nothing.
        const status =
          interaction.step !== WALLET_PRESENTATION
            ? 'moved'
            : id === WALLET_ANSWERED_ID
              ? 'ready'
              : 'pending';
        response.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
        });
        response.end(JSON.stringify({ status }));
        return;
      }
      if (request.method === 'GET' && operation === 'qr-code') {
        // The set-up's QR code or a wallet request's (#620), as the auth server draws them; any
        // other step shows none.
        const wallet = id === WALLET_OTHER_ID || id === WALLET_ANSWERED_ID;
        if (!wallet && interaction.step !== TOTP_SETUP) {
          return problem(response, 410, 'already_shown');
        }
        response.writeHead(200, {
          'content-type': 'image/svg+xml; charset=utf-8',
          'cache-control': 'no-store',
        });
        response.end(wallet ? WALLET_QR_CODE : TOTP_QR_CODE);
        return;
      }
      if (request.method === 'POST' && operation === 'cancel') {
        // "Cancel sign-in": the client gets access_denied, through the page that leads on to it.
        cancel(request, response, interaction).catch(() => {
          response.destroy();
        });
        return;
      }
      if (request.method === 'POST' && operation === 'locale') {
        // The language picker (#1365): the choice is kept, and the page shown again in it.
        chooseLocale(request, response, id, state).catch(() => {
          response.destroy();
        });
        return;
      }
      if (
        request.method === 'POST' &&
        operation === 'answer' &&
        id !== SELECT_ACCOUNT_ENDED_ID
      ) {
        answer(request, response, id, interaction, state).catch(() => {
          response.destroy();
        });
        return;
      }
    }
    response.writeHead(410, { 'content-type': 'application/problem+json' });
    response.end(
      JSON.stringify({
        type: 'https://docs.qauth.dev/reference/problem-types/#interaction-expired',
        title: 'Gone',
        status: 410,
        code: 'interaction_expired',
        trace_id: 'stub-api-trace',
      })
    );
  });
}

if (import.meta.main) {
  const server = createInteractionStub();
  server.listen(
    Number(process.env['PORT'] ?? 4431),
    process.env['HOST'] ?? '127.0.0.1'
  );
  const stop = () => {
    server.close();
    server.closeAllConnections();
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}
