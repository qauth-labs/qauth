/**
 * The typed client of the QAuth Interaction API v1-rc.0, generated from
 * `apps/docs-site/public/interaction/v1-rc.0/openapi.json` by
 * `pnpm exec nx run shared-interaction-client:generate`. Do not edit it by
 * hand: the tests fail while it differs from what the generator writes.
 */

import {
  type CallInit,
  callOperation,
  type InteractionClientOptions,
} from '../lib/runtime';

/** The version label of the document this client was generated from. */
export const INTERACTION_API_VERSION = 'v1-rc.0';

/** The opaque interaction id: 32 random bytes the authorization endpoint created (#592). The server stores only its hash. Any other value gets the same `interaction_expired` as an unknown id. */
export type InteractionId = string;

/** The CSRF value of the step read it came with: valid for one answer to that step view, bound to the interaction, and never put in a URL. The ceremony app embeds it; it cannot mint one. */
export type Csrf = string;

/** An interaction as its current step shows it: the step, the alternatives and their params, a CSRF value for one answer, who the client is and the realm’s brand. No personal data. The step grammar’s part has the shape of the FiPA endpoint’s answer (ADR-017 Decision 3): `step` is its `interaction_type_required`, `step` and `alternatives` its `qauth_interaction_types_offered`, `params` its `qauth_interaction_params` and `error` its `qauth_interaction_error`. */
export interface Interaction {
  /** The current step: the one the engine asks for. */
  step: StepName;
  /** Why the last answer to the current step was refused, from that step’s closed error set. Absent otherwise. */
  error?: StepError;
  /** With an `error`: the id the server logged the request that refused the step under, the same as a problem document’s `trace_id` (ADR-019 Decision 7; #1106). The request may be another than the page’s own, such as the upstream provider’s callback that brought the browser back. A page shows it with the error, so an operator can find the failure (ADR-020 §3). Absent without an `error`, and when that request’s id is not one this member can carry. */
  trace_id?: string;
  /** Something the page tells the person once, above the current step. Why the sign-in is back at its first step (#1081): the sign-in engine ended its transaction, and the current step is the first of a new one in the same interaction. `code_burned`: an emailed code was answered wrong too often, and no new code was sent. `subject_mismatch`: an answer named another account than the one the sign-in had, by another identifier or by a passkey of another account. `expired`: the sign-in outlived its age, or what it held could no longer be used. Or what the answer before the current step did (#650): `recovery_code_used`: that answer was a recovery code the engine took, which now no longer works; a mail tells the account so, and the current step may be the set-up of a new second factor. Or why the server refused a form post to the current step, which is the same step as before, with the same CSRF value (#1369): `throttled`: too many attempts, and the person may answer again after `retryAfter` seconds; `unavailable`: a store the answer needs could not answer, and the person may try again later. A JSON answer gets that refusal as its `429` or `503` problem document instead, and no read carries it. It names no account, and before a factor succeeded it is the same for every identifier, known or unknown (ADR-017 Decision 4). Carried once: by the result of the JSON answer it is about or, after a form post, by the next step read; every later read carries none. An answer that completes the sign-in with a recovery code leaves `recovery_code_used` to the next interaction of the same request, such as the consent after the sign-in: the first step read of that interaction carries it once. Absent otherwise. A page that does not know the value shows the step without it. */
  notice?:
    | 'code_burned'
    | 'subject_mismatch'
    | 'expired'
    | 'recovery_code_used'
    | 'throttled'
    | 'unavailable'
    | (string & {});
  /** With the `notice` `throttled` (#1369): how many seconds the refused form post’s `Retry-After` named, counted from that answer, after which the person may answer again. A page shows the wait in its own words, such as “in 30 seconds”. A wait longer than a day is carried as a day. Absent with any other `notice`, and without one. */
  retryAfter?: number;
  /** The other steps the engine accepts as the next answer, preferred first: "try another way", the paths a page links to (a reset, a resend), and the account switch. Never the current step. Before a first factor succeeds, the list holds only what the same request would offer every account, so it reveals no account’s methods; after it, that account’s remaining methods (ADR-017 Decision 4). The list is part of the read with the interaction id alone, so after a first factor that read shows which methods the account has. The contract accepts this: the read shows which methods remain, never who the account is or any of its data. */
  alternatives: StepName[];
  params: StepParams;
  csrf: Csrf;
  client?: ClientDisplay;
  brand: Brand;
  textOverrides?: TextOverrides;
  /** The `ui_locales` of the authorization request, validated, in order. */
  uiLocales?: string[];
  /** The language the person chose on a page of this interaction (`interactions.locale.set`, #1365): one BCP 47 tag. A page shows itself in it when it has a locale that serves the tag, before the languages of the browser’s `Accept-Language`, and falls back as it would without it when it has none. The choice lives and ends with the interaction, and with the interaction that continues the same sign-in once it finishes, such as its consent. It is no setting of the account: a new interaction starts without it, and so does the sign-in a user switch starts again. Absent until the person chooses, so a page that does not know the member reads the same step as before. `uiLocales` keeps its meaning: what the client asked for. */
  chosenLocale?: string;
  /** When the interaction expires. */
  expiresAt: string;
  /** Where an answer that finishes the authorization leads: the origin of the client’s `redirect_uri` (`https://app.example.com`), or a native app’s scheme (`com.example.app:`), as a CSP source. A page that answers this interaction with a form need not allow it in `form-action`: a JSON answer’s page navigates there itself, and a form answer whose redirect leaves the realm origin gets a page of the realm origin that leads on there (#619), since Chromium and WebKit apply `form-action` to the redirects after a form post, so a policy that allows only `'self'` works. A page may still allow it. Present on an authorization’s interaction; absent when every answer stays on the realm origin. */
  formAction?: string;
  /** The upstream identity this sign-in links, while the person signs in to their existing account to link it (#670): the screen says so ("Sign in to link Example Corp"). Present from the answer `link` to the `upstream_link` step, or from the provider’s callback when the authorization request asked for the link (`qauth_link`), until the interaction ends; absent on any other interaction. It names the provider only, never the identity or the account. */
  upstreamLink?: {
    /** The provider’s name: the AuthMethod `type`. */
    provider: string;
    /** The provider’s name as the operator set it, for the screen’s text. */
    name: string;
  };
}

/** A step name, `urn:qauth:ia:<name>:v1-rc.0`. A page shows its error page for a step it does not know. */
export type StepName =
  | 'urn:qauth:ia:identifier:v1-rc.0'
  | 'urn:qauth:ia:password:v1-rc.0'
  | 'urn:qauth:ia:email_code:v1-rc.0'
  | 'urn:qauth:ia:new_password:v1-rc.0'
  | 'urn:qauth:ia:password_reset:v1-rc.0'
  | 'urn:qauth:ia:captcha:v1-rc.0'
  | 'urn:qauth:ia:webauthn_get:v1-rc.0'
  | 'urn:qauth:ia:webauthn_create:v1-rc.0'
  | 'urn:qauth:ia:totp:v1-rc.0'
  | 'urn:qauth:ia:recovery_code:v1-rc.0'
  | 'urn:qauth:ia:recovery_codes:v1-rc.0'
  | 'urn:qauth:ia:totp_setup:v1-rc.0'
  | 'urn:qauth:ia:consent:v1-rc.0'
  | 'urn:qauth:ia:select_account:v1-rc.0'
  | 'urn:qauth:ia:upstream:v1-rc.0'
  | 'urn:qauth:ia:upstream_link:v1-rc.0'
  | 'urn:qauth:ia:register:v1-rc.0'
  | 'urn:qauth:ia:sign_in:v1-rc.0'
  | 'urn:qauth:ia:add_account:v1-rc.0'
  | 'urn:qauth:ia:device_code:v1-rc.0'
  | 'urn:qauth:ia:device_confirm:v1-rc.0'
  | 'urn:qauth:ia:logout_confirm:v1-rc.0'
  | 'urn:qauth:ia:admin_enrolment:v1-rc.0'
  | 'urn:qauth:ia:account_setup:v1-rc.0'
  | 'urn:qauth:ia:profile:v1-rc.0'
  | 'urn:qauth:ia:approval:v1-rc.0'
  | 'urn:qauth:ia:wallet:v1-rc.0'
  | 'urn:qauth:ia:wallet_link:v1-rc.0'
  | 'urn:qauth:ia:wallet_presentation:v1-rc.0'
  | 'urn:qauth:ia:wallet_result:v1-rc.0'
  | (string & {});

/** Why an answer was refused. Each step names its own closed set (`x-qauth-step` beside its params, and its schema file). */
export type StepError =
  | 'invalid_credentials'
  | 'code_expired'
  | 'password_rejected'
  | 'captcha_failed'
  | 'account_unavailable'
  | 'provider_unavailable'
  | 'provider_declined'
  | 'provider_error'
  | 'unknown_identity'
  | 'too_many_requests'
  | 'service_unavailable'
  | 'already_linked'
  | 'provider_linked'
  | 'invalid_user_code'
  | 'profile_rejected'
  | (string & {});

/** The params of the offered steps, keyed by step name: the current step’s and each alternative’s. What any reader of the interaction id may see. */
export interface StepParams {
  'urn:qauth:ia:identifier:v1-rc.0'?: IdentifierParams;
  'urn:qauth:ia:password:v1-rc.0'?: PasswordParams;
  'urn:qauth:ia:email_code:v1-rc.0'?: EmailCodeParams;
  'urn:qauth:ia:new_password:v1-rc.0'?: NewPasswordParams;
  'urn:qauth:ia:password_reset:v1-rc.0'?: PasswordResetParams;
  'urn:qauth:ia:captcha:v1-rc.0'?: CaptchaParams;
  'urn:qauth:ia:webauthn_get:v1-rc.0'?: WebauthnGetParams;
  'urn:qauth:ia:webauthn_create:v1-rc.0'?: WebauthnCreateParams;
  'urn:qauth:ia:totp:v1-rc.0'?: TotpParams;
  'urn:qauth:ia:recovery_code:v1-rc.0'?: RecoveryCodeParams;
  'urn:qauth:ia:recovery_codes:v1-rc.0'?: RecoveryCodesParams;
  'urn:qauth:ia:totp_setup:v1-rc.0'?: TotpSetupParams;
  'urn:qauth:ia:consent:v1-rc.0'?: ConsentParams;
  'urn:qauth:ia:select_account:v1-rc.0'?: SelectAccountParams;
  'urn:qauth:ia:upstream:v1-rc.0'?: UpstreamParams;
  'urn:qauth:ia:upstream_link:v1-rc.0'?: UpstreamLinkParams;
  'urn:qauth:ia:register:v1-rc.0'?: RegisterParams;
  'urn:qauth:ia:sign_in:v1-rc.0'?: SignInParams;
  'urn:qauth:ia:add_account:v1-rc.0'?: AddAccountParams;
  'urn:qauth:ia:device_code:v1-rc.0'?: DeviceCodeParams;
  'urn:qauth:ia:device_confirm:v1-rc.0'?: DeviceConfirmParams;
  'urn:qauth:ia:logout_confirm:v1-rc.0'?: LogoutConfirmParams;
  'urn:qauth:ia:admin_enrolment:v1-rc.0'?: AdminEnrolmentParams;
  'urn:qauth:ia:account_setup:v1-rc.0'?: AccountSetupParams;
  'urn:qauth:ia:profile:v1-rc.0'?: ProfileParams;
  'urn:qauth:ia:approval:v1-rc.0'?: ApprovalParams;
  'urn:qauth:ia:wallet:v1-rc.0'?: WalletParams;
  'urn:qauth:ia:wallet_link:v1-rc.0'?: WalletLinkParams;
  'urn:qauth:ia:wallet_presentation:v1-rc.0'?: WalletPresentationParams;
  'urn:qauth:ia:wallet_result:v1-rc.0'?: WalletResultParams;
}

/** An answer to one step, by its name: the envelope’s `type` and `csrf`, and the step’s answer fields. A new step adds a variant, which widens what the server accepts. */
export type AnswerRequest =
  | IdentifierAnswer
  | PasswordAnswer
  | EmailCodeAnswer
  | NewPasswordAnswer
  | PasswordResetAnswer
  | CaptchaAnswer
  | WebauthnGetAnswer
  | WebauthnCreateAnswer
  | TotpAnswer
  | RecoveryCodeAnswer
  | RecoveryCodesAnswer
  | TotpSetupAnswer
  | ConsentAnswer
  | SelectAccountAnswer
  | UpstreamAnswer
  | UpstreamLinkAnswer
  | RegisterAnswer
  | SignInAnswer
  | AddAccountAnswer
  | DeviceCodeAnswer
  | DeviceConfirmAnswer
  | LogoutConfirmAnswer
  | AdminEnrolmentAnswer
  | AccountSetupAnswer
  | ProfileAnswer
  | ApprovalAnswer
  | WalletAnswer
  | WalletLinkAnswer
  | WalletPresentationAnswer
  | WalletResultAnswer;

/** What a JSON answer leads to. A form post gets the same as a `303 See Other` instead (#616), or, for a final redirect that leaves the realm origin, a page of the realm origin that leads on to it (#619). */
export type AnswerResult = NextStepResult | RedirectResult;

/** The next step: the same as a step read now returns. A refused answer gets the same step back, with its `error` set and a new CSRF value. */
export interface NextStepResult {
  /** Another step comes next, or the same one again. */
  result: 'step';
  interaction: Interaction;
}

/** The final redirect. The page navigates to `location`. */
export interface RedirectResult {
  /** The interaction is finished. */
  result: 'redirect';
  /** Where the browser goes now: the authorization response to the client, the post-logout redirect, the ceremony app’s page of a new interaction (after an account switch), or a page of the ceremony app when no client waits, as at the end of a device authorization. Taken from the interaction record and the realm, never from the request. */
  location: string;
}

/** Cancel the interaction. The client gets `access_denied` with its `state` and `iss`; a logout ends with the person still signed in. */
export interface CancelRequest {
  csrf: Csrf;
}

/** Choose the language of the interaction’s pages (#1365): the step read returns it as `chosenLocale` from then on. */
export interface LocaleRequest {
  csrf: Csrf;
  /** The language chosen: one BCP 47 tag, in the form `uiLocales` items have. A page offers the languages it can show itself in; the server checks the form of the tag and nothing else, so a tag no page can show changes nothing a page shows. */
  locale: string;
}

/** The personal data of the current step: only the browser that holds the flow cookie reads it. */
export interface PersonalData {
  /** The current step, whose personal data this is. */
  step: StepName;
  data: StepPersonalData;
}

/** The current step’s personal data, under its step name. Empty for a step that has none. */
export interface StepPersonalData {
  'urn:qauth:ia:identifier:v1-rc.0'?: IdentifierPersonalData;
  'urn:qauth:ia:password:v1-rc.0'?: PasswordPersonalData;
  'urn:qauth:ia:email_code:v1-rc.0'?: EmailCodePersonalData;
  'urn:qauth:ia:new_password:v1-rc.0'?: NewPasswordPersonalData;
  'urn:qauth:ia:password_reset:v1-rc.0'?: PasswordResetPersonalData;
  'urn:qauth:ia:captcha:v1-rc.0'?: CaptchaPersonalData;
  'urn:qauth:ia:webauthn_get:v1-rc.0'?: WebauthnGetPersonalData;
  'urn:qauth:ia:webauthn_create:v1-rc.0'?: WebauthnCreatePersonalData;
  'urn:qauth:ia:totp:v1-rc.0'?: TotpPersonalData;
  'urn:qauth:ia:recovery_code:v1-rc.0'?: RecoveryCodePersonalData;
  'urn:qauth:ia:recovery_codes:v1-rc.0'?: RecoveryCodesPersonalData;
  'urn:qauth:ia:totp_setup:v1-rc.0'?: TotpSetupPersonalData;
  'urn:qauth:ia:consent:v1-rc.0'?: ConsentPersonalData;
  'urn:qauth:ia:select_account:v1-rc.0'?: SelectAccountPersonalData;
  'urn:qauth:ia:upstream:v1-rc.0'?: UpstreamPersonalData;
  'urn:qauth:ia:upstream_link:v1-rc.0'?: UpstreamLinkPersonalData;
  'urn:qauth:ia:register:v1-rc.0'?: RegisterPersonalData;
  'urn:qauth:ia:sign_in:v1-rc.0'?: SignInPersonalData;
  'urn:qauth:ia:add_account:v1-rc.0'?: AddAccountPersonalData;
  'urn:qauth:ia:device_code:v1-rc.0'?: DeviceCodePersonalData;
  'urn:qauth:ia:device_confirm:v1-rc.0'?: DeviceConfirmPersonalData;
  'urn:qauth:ia:logout_confirm:v1-rc.0'?: LogoutConfirmPersonalData;
  'urn:qauth:ia:admin_enrolment:v1-rc.0'?: AdminEnrolmentPersonalData;
  'urn:qauth:ia:account_setup:v1-rc.0'?: AccountSetupPersonalData;
  'urn:qauth:ia:profile:v1-rc.0'?: ProfilePersonalData;
  'urn:qauth:ia:approval:v1-rc.0'?: ApprovalPersonalData;
  'urn:qauth:ia:wallet:v1-rc.0'?: WalletPersonalData;
  'urn:qauth:ia:wallet_link:v1-rc.0'?: WalletLinkPersonalData;
  'urn:qauth:ia:wallet_presentation:v1-rc.0'?: WalletPresentationPersonalData;
  'urn:qauth:ia:wallet_result:v1-rc.0'?: WalletResultPersonalData;
}

export interface WalletStatus {
  /** `pending`: nothing to do yet. `ready`: answer the step. `moved`: the interaction stands at another step; read it again. */
  status: 'pending' | 'ready' | 'moved';
}

/** Who the client is, as the auth server’s own records say (#593). Client-supplied text is untrusted: no logo comes from a client-supplied URL, and an unverified client shows none. */
export interface ClientDisplay {
  /** How the client is known, which decides what is verified (ADR-019 Decision 6): a Client ID Metadata Document client (the host of its client id URL), a client an admin registered (the domain the admin set), a federation client (its entity id and trust marks), or a dynamically registered or developer-portal client (nothing: the screen says the app is unverified). */
  kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
  /** For `cimd` and `admin_registered`: the verified domain, which the screen shows first. */
  verifiedDomain?: {
    /** The verified host, in ASCII (punycode) form. */
    host: string;
    /** The part of `host` the screen highlights: its registrable domain. */
    registrableDomain: string;
    /** Whether `host` sits under a shared-hosting suffix, from the private section of the Public Suffix List: the screen flags it. */
    sharedHosting: boolean;
  };
  /** For `cimd`: the whole client id URL, which the server fetched the client’s metadata document from, its port, path and query included (#917). Present unless the realm’s CIMD trust policy is `allowlist` and accepts the host: on any other host, someone else may publish a document at another path, and the host alone does not tell the two apart. The consent screen shows it whole, as plain text under `verifiedDomain` and never above or instead of it, and never as a link: whoever publishes the document chose its path. */
  clientIdUrl?: string;
  /** For `federation`: the entity id and its validated trust marks. */
  federation?: {
    /** The federation entity id. */
    entityId: string;
    /** The trust marks the server validated. */
    trustMarks: Array<{
      /** The trust mark type. */
      id: string;
      /** The trust mark issuer’s entity id. */
      issuer: string;
    }>;
  };
  /** Where the code goes, from the redirect URI the request was bound to. Absent when no code goes anywhere, as on a logout. Always present on the `consent` step of an `unverified` client, whose screen shows where the code goes as the only fact it can check (ADR-019 Decision 6). */
  redirect?: {
    /** Where the authorization code goes: a web host, a loopback address (shown as "this device", with a warning), or a native app’s own URI scheme. */
    target: 'host' | 'this_device' | 'app';
    /** For `host`: the host that receives the code. */
    host?: string;
    /** For `app`: the URI scheme of the app. */
    scheme?: string;
  };
  /** The name the client declared about itself: length-capped and stripped. The screen marks it as declared and never shows it above or instead of the verified data. */
  declaredName?: string;
  logo?: Asset;
  /** Whether the client is new to the realm: it registered itself, or, for a client known by its client id URL, the realm first stored it, within the last days the server is set to (30 by default). Reading that client’s metadata document again does not make it new again. The screen shows a badge, in words that are true of both: a client known by its URL did not register itself. */
  newClient: boolean;
}

/** The realm’s brand settings, the theme tier of ADR-019 Decision 5: a logo, colours, a font from a safe list, links, per-locale strings and dark mode. No uploaded templates, CSS or script. Admins set them in the admin console; a realm that set nothing gets the defaults, and every member left out keeps the ceremony app’s own. */
export interface Brand {
  /** The realm’s logo, for light and, optionally, dark mode. Absent when no admin uploaded one: the page shows the service’s name. */
  logo?: {
    light: Asset;
    dark?: Asset;
  };
  /** The brand colours. The ceremony app derives text colours from them and keeps WCAG 2.2 AA contrast. */
  colors?: {
    /** Colours for one colour scheme. A colour left out keeps the ceremony app’s default. */
    light?: {
      /** The brand colour of buttons and links. */
      primary?: string;
      /** The page background. */
      background?: string;
    };
    /** Colours for one colour scheme. A colour left out keeps the ceremony app’s default. */
    dark?: {
      /** The brand colour of buttons and links. */
      primary?: string;
      /** The page background. */
      background?: string;
    };
  };
  /** A font from the safe list the ceremony app serves from the realm origin. `system` loads none and uses the platform’s interface font. A page that does not know a value uses `system`. */
  font:
    | 'system'
    | 'inter'
    | 'noto_sans'
    | 'atkinson_hyperlegible'
    | 'ibm_plex_sans'
    | 'source_sans_3'
    | (string & {});
  /** Links the pages show in their footer, when set. */
  links?: {
    /** The terms of service. */
    terms?: string;
    /** The privacy notice. */
    privacy?: string;
    /** Where to get help. */
    help?: string;
  };
  /** The realm’s strings, by locale. The page picks the first of the interaction’s `uiLocales` it has strings for, then its own default. */
  strings?: {
    [key: string]: BrandStrings;
  };
  /** `enabled`: the pages follow the system setting and offer a switch. `disabled`: the realm turned dark mode off on its sign-in pages (ADR-020 §5). */
  darkMode: 'enabled' | 'disabled';
}

/** The realm’s own strings for one locale. A string left out keeps the ceremony app’s text. */
export interface BrandStrings {
  /** The service’s display name, in headings and as the logo’s text alternative. */
  name?: string;
  /** The sign-in page heading. */
  title?: string;
  /** A short notice at the foot of every page. */
  footer?: string;
}

/** The realm’s own texts for messages of QAuth’s sign-in pages, by locale and message key (ADR-020 fork F, #1599). A page shows a message as the realm’s text for the page’s own locale (`lang`), compared without regard to case, and as its own when the realm has none or the page cannot format it. Absent when the realm overrides nothing, and on the `consent`, `logout_confirm`, `approval` and `device_confirm` steps, whose words are the page’s own in every realm: a page never applies an override there. A page with messages of its own may ignore the member. */
export type TextOverrides = {
  [key: string]: {
    [key: string]: string;
  };
};

/** An image an admin uploaded, re-encoded by the server and served from the realm origin. Never a URL a client supplied (ADR-019 Decision 6). */
export interface Asset {
  /** Where the realm origin serves the image. */
  url: string;
  /** Its width in pixels. */
  width: number;
  /** Its height in pixels. */
  height: number;
}

/** An RFC 9457 problem details document with a stable `code` and a `trace_id`, and no prose: no `detail`, no `instance`, no `errors`. */
export interface Problem {
  /** RFC 9457 §3.1.1: `https://docs.qauth.dev/reference/problem-types/#` followed by the type’s slug, a page a person can open. A page never dereferences it, and branches on `code`, never on `type`. */
  type: string;
  /** The problem type’s title (RFC 9457 §3.1.3), the same in every document with this code. Not for branching, and not for a screen. */
  title: string;
  /** The HTTP status, repeated. */
  status: number;
  /** The error, from the published list. A page shows its own text for it, and treats a code it does not know by its HTTP status. */
  code:
    | 'bad_request'
    | 'invalid_answer'
    | 'forbidden'
    | 'interaction_expired'
    | 'already_shown'
    | 'content_too_large'
    | 'unsupported_media_type'
    | 'misdirected_request'
    | 'too_many_requests'
    | 'internal_error'
    | 'service_unavailable'
    | (string & {});
  /** The id the server logged the request under. A page shows it, so an operator can find the failure (ADR-020 §3). */
  trace_id: string;
  /** Never sent: no prose. */
  detail?: never;
  /** Never sent. */
  instance?: never;
  /** Never sent: a refused answer comes back as its step’s `error`. */
  errors?: never;
}

export type IdentifierParams = Record<string, never>;

/** An answer to `urn:qauth:ia:identifier:v1-rc.0`. An answer to the step itself carries `login_hint`, or is refused with `invalid_answer`. Offered as an alternative of another step, it is the account switch (#619), whose answer carries only `type` and `csrf`, as a button that needs no JavaScript sends it; a `login_hint` is ignored. */
export interface IdentifierAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:identifier:v1-rc.0';
  csrf: Csrf;
  /** The identifier: today an email address of at most 254 bytes in UTF-8 (ADR-017 Decision 3). The schema counts characters; the server counts bytes, checks the full email syntax and normalises the address before use. */
  login_hint?: string;
}

/** What the screen pre-fills the identifier field with. */
export interface IdentifierPersonalData {
  /** The authorization request's `login_hint` (OpenID Connect Core 1.0 §3.1.2.1), for the screen to pre-fill the identifier field with (#628). The client chose it, so it is only a suggestion: the person answers the step with it or with another identifier, and the server checks that answer as it checks any other. Absent when the request carried none or one that is no display value, and after an account switch. */
  login_hint?: string;
}

export type PasswordParams = Record<string, never>;

/** An answer to `urn:qauth:ia:password:v1-rc.0`. */
export interface PasswordAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:password:v1-rc.0';
  csrf: Csrf;
  /** The password. The server refuses one longer than 256 UTF-16 code units before anything else (ADR-017 Decision 8). */
  password: string;
  /** The identifier: today an email address of at most 254 bytes in UTF-8 (ADR-017 Decision 3). The schema counts characters; the server counts bytes, checks the full email syntax and normalises the address before use. Sent only when the transaction holds no identifier yet: a page that asks for both at once. */
  login_hint?: string;
}

/** Who the transaction is for, so the screen can show it with a way to switch accounts. Absent until the transaction has an identifier. */
export interface PasswordPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export interface EmailCodeParams {
  /** Why the code was sent, so one screen can say so: to verify the account, to recover the account, or (FiPA endpoint only; the Interaction API never offers it) to confirm a sign-in after the password. */
  purpose: 'verify_account' | 'recovery' | 'confirm_sign_in';
  /** How many digits the code has: six after a password, eight for recovery and registration. */
  length: 6 | 8;
  /** How many seconds the code stays valid. */
  expires_in: number;
  /** How many seconds until another code may be asked for. */
  resend_after: number;
}

/** An answer to `urn:qauth:ia:email_code:v1-rc.0`. */
export interface EmailCodeAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:email_code:v1-rc.0';
  csrf: Csrf;
  /** The code. Leave it out to ask for a new one. */
  otp?: string;
}

/** The address the code went to, when the transaction holds one. */
export interface EmailCodePersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export interface NewPasswordParams {
  /** Why a new password is asked for, so one screen can say so: a new account, a reset, or a required update. */
  purpose: 'register' | 'reset' | 'update_required';
  /** The shortest password the policy accepts, in code points. */
  min_length: number;
  /** The longest password the policy accepts. */
  max_length: number;
  /** With the purpose update_required: why the update is due, so the screen can say so in plain words. `breached`: the password the person signed in with is on the realm's breach list. `admin`: an admin asked for a new password. `user_report`: the person reported a sign-in that was not theirs. A listed password is named before either request. It names no account, and it is offered only after the sign-in proved one. Absent with another purpose, and when the engine no longer knows who asked. */
  cause?: 'breached' | 'admin' | 'user_report';
  /** After a refused answer: why the policy refused it. */
  reasons?: Array<'too_short' | 'too_long' | 'blocklisted' | 'too_weak'>;
}

/** An answer to `urn:qauth:ia:new_password:v1-rc.0`. */
export interface NewPasswordAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:new_password:v1-rc.0';
  csrf: Csrf;
  /** The new password. */
  new_password: string;
}

/** Who the transaction is for, so the screen can show it with a way to switch accounts. Absent until the transaction has an identifier. */
export interface NewPasswordPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export type PasswordResetParams = Record<string, never>;

/** An answer to `urn:qauth:ia:password_reset:v1-rc.0`. */
export interface PasswordResetAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:password_reset:v1-rc.0';
  csrf: Csrf;
  /** The identifier: today an email address of at most 254 bytes in UTF-8 (ADR-017 Decision 3). The schema counts characters; the server counts bytes, checks the full email syntax and normalises the address before use. Sent only when the transaction holds no identifier yet. */
  login_hint?: string;
}

export type PasswordResetPersonalData = Record<string, never>;

/** The challenge to solve: the built-in proof of work, or a hosted provider. */
export type CaptchaParams =
  | {
      /** The built-in proof of work. */
      provider: 'pow';
      /** The puzzle the engine issued, hashed as the text it is. */
      challenge: string;
      /** The fewest leading zero bits the SHA-256 digest of `<challenge>:<nonce>` must start with. */
      difficulty: number;
    }
  | {
      /** A hosted provider the operator named. */
      provider: 'hosted';
      /** The name the operator gave the hosted provider. */
      name: string;
      /** The provider’s public site key. */
      site_key: string;
    };

/** An answer to `urn:qauth:ia:captcha:v1-rc.0`. */
export interface CaptchaAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:captcha:v1-rc.0';
  csrf: Csrf;
  /** For the built-in proof of work, the nonce: 1 to 16 ASCII digits, with no sign and no leading zero. For a hosted provider, the provider’s token. Printable ASCII, so 4096 characters are 4096 bytes. */
  captcha_token: string;
}

export type CaptchaPersonalData = Record<string, never>;

export interface WebauthnGetParams {
  /** The challenge, at least 32 random bytes. */
  challenge: string;
  /** The relying party ID: the realm’s host. */
  rpId: string;
  /** How long the ceremony may take, in milliseconds. */
  timeout?: number;
  /** The server refuses an assertion without user verification. */
  userVerification: 'required';
}

/** An answer to `urn:qauth:ia:webauthn_get:v1-rc.0`. */
export interface WebauthnGetAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:webauthn_get:v1-rc.0';
  csrf: Csrf;
  /** The authentication response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string. It is a string on both transports, so a form post carries it in one field (ADR-017 Decision 3). */
  webauthn_response: string;
}

/** Who the transaction is for, so the screen can show it with a way to switch accounts. Absent until the transaction has an identifier. */
export interface WebauthnGetPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export interface WebauthnCreateParams {
  /** Whether this is an offer the person may decline: an answer with no `webauthn_response` declines it. */
  optional: boolean;
  options: {
    /** The challenge, at least 32 random bytes. */
    challenge: string;
    rp: {
      /** The relying party ID: the realm’s host. */
      id: string;
      /** The realm’s display name. */
      name: string;
    };
    /** The COSE algorithms the server accepts, preferred first. */
    pubKeyCredParams: Array<{
      type: 'public-key';
      /** EdDSA, ES256 or RS256. */
      alg: -8 | -7 | -257;
    }>;
    /** How long the ceremony may take, in milliseconds. */
    timeout?: number;
    authenticatorSelection: {
      /** A passkey is discoverable. */
      residentKey: 'required';
      userVerification: 'required';
    };
    /** QAuth asks for no attestation and claims nothing about the key store. */
    attestation: 'none';
  };
}

/** An answer to `urn:qauth:ia:webauthn_create:v1-rc.0`. */
export interface WebauthnCreateAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:webauthn_create:v1-rc.0';
  csrf: Csrf;
  /** The registration response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string. It is a string on both transports, so a form post carries it in one field (ADR-017 Decision 3). */
  webauthn_response?: string;
  /** The name the person gives the new passkey, so they can tell it apart on their account page, such as "Work laptop". Read only beside `webauthn_response`; without it the passkey has no name until the person gives it one. At most 64 characters. */
  nickname?: string;
}

export interface WebauthnCreatePersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
  user: {
    /** The user handle: an opaque id, at most 64 bytes. */
    id: string;
    /** The account name the authenticator shows. */
    name: string;
    /** The display name the authenticator shows. */
    displayName: string;
  };
  /** The account’s passkeys, so the authenticator does not make a second one. */
  excludeCredentials: Array<{
    type: 'public-key';
    /** The credential id. */
    id: string;
    transports?: Array<
      'ble' | 'hybrid' | 'internal' | 'nfc' | 'smart-card' | 'usb'
    >;
  }>;
}

export interface TotpParams {
  /** How many digits the code has. */
  digits: 6;
}

/** An answer to `urn:qauth:ia:totp:v1-rc.0`. */
export interface TotpAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:totp:v1-rc.0';
  csrf: Csrf;
  /** The six digits the authenticator app shows. */
  otp: string;
}

/** Who the transaction is for, so the screen can show it with a way to switch accounts. Absent until the transaction has an identifier. */
export interface TotpPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export type RecoveryCodeParams = Record<string, never>;

/** An answer to `urn:qauth:ia:recovery_code:v1-rc.0`. */
export interface RecoveryCodeAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:recovery_code:v1-rc.0';
  csrf: Csrf;
  /** The code as the person typed it. The server ignores case, spaces and dashes before comparing. */
  recovery_code: string;
}

/** Who the transaction is for, so the screen can show it with a way to switch accounts. Absent until the transaction has an identifier. */
export interface RecoveryCodePersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export interface RecoveryCodesParams {
  /** How many codes the set holds. */
  count: 10;
  /** Present once a read took the codes (#650): the personal read and the download refuse them now, with 410 `already_shown`. Absent until then. */
  shown?: true;
}

/** An answer to `urn:qauth:ia:recovery_codes:v1-rc.0`. */
export interface RecoveryCodesAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:recovery_codes:v1-rc.0';
  csrf: Csrf;
  /** The person confirms they saved the codes. In a form post: `true`. */
  acknowledged: true;
}

export interface RecoveryCodesPersonalData {
  /** The codes, each usable once. */
  codes: string[];
}

export interface TotpSetupParams {
  /** The HMAC algorithm. */
  algorithm: 'SHA1';
  /** How many digits a code has. */
  digits: 6;
  /** How many seconds a code lasts. */
  period: 30;
}

/** An answer to `urn:qauth:ia:totp_setup:v1-rc.0`. */
export interface TotpSetupAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:totp_setup:v1-rc.0';
  csrf: Csrf;
  /** The six digits the authenticator app shows. */
  otp: string;
}

export interface TotpSetupPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
  /** The shared secret, 160 bits in base32 (RFC 4648 §6), unpadded. */
  secret: string;
  /** The same secret as an `otpauth://` URI, for the QR code. */
  otpauth_uri: string;
}

export interface ConsentParams {
  /** The scopes asked for, in the order the screen lists them. Empty when the request asks for none, as a client of a CIMD document often does: the screen then names the client and where the code goes, and says that no scope was asked for. */
  scopes: Array<{
    /** The scope value (RFC 6749 §3.3), from its alphabet without `<` and `>`. A requested scope outside it never reaches this step: the request is refused first. */
    scope: string;
    /** The consent text for this scope in the interaction’s locale, else English: a registered protected resource’s own text for a scope it defines, otherwise the text the realm’s scope catalog holds. Absent when there is none: the screen shows the scope value. */
    text?: string;
    /** Whether the realm flagged the scope as sensitive. */
    sensitive: boolean;
    /** Whether the scope is dangerous (`write:*`, `agent:admin`, `agent:exec`): it always needs consent and a fresh sign-in. */
    dangerous: boolean;
  }>;
  /** Where the tokens may be used: the resource indicators (RFC 8707) of the request. */
  resources: string[];
  /** Where the tokens may be used beside `resources`: the two lists together are exactly the tokens’ `aud`. When the request named no resource indicator, it holds the audience an operator configured for the client. For any client but the system client that leaves out the QAuth API audiences (`urn:qauth:aud:`), which a user’s token then gets only when the request names them. For an AI agent that an operator lets start other agents (ADR-014 §11), it also holds the `client_id` of the agent and of each of those, whether or not the request named resources: a screen shows both lists, and leaves out of this one the agents `agent.tree` names. For an AI agent whose approval starts a tree, and that has no audience of its own, it names the agent beside a resource that a token mapper adds. Absent when the request named resources and nothing is beside them, and when the tokens are for the client itself. */
  audience?: string[];
  /** Present when the client is an AI agent (ADR-014 §11, ADR-015 Decision 11): the screen says, in QAuth’s own words, that the app is an AI agent and how long it may keep working once allowed. Nothing in it comes from the client but the members of `tree` that say so. */
  agent?: {
    /** The realm’s `sso_max_lifespan`, in seconds: the agent may keep working until the person revokes it, or until this long after they signed in, whichever comes first. Absent when the realm sets none: until the person revokes it. */
    max_lifespan?: number;
    /** What the grant allows as a whole (ADR-014 §11), to this agent and to every agent that works for it: none of them gets more. The screen shows each item of it, and no count in place of one. Present only while the server has the Authority Tree on. `purpose`, `task`, `session_ref`, `binding_code` and `rights` come from the client, as its authorization request said them: the screen shows each string as text. */
    tree?: {
      /** The agent of the person’s own that the tree roots in (`agent_id`, ADR-014 §13). The screen names it, says that the person owns it, and shows its picture. Present only when the request names an agent. The server checked that it is active and that this person owns it, and checks both again when the person answers and when the code is redeemed. */
      principal?: {
        /** The agent’s id, which the ledger and introspection name it by. */
        id: string;
        /** Its handle, unique in the realm: what tells two agents of one name apart. */
        handle: string;
        /** The name its owner gave it, who is the person the screen asks, stripped of what no screen may show. The handle where nothing is left of it. */
        name: string;
        /** Its picture, a PNG that the server encoded itself, for a private agent too. Absent when it has none. */
        avatar?: {
          /** Where the realm origin serves the picture. */
          url: string;
          /** Its width in pixels. */
          width: number;
          /** Its height in pixels. */
          height: number;
        };
      };
      /** The agents the client may start, in the operator’s order, itself among them when it may start another of its own kind. Empty when it may start none. Each is in `audience` or `resources` too: a screen names it here, and not a second time as a place where the token works. */
      agents: Array<{
        /** The agent’s `client_id`. */
        client_id: string;
        /** The name the agent is registered with. Absent when it has none that can be shown. */
        name?: string;
      }>;
      /** How many levels deep the agents may start one another below this one. No grant goes deeper. */
      max_depth: number;
      /** When the agent can renew its access no longer (the end of its refresh family), if the person lets the service remember the decision and does not revoke it before. The last access token may run on for its own lifetime. Absent when the realm sets no `sso_max_lifespan`: until the person revokes it. Without `remember` the agent gets no refresh token, and the grant ends with its first access token. */
      ends_at?: string;
      /** Whether the grant continues one the person allowed before, for a session that was resumed: what it allows and `ends_at` are then the same as they were. */
      continues: boolean;
      /** A code the agent’s session shows as well (`qauth_binding_code`), so that the person can compare the two. It is an aid and proves nothing: no rule reads it. */
      binding_code?: string;
      /** What the agent says it wants to do. The agent wrote it, so the screen shows it in a box that says so, apart from the rights and never in their place. */
      purpose?: string;
      /** The agent’s own label for its task. No rule reads it. */
      task?: string;
      /** The id the program gives its own session, so that a person with several open can tell which one asks. It proves nothing. No token has it. */
      session_ref?: string;
      /** The rights the agent asks for, in the order of the request. In each entry, every one of `actions` at every one of `locations`. Empty when the request asks for none. The strings are those of the system that gives access, such as a git host; QAuth compares them exactly and does not explain them. */
      rights: Array<{
        /** The systems that may give the agent these rights, by the name of their credential adapter, such as `code-host`: each one the operator registered the agent for the whole entry with. Where the grant is for an agent of the person’s own (`principal`), the root ceiling of that agent holds the whole entry for each of them too. */
        adapters: string[];
        /** Where the agent may act. */
        locations: string[];
        /** What it may do at each of them. */
        actions: string[];
      }>;
    };
  };
  /** Whether "remember this decision" starts checked. */
  remember_default: boolean;
}

/** An answer to `urn:qauth:ia:consent:v1-rc.0`. */
export interface ConsentAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:consent:v1-rc.0';
  csrf: Csrf;
  /** The decision. */
  decision: 'allow' | 'deny';
  /** Whether to remember an `allow` for later requests that fit it. In a form post the checkbox sends `true`, and its absence means `false`. */
  remember?: boolean;
}

/** Who the transaction is for, so the screen can show it with a way to switch accounts. Absent until the transaction has an identifier. */
export interface ConsentPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
}

export type SelectAccountParams = Record<string, never>;

/** An answer to `urn:qauth:ia:select_account:v1-rc.0`. */
export interface SelectAccountAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:select_account:v1-rc.0';
  csrf: Csrf;
  /** The `account` reference of the entry the answer is about. */
  account: string;
  /** What to do with the account: `select` goes on with it; `sign_out` ends its session in this browser and keeps the other accounts signed in. */
  decision?: 'select' | 'sign_out';
}

export interface SelectAccountPersonalData {
  /** The accounts the browser holds a session for, the current one first. */
  accounts: Array<{
    /** An opaque reference to the account’s session, valid for this interaction only. */
    account: string;
    /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
    identifier: string;
    /** Whether this is the account the browser last used. */
    current: boolean;
  }>;
}

export interface UpstreamParams {
  /** The realm’s upstream identity providers, in the order the screen shows them. */
  providers: Array<{
    /** The provider’s name, which the answer names. */
    provider: string;
    /** The provider’s name as the operator set it, for its button. */
    name: string;
    /** An absolute `https` URL on the realm origin of the PNG icon an admin gave the provider, for the button; none when it has none (#714). */
    icon?: string;
  }>;
  /** With an `error`, the provider it is about (#1081): the one the person picked, which did not sign them in or could not be started. It may be one the list does not show, such as a provider the operator hides that the authorization request routed to. Absent without an `error`. */
  error_provider?: {
    /** The provider’s name: the AuthMethod `type`. */
    provider: string;
    /** The provider’s name as the operator set it, for the screen’s text. */
    name: string;
  };
}

/** An answer to `urn:qauth:ia:upstream:v1-rc.0`. */
export interface UpstreamAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:upstream:v1-rc.0';
  csrf: Csrf;
  /** The `provider` of the entry the person picked. */
  provider: string;
}

export type UpstreamPersonalData = Record<string, never>;

export interface UpstreamLinkParams {
  provider: {
    /** The provider’s name: the AuthMethod `type`. */
    provider: string;
    /** The provider’s name as the operator set it, for the screen’s text. */
    name: string;
  };
  /** Whether the person may start a new account with the identity: the realm allows sign-up, the new account can be verified (the provider vouches for its address, or gave one an emailed code verifies), and the provider’s claims fit what the interaction keeps. `false` offers the existing account only. */
  create: boolean;
}

/** An answer to `urn:qauth:ia:upstream_link:v1-rc.0`. */
export interface UpstreamLinkAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:upstream_link:v1-rc.0';
  csrf: Csrf;
  /** A new account with the identity, or the existing account the person signs in to next. */
  decision: 'create' | 'link';
}

export interface UpstreamLinkPersonalData {
  /** The account at the provider the page is about, shortened: what the provider gave with the identity, its email address, else its user name, else its name. An email address the provider verified keeps its domain (`a…@gmail.com`); anything else is its first character alone (`a…`). The person reads it to see which account they are about to link. Absent when the provider gave none that can be shown. */
  account?: string;
}

export type RegisterParams = Record<string, never>;

/** An answer to `urn:qauth:ia:register:v1-rc.0`. */
export interface RegisterAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:register:v1-rc.0';
  csrf: Csrf;
}

export type RegisterPersonalData = Record<string, never>;

export type SignInParams = Record<string, never>;

/** An answer to `urn:qauth:ia:sign_in:v1-rc.0`. */
export interface SignInAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:sign_in:v1-rc.0';
  csrf: Csrf;
}

export type SignInPersonalData = Record<string, never>;

export type AddAccountParams = Record<string, never>;

/** An answer to `urn:qauth:ia:add_account:v1-rc.0`. */
export interface AddAccountAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:add_account:v1-rc.0';
  csrf: Csrf;
}

export type AddAccountPersonalData = Record<string, never>;

export interface DeviceCodeParams {
  /** How many characters the code has, without the dash. */
  length: 8;
}

/** An answer to `urn:qauth:ia:device_code:v1-rc.0`. */
export interface DeviceCodeAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:device_code:v1-rc.0';
  csrf: Csrf;
  /** The code as typed. The server ignores case, spaces and dashes (RFC 8628 §6.1). */
  user_code: string;
}

export type DeviceCodePersonalData = Record<string, never>;

export interface DeviceConfirmParams {
  /** The code being confirmed, so the person can compare it with the device. */
  user_code: string;
  /** When the device started the request. */
  requested_at: string;
}

/** An answer to `urn:qauth:ia:device_confirm:v1-rc.0`. */
export interface DeviceConfirmAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:device_confirm:v1-rc.0';
  csrf: Csrf;
  /** The decision. */
  decision: 'confirm' | 'deny';
}

export interface DeviceConfirmPersonalData {
  /** Where the requesting address is, approximately. Absent when the lookup knows nothing. */
  location?: {
    /** The ISO 3166-1 alpha-2 country of the requesting address. */
    country?: string;
    /** The region of the requesting address. */
    region?: string;
  };
  /** The network the request came from. */
  network?: {
    /** The autonomous system number of the requesting address. */
    asn?: number;
    /** The name of that network, as its registrant declared it in the address registry. The registrant chose it, so the screen marks it as declared. */
    name?: string;
  };
  /** The user agent the device declared, cut and stripped. The device chose it, so the screen marks it as declared. */
  user_agent?: string;
}

export type LogoutConfirmParams = Record<string, never>;

/** An answer to `urn:qauth:ia:logout_confirm:v1-rc.0`. */
export interface LogoutConfirmAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:logout_confirm:v1-rc.0';
  csrf: Csrf;
  /** Sign out of this account, of every account on the browser, or stay signed in. */
  decision: 'logout' | 'logout_all' | 'stay';
}

export interface LogoutConfirmPersonalData {
  /** The accounts signed in on this browser, the one being signed out first. */
  accounts: Array<{
    /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
    identifier: string;
    /** Whether this is the account the logout request is for. */
    current: boolean;
  }>;
}

export interface AdminEnrolmentParams {
  options: {
    /** The challenge, at least 32 random bytes. */
    challenge: string;
    rp: {
      /** The relying party ID: the realm’s host. */
      id: string;
      /** The realm’s display name. */
      name: string;
    };
    /** The COSE algorithms the server accepts, preferred first. */
    pubKeyCredParams: Array<{
      type: 'public-key';
      /** EdDSA, ES256 or RS256. */
      alg: -8 | -7 | -257;
    }>;
    /** How long the ceremony may take, in milliseconds. */
    timeout?: number;
    authenticatorSelection: {
      /** A passkey is discoverable. */
      residentKey: 'required';
      userVerification: 'required';
    };
    /** QAuth asks for no attestation and claims nothing about the key store. */
    attestation: 'none';
  };
}

/** An answer to `urn:qauth:ia:admin_enrolment:v1-rc.0`. */
export interface AdminEnrolmentAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:admin_enrolment:v1-rc.0';
  csrf: Csrf;
  /** The registration response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string. It is a string on both transports, so a form post carries it in one field (ADR-017 Decision 3). */
  webauthn_response: string;
}

export interface AdminEnrolmentPersonalData {
  user: {
    /** The user handle: an opaque id, at most 64 bytes. */
    id: string;
    /** The account name the authenticator shows. */
    name: string;
    /** The display name the authenticator shows. */
    displayName: string;
  };
}

export interface AccountSetupParams {
  /** Present when the account may set a password: the policy’s bounds and, after a refused answer, why it was refused. */
  password?: {
    /** The shortest password the policy accepts, in code points. */
    min_length: number;
    /** The longest password the policy accepts. */
    max_length: number;
    /** After a refused password: why the policy refused it. */
    reasons?: Array<'too_short' | 'too_long' | 'blocklisted' | 'too_weak'>;
  };
  options?: {
    /** The challenge, at least 32 random bytes. */
    challenge: string;
    rp: {
      /** The relying party ID: the realm’s host. */
      id: string;
      /** The realm’s display name. */
      name: string;
    };
    /** The COSE algorithms the server accepts, preferred first. */
    pubKeyCredParams: Array<{
      type: 'public-key';
      /** EdDSA, ES256 or RS256. */
      alg: -8 | -7 | -257;
    }>;
    /** How long the ceremony may take, in milliseconds. */
    timeout?: number;
    authenticatorSelection: {
      /** A passkey is discoverable. */
      residentKey: 'required';
      userVerification: 'required';
    };
    /** QAuth asks for no attestation and claims nothing about the key store. */
    attestation: 'none';
  };
}

/** An answer to `urn:qauth:ia:account_setup:v1-rc.0`. */
export interface AccountSetupAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:account_setup:v1-rc.0';
  csrf: Csrf;
  /** The new password. Sent alone, when the step offers `password`. */
  new_password?: string;
  /** The registration response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string. It is a string on both transports, so a form post carries it in one field (ADR-017 Decision 3). */
  webauthn_response?: string;
  /** The name the person gives the new passkey, so they can tell it apart on their account page, such as "Work laptop". Read only beside `webauthn_response`; without it the passkey has no name until the person gives it one. At most 64 characters. */
  nickname?: string;
}

/** With `password`: the address the password signs in with. With `options`: the user entity the passkey is created for. */
export interface AccountSetupPersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
  user?: {
    /** The user handle: an opaque id, at most 64 bytes. */
    id: string;
    /** The account name the authenticator shows. */
    name: string;
    /** The display name the authenticator shows. */
    displayName: string;
  };
}

export interface ProfileParams {
  /** Why the details are asked for, so one screen can say so. `sign_up`: the person just created the account. `first_upstream`: an upstream provider’s sign-in just created it. `requested`: an admin asked for it. `missing`: a required field has no value. */
  purpose: 'sign_up' | 'first_upstream' | 'requested' | 'missing';
  /** The fields to show, in the realm’s order, as its schema is at this read. Empty when the realm took the last of them away while the step was open: an answer with no values goes on. */
  fields: Array<{
    /** The field’s name: the member of `values` that answers it. */
    name: string;
    /** What the form calls the field. */
    label: string;
    /** One or two sentences the form shows with the field. Absent when the realm wrote none. */
    help?: string;
    /** How the value is asked for: one line of text, a date, or one of `options`. */
    type: 'text' | 'date' | 'choice';
    /** Whether every account must hold a value. A field that is not required can be left empty. */
    required: boolean;
    /** For a `text` field with a length rule: the fewest characters a value has, in code points. */
    min_length?: number;
    /** For a `text` field: the most characters a value has, in code points. */
    max_length?: number;
    /** For a `text` field whose value is a mail address or an `http` or `https` URL. It is a value of the profile, never an address QAuth verifies or sends to. */
    format?: 'email' | 'url';
    /** For a `date` field with a range: the first day it takes, `YYYY-MM-DD`. */
    min?: string;
    /** For a `date` field with a range: the last day it takes, `YYYY-MM-DD`. */
    max?: string;
    /** For a `choice` field: the values it takes, in the order the form lists them. */
    options?: Array<{
      /** The value an answer carries. */
      value: string;
      /** What the form shows for it. */
      label: string;
    }>;
  }>;
  /** After a refused answer: every refused field, and why. */
  rejected?: Array<{
    /** The refused field, as the answer named it. One that `fields` does not list is not the person’s to edit, or is not in the realm’s schema. */
    field: string;
    /** Why. `required`: it needs a value. `unknown`: the schema has no such field. `read_only`: only an admin edits it. `too_short`, `too_long`: outside its length. `invalid_format`: not the text, date, mail address or URL it takes. `not_allowed`: not one of its options, or a day outside its range. */
    code:
      | 'required'
      | 'unknown'
      | 'read_only'
      | 'too_short'
      | 'too_long'
      | 'invalid_format'
      | 'not_allowed';
  }>;
}

/** An answer to `urn:qauth:ia:profile:v1-rc.0`. */
export interface ProfileAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:profile:v1-rc.0';
  csrf: Csrf;
  /** The values by field name. A field left out keeps the value it has. In a form post each is a member of its own, `values.<name>`, and a blank one counts as left out: a page without JavaScript cannot show the value the account has, so it must not empty it. */
  values?: {
    [key: string]: string;
  };
}

/** Who the details are about, and the values the form starts with. */
export interface ProfilePersonalData {
  /** The identifier of the account this transaction is for. Before a first factor succeeds it is the identifier exactly as the person gave it, after the one normalisation every input gets, whether or not an account holds it, so it tells nothing about which accounts exist; the form the account holds appears only after authentication. Personal data: only the personal-data read returns it. */
  identifier?: string;
  /** What is known of the fields, by name: the account’s own values, else what an upstream provider sent, or, after a refused answer, what the person typed. A field with no value is absent, and so is a typed value this contract’s display rule refuses. */
  values: {
    [key: string]: string;
  };
}

export interface ApprovalParams {
  /** The challenge, derived from the approval's `op_hash`, for this approval and this approver. */
  challenge: string;
  /** The relying party ID: the realm’s host. */
  rpId: string;
  /** How long the ceremony may take, in milliseconds: at most until the approval expires. */
  timeout: number;
  /** The server refuses an assertion without user verification. */
  userVerification: 'required';
}

/** An answer to `urn:qauth:ia:approval:v1-rc.0`. */
export interface ApprovalAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:approval:v1-rc.0';
  csrf: Csrf;
  /** Approve the operation with the passkey, or decline it for good. */
  decision: 'approve' | 'deny';
  /** With `approve`, and only then: the authentication response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string. */
  webauthn_response?: string;
}

export interface ApprovalPersonalData {
  /** The operation, as its renderer showed the request when the approval was filed. The only account of what an approval approves. */
  operation: {
    /** The operation id of the admin API, such as `keys.rotate`. */
    id: string;
    /** What the operation does, in one line. As the approval stored it when it was filed: a character the display rules do not show as it is (a control, format, private-use or unassigned character, a space other than U+0020) is shown escaped as `\u{XXXX}`, a backslash doubled, and here also a markup bracket and a space at either end, so the text passes the display rule. */
    headline: string;
    /** The operation’s lines: what it acts on and what it sets. */
    fields: Array<{
      /** What the line shows. As the approval stored it when it was filed: a character the display rules do not show as it is (a control, format, private-use or unassigned character, a space other than U+0020) is shown escaped as `\u{XXXX}`, a backslash doubled, and here also a markup bracket and a space at either end, so the text passes the display rule. */
      label: string;
      /** The value the operation sets or acts on. */
      value: '' | string;
      /** For a change, the value it replaces, as read from the stored state when the approval was filed (ADR-020 §5). Absent for any other line. */
      before?: '' | string;
    }>;
  };
  /** The note the requester gave when filing, shown as a quotation attributed to the requester and never as the operation. Absent when there is none. */
  note?: {
    /** Quoted text, never part of the operation. */
    type: 'quote';
    /** Who wrote it: the requester. */
    source: 'requester';
    /** The requester's words. As the approval stored it when it was filed: a character the display rules do not show as it is (a control, format, private-use or unassigned character, a space other than U+0020) is shown escaped as `\u{XXXX}`, a backslash doubled, and here also a markup bracket and a space at either end, so the text passes the display rule. */
    text: string;
  };
  /** Whether the reader filed this request: its approval is then the requester’s own step-up. */
  ownRequest: boolean;
  /** How many approvals the operation needs: the requester’s own, and a second admin’s where the two-admin rule applies. */
  approvalsRequired: number;
  /** How many it holds already. */
  approvalsGiven: number;
}

export type WalletParams = Record<string, never>;

/** An answer to `urn:qauth:ia:wallet:v1-rc.0`. */
export interface WalletAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:wallet:v1-rc.0';
  csrf: Csrf;
  /** The email address or username of the account the person means (ADR-009 §1). It is never looked up before the wallet has answered, so the answer is the same whether or not an account holds it. */
  login_hint?: string;
  /** Where the wallet is: on this device (`this`), which a link opens and which brings the browser back when it is done, or on another one (`other`), which scans a QR code. */
  device?: 'this' | 'other';
}

export type WalletPersonalData = Record<string, never>;

export type WalletLinkParams = Record<string, never>;

/** An answer to `urn:qauth:ia:wallet_link:v1-rc.0`. */
export interface WalletLinkAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:wallet_link:v1-rc.0';
  csrf: Csrf;
  /** The wallet is on this device: the only value. */
  device?: 'this';
}

export type WalletLinkPersonalData = Record<string, never>;

export interface WalletPresentationParams {
  /** What the credential is for: to sign in (`sign_in`), or to be added to the account of the signed-in person (`link`). */
  purpose: 'sign_in' | 'link';
  /** Where the wallet is: `this` for a link that opens it, `other` for a QR code it scans. */
  device: 'this' | 'other';
  /** Whether the page can show the request: `false` for a request too long for a QR code, or a link a page must not open. The page then says so and offers to start again. */
  presentable: boolean;
  /** How many seconds to wait between two reads of the status. */
  poll_interval: number;
  /** When the presentation request ends. An answer after it is too late. */
  expires_at: string;
}

/** An answer to `urn:qauth:ia:wallet_presentation:v1-rc.0`. */
export interface WalletPresentationAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:wallet_presentation:v1-rc.0';
  csrf: Csrf;
}

export interface WalletPresentationPersonalData {
  /** For `device` `this`, the link that opens the wallet with the request. The request can be answered once, so only the browser that started it reads the link, and a page needs JavaScript to show it. Absent for `other`, for a request that cannot be shown, and once the request has ended. */
  invocation_uri?: string;
}

export interface WalletResultParams {
  /** What the credential is for: to sign in (`sign_in`), or to be added to the account of the signed-in person (`link`). */
  purpose: 'sign_in' | 'link';
  /** How it ended: `signed_in`; `linked`, a credential added; `rebound`, the account’s own credential replaced; `conflict`, the credential is linked to another account; `rejected`; `expired`, the request ended first; `unavailable`, the realm takes no wallet credentials now. */
  outcome:
    | 'signed_in'
    | 'linked'
    | 'rebound'
    | 'conflict'
    | 'rejected'
    | 'expired'
    | 'unavailable';
}

/** An answer to `urn:qauth:ia:wallet_result:v1-rc.0`. */
export interface WalletResultAnswer {
  /** The step this request answers. */
  type: 'urn:qauth:ia:wallet_result:v1-rc.0';
  csrf: Csrf;
}

export type WalletResultPersonalData = Record<string, never>;

/** Every operation: its method, path, path parameters, JSON request body and response bodies by status. */
export interface Operations {
  'interactions.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: Interaction;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.personal.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}/personal';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: PersonalData;
      403: Problem;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.recoveryCodes.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}/recovery-codes';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: string;
      403: Problem;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.qrCode.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}/qr-code';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: string;
      403: Problem;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.totpKey.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}/totp-key';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: string;
      403: Problem;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.deviceDetails.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}/device-details';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: string;
      403: Problem;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.walletStatus.get': {
    method: 'GET';
    path: '/interaction/v1-rc.0/{interactionId}/wallet-status';
    pathParams: { interactionId: InteractionId };
    requestBody: never;
    responses: {
      200: WalletStatus;
      403: Problem;
      410: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.answer': {
    method: 'POST';
    path: '/interaction/v1-rc.0/{interactionId}/answer';
    pathParams: { interactionId: InteractionId };
    requestBody: AnswerRequest;
    responses: {
      200: AnswerResult;
      303: undefined;
      400: Problem;
      403: Problem;
      410: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.cancel': {
    method: 'POST';
    path: '/interaction/v1-rc.0/{interactionId}/cancel';
    pathParams: { interactionId: InteractionId };
    requestBody: CancelRequest;
    responses: {
      200: RedirectResult;
      303: undefined;
      400: Problem;
      403: Problem;
      410: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'interactions.locale.set': {
    method: 'POST';
    path: '/interaction/v1-rc.0/{interactionId}/locale';
    pathParams: { interactionId: InteractionId };
    requestBody: LocaleRequest;
    responses: {
      200: NextStepResult;
      303: undefined;
      400: Problem;
      403: Problem;
      410: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
}

/** What each operation needs, from the document's `x-qauth-flow-cookie` and `x-qauth-csrf`. */
export const OPERATIONS = {
  'interactions.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: false,
    csrf: false,
    statuses: [200, 410, 421, 429, 500, 503],
  },
  'interactions.personal.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}/personal',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: false,
    statuses: [200, 403, 410, 421, 429, 500, 503],
  },
  'interactions.recoveryCodes.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}/recovery-codes',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: false,
    statuses: [200, 403, 410, 421, 429, 500, 503],
  },
  'interactions.qrCode.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}/qr-code',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: false,
    statuses: [200, 403, 410, 421, 429, 500, 503],
  },
  'interactions.totpKey.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}/totp-key',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: false,
    statuses: [200, 403, 410, 421, 429, 500, 503],
  },
  'interactions.deviceDetails.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}/device-details',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: false,
    statuses: [200, 403, 410, 421, 429, 500, 503],
  },
  'interactions.walletStatus.get': {
    method: 'GET',
    path: '/interaction/v1-rc.0/{interactionId}/wallet-status',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: false,
    statuses: [200, 403, 410, 421, 429, 500, 503],
  },
  'interactions.answer': {
    method: 'POST',
    path: '/interaction/v1-rc.0/{interactionId}/answer',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: true,
    statuses: [200, 303, 400, 403, 410, 413, 415, 421, 429, 500, 503],
  },
  'interactions.cancel': {
    method: 'POST',
    path: '/interaction/v1-rc.0/{interactionId}/cancel',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: true,
    statuses: [200, 303, 400, 403, 410, 413, 415, 421, 429, 500, 503],
  },
  'interactions.locale.set': {
    method: 'POST',
    path: '/interaction/v1-rc.0/{interactionId}/locale',
    pathPatterns: { interactionId: '^[A-Za-z0-9_-]{43}$' },
    flowCookie: true,
    csrf: true,
    statuses: [200, 303, 400, 403, 410, 413, 415, 421, 429, 500, 503],
  },
} as const;

/**
 * A client of the Interaction API. In a browser, leave `baseUrl` out: the API
 * is same-origin, and the flow cookie travels with the request. On the ceremony
 * app's server, set it to the auth server's address; that side holds no flow
 * cookie, so it can only read the current step.
 */
export function createInteractionClient(
  options: InteractionClientOptions = {}
) {
  return {
    /** Read the current step: `interactions.get`. */
    interactionsGet: (
      pathParams: Operations['interactions.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.get']>(
        options,
        OPERATIONS['interactions.get'],
        pathParams,
        undefined,
        init
      ),
    /** Read the personal data of the current step: `interactions.personal.get`. */
    interactionsPersonalGet: (
      pathParams: Operations['interactions.personal.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.personal.get']>(
        options,
        OPERATIONS['interactions.personal.get'],
        pathParams,
        undefined,
        init
      ),
    /** Download a new set of recovery codes: `interactions.recoveryCodes.get`. */
    interactionsRecoveryCodesGet: (
      pathParams: Operations['interactions.recoveryCodes.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.recoveryCodes.get']>(
        options,
        OPERATIONS['interactions.recoveryCodes.get'],
        pathParams,
        undefined,
        init
      ),
    /** Draw the current step’s QR code: `interactions.qrCode.get`. */
    interactionsQrCodeGet: (
      pathParams: Operations['interactions.qrCode.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.qrCode.get']>(
        options,
        OPERATIONS['interactions.qrCode.get'],
        pathParams,
        undefined,
        init
      ),
    /** Read the TOTP set-up’s key as text: `interactions.totpKey.get`. */
    interactionsTotpKeyGet: (
      pathParams: Operations['interactions.totpKey.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.totpKey.get']>(
        options,
        OPERATIONS['interactions.totpKey.get'],
        pathParams,
        undefined,
        init
      ),
    /** Read where a device’s request came from as text: `interactions.deviceDetails.get`. */
    interactionsDeviceDetailsGet: (
      pathParams: Operations['interactions.deviceDetails.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.deviceDetails.get']>(
        options,
        OPERATIONS['interactions.deviceDetails.get'],
        pathParams,
        undefined,
        init
      ),
    /** Read how a wallet’s presentation stands: `interactions.walletStatus.get`. */
    interactionsWalletStatusGet: (
      pathParams: Operations['interactions.walletStatus.get']['pathParams'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.walletStatus.get']>(
        options,
        OPERATIONS['interactions.walletStatus.get'],
        pathParams,
        undefined,
        init
      ),
    /** Answer the current step: `interactions.answer`. */
    interactionsAnswer: (
      pathParams: Operations['interactions.answer']['pathParams'],
      body: Operations['interactions.answer']['requestBody'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.answer']>(
        options,
        OPERATIONS['interactions.answer'],
        pathParams,
        body,
        init
      ),
    /** Cancel the interaction: `interactions.cancel`. */
    interactionsCancel: (
      pathParams: Operations['interactions.cancel']['pathParams'],
      body: Operations['interactions.cancel']['requestBody'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.cancel']>(
        options,
        OPERATIONS['interactions.cancel'],
        pathParams,
        body,
        init
      ),
    /** Choose the language of the interaction’s pages: `interactions.locale.set`. */
    interactionsLocaleSet: (
      pathParams: Operations['interactions.locale.set']['pathParams'],
      body: Operations['interactions.locale.set']['requestBody'],
      init?: CallInit
    ) =>
      callOperation<Operations['interactions.locale.set']>(
        options,
        OPERATIONS['interactions.locale.set'],
        pathParams,
        body,
        init
      ),
  };
}

export type InteractionClient = ReturnType<typeof createInteractionClient>;
