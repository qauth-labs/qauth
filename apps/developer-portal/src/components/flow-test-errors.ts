/**
 * What the flow test console (#715) says of each way a run can stop: the
 * console's own refusals before a run starts, the checks of the realm's
 * answer (`state`, RFC 6749 §10.12; `iss`, RFC 9207 §2.4), and the OAuth
 * errors of the authorization endpoint (rfc6749@rfc6749 §4.1.2.1) and the
 * token endpoint (rfc6749@rfc6749 §5.2). Each has a sentence that says what
 * happened and a hint that says how to fix it.
 *
 * Shared by the portal's server and its page: no server code, no secret.
 */

/** Where a run stopped. */
export type FlowTestStage = 'console' | 'authorization' | 'callback' | 'token';

/** One way a run stopped, as the page shows it. */
export interface FlowTestFailure {
  readonly stage: FlowTestStage;
  /**
   * The OAuth error code the realm answered (`access_denied`,
   * `invalid_grant`, …), or the console's own (`environment_refused`,
   * `state_mismatch`, …).
   */
  readonly error: string;
  /** The realm's `error_description`, when it sent one: its words, shown as text. */
  readonly description?: string;
}

/** What the page shows for a failure. */
export interface FlowTestExplanation {
  /** What happened, in one sentence. */
  readonly title: string;
  /** How to fix it. */
  readonly hint: string;
}

/** The console's own failure codes, which no realm sends. */
export const CONSOLE_FAILURES = [
  'client_not_found',
  'environment_refused',
  'redirect_uri_missing',
  'grant_missing',
  'client_disabled',
  'client_authentication_unsupported',
  'scope_not_registered',
  'realm_mismatch',
  'state_mismatch',
  'iss_mismatch',
  'iss_missing',
  'code_missing',
  'no_run',
  'run_expired',
  'secret_required',
  'token_unreachable',
  'token_unreadable',
  'realm_unavailable',
] as const;

export type ConsoleFailure = (typeof CONSOLE_FAILURES)[number];

const CONSOLE: Readonly<Record<ConsoleFailure, FlowTestExplanation>> = {
  client_not_found: {
    title: 'You have no client with this ID in this realm.',
    hint: 'Pick one of your clients from the list. A client of another developer is not shown.',
  },
  environment_refused: {
    title:
      'This client runs as production in a live realm, and the console does not run production clients there.',
    hint: 'A live realm’s production tokens are accepted by its resource servers, so the console will not mint them. Register the client in the realm’s paired sandbox and test it there, or test a development or staging client.',
  },
  redirect_uri_missing: {
    title: 'The client does not list the console’s redirect URI.',
    hint: 'Add the redirect URI shown above to the client’s redirect URIs on its page, then start the run again. The realm sends the code only to a URI the client lists.',
  },
  grant_missing: {
    title: 'The client does not take the authorization code grant.',
    hint: 'Give the client the authorization_code grant type and the code response type on its page.',
  },
  client_disabled: {
    title: 'The client is turned off or suspended, so the realm issues it no token.',
    hint: 'Turn the client on from its page. A suspended client is turned back on by the realm’s administrators.',
  },
  client_authentication_unsupported: {
    title: 'The console cannot authenticate as this client.',
    hint: 'The console runs a public client, or a confidential one with a client secret you paste for the run. A private_key_jwt client signs its own assertion: test it with your own code.',
  },
  scope_not_registered: {
    title: 'A scope you picked is not one of the client’s scopes.',
    hint: 'Pick scopes from the client’s list, or add the scope to the client first.',
  },
  realm_mismatch: {
    title: 'The realm the portal signs you in to is not the realm its developer API serves.',
    hint: 'An operator sets PORTAL_ISSUER and AUTH_SERVER_URL to the same realm. Until then the console runs nothing.',
  },
  state_mismatch: {
    title:
      'The answer’s state is not the one this run sent, so it answers another request or was forged. The run stopped, and its code was not used.',
    hint: 'Start a new run and finish it in the same browser. A client checks state on every answer (RFC 6749 §10.12): a mismatch is how it notices a forged answer.',
  },
  iss_mismatch: {
    title:
      'The answer names another issuer than the realm the request went to. The run stopped, and its code was not used.',
    hint: 'A client compares iss with the issuer it sent the request to (RFC 9207). Another issuer means the answer came from another authorization server, as in a mix-up attack. Start a new run.',
  },
  iss_missing: {
    title:
      'The realm says it names itself in every answer, and this answer has no iss. The run stopped, and its code was not used.',
    hint: 'A client rejects an answer without iss from an authorization server that sends it (RFC 9207). Start a new run.',
  },
  code_missing: {
    title: 'The realm’s answer holds neither a code nor an error.',
    hint: 'Start a new run. If it happens again, the realm’s administrators can look at its logs.',
  },
  no_run: {
    title:
      'An answer came back, but no run was waiting for it: the run ended, expired or belongs to another session.',
    hint: 'Start a new run. A run waits ten minutes for the realm’s answer.',
  },
  run_expired: {
    title: 'The run waited longer than ten minutes and expired.',
    hint: 'Start a new run.',
  },
  secret_required: {
    title: 'This client authenticates with a client secret, and none was given.',
    hint: 'Paste the client secret for this run. It is used once for the code exchange and not kept.',
  },
  token_unreachable: {
    title: 'The console could not reach the realm’s token endpoint.',
    hint: 'Try again in a moment. The code was sent once and is now used: start a new run.',
  },
  token_unreadable: {
    title: 'The realm’s token endpoint answered something that is not a token response.',
    hint: 'Start a new run. If it happens again, the realm’s administrators can look at its logs.',
  },
  realm_unavailable: {
    title: 'The realm could not be asked about the client or its own settings.',
    hint: 'Try again in a moment.',
  },
};

/** OAuth errors of the authorization endpoint. */
const AUTHORIZATION: Readonly<Record<string, FlowTestExplanation>> = {
  access_denied: {
    title: 'The person signing in, or the realm, denied the request.',
    hint: 'Start again and approve the consent screen. A realm may also deny a client its policy does not let in.',
  },
  invalid_request: {
    title: 'The realm refused the authorization request as malformed.',
    hint: 'The realm’s description says which parameter. Check the client’s settings, then start again.',
  },
  unauthorized_client: {
    title: 'The client may not use the authorization code grant.',
    hint: 'Give the client the authorization_code grant type on its page.',
  },
  unsupported_response_type: {
    title: 'The client may not ask for the code response type.',
    hint: 'Give the client the code response type on its page.',
  },
  invalid_scope: {
    title: 'The realm refused a scope the run asked for.',
    hint: 'Pick only scopes the client holds and the realm offers it.',
  },
  invalid_target: {
    title: 'The realm refused the resource the run asked a token for.',
    hint: 'Check the client’s audience and the realm’s resource servers.',
  },
  server_error: {
    title: 'The realm failed while it answered the request.',
    hint: 'Start again. If it happens again, the realm’s administrators can look at its logs.',
  },
  temporarily_unavailable: {
    title: 'The realm cannot answer requests right now.',
    hint: 'Start again in a moment.',
  },
  login_required: {
    title: 'The realm needs someone to sign in, and the request asked it to show no page.',
    hint: 'Start again: the console does not send prompt=none, so the realm shows its sign-in page.',
  },
  consent_required: {
    title: 'The realm needs consent, and could not ask for it.',
    hint: 'Start again and approve the consent screen.',
  },
  interaction_required: {
    title: 'The realm needs the person signing in to do something it could not ask for.',
    hint: 'Start again and finish every step the realm shows.',
  },
  account_selection_required: {
    title: 'The realm needs the person to pick an account.',
    hint: 'Start again and pick the account to sign in with.',
  },
};

/** OAuth errors of the token endpoint. */
const TOKEN: Readonly<Record<string, FlowTestExplanation>> = {
  invalid_client: {
    title: 'The realm did not authenticate the client.',
    hint: 'Check the client secret you pasted: copy it again from where you kept it, or add a new secret on the client’s page. The code is used: start a new run.',
  },
  invalid_grant: {
    title: 'The realm refused the code.',
    hint: 'A code is used once, expires within a minute or so, and must come with the code verifier and redirect URI of its request. Start a new run and exchange the code soon after it arrives.',
  },
  unauthorized_client: {
    title: 'The client may not use the authorization code grant.',
    hint: 'Give the client the authorization_code grant type on its page.',
  },
  unsupported_grant_type: {
    title: 'The realm does not take the authorization code grant.',
    hint: 'Ask the realm’s administrators which grants it offers.',
  },
  invalid_request: {
    title: 'The realm refused the token request as malformed.',
    hint: 'The realm’s description says why. Start a new run.',
  },
  invalid_scope: {
    title: 'The realm refused a scope of the token request.',
    hint: 'Pick only scopes the client holds and the realm offers it.',
  },
  invalid_target: {
    title: 'The realm refused the resource the token was asked for.',
    hint: 'Check the client’s audience and the realm’s resource servers.',
  },
  invalid_dpop_proof: {
    title: 'The realm wants a DPoP proof for this client’s tokens.',
    hint: 'The console asks for Bearer tokens only. Test a client that requires DPoP with your own code.',
  },
  use_dpop_nonce: {
    title: 'The realm wants a DPoP proof for this client’s tokens.',
    hint: 'The console asks for Bearer tokens only. Test a client that requires DPoP with your own code.',
  },
  server_error: {
    title: 'The realm failed while it answered the token request.',
    hint: 'Start a new run. If it happens again, the realm’s administrators can look at its logs.',
  },
  temporarily_unavailable: {
    title: 'The realm cannot answer token requests right now.',
    hint: 'Start a new run in a moment.',
  },
};

/** Whether `error` is one of the console's own failure codes. */
export function isConsoleFailure(error: string): error is ConsoleFailure {
  return (CONSOLE_FAILURES as readonly string[]).includes(error);
}

/**
 * What the page says of `failure`: the console's own sentence and hint for
 * its codes, the OAuth error's for the stage it came from, and for an error
 * this list does not know, a sentence that names it.
 */
export function explainFailure(
  failure: Pick<FlowTestFailure, 'stage' | 'error'>
): FlowTestExplanation {
  if (failure.stage === 'console' || failure.stage === 'callback') {
    if (isConsoleFailure(failure.error)) return CONSOLE[failure.error];
  }
  const known =
    failure.stage === 'token'
      ? (TOKEN[failure.error] ??
        (isConsoleFailure(failure.error) ? CONSOLE[failure.error] : undefined))
      : AUTHORIZATION[failure.error];
  if (known !== undefined) return known;
  return {
    title: `The realm answered with the error ${failure.error}.`,
    hint: 'The realm’s description, when it sent one, says why. Start a new run once it is fixed.',
  };
}
