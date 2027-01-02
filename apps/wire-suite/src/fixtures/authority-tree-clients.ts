/**
 * The clients of `seed/authority-tree.json` and what they are registered for, as
 * the tests name it. `scripts/authority-tree-server/server.sh` seeds them, each
 * with a key made for the run, into the server with the Authority Tree on.
 */

/** A client of the manifest. Each authenticates with a client assertion. */
export interface TreeClient {
  readonly id: string;
  /** The redirect URI the manifest registers. Nothing listens on it. */
  readonly redirectUri: string;
  /** The scopes a person is asked for, unless a test asks for others. */
  readonly scope: string;
}

/** The resource `notes-api` serves, and one that nobody in the manifest does. */
export const NOTES = 'https://api.example.com/notes';
export const TASKS = 'https://api.example.com/tasks';

/** The places the `git` rights of `lead` and `reviewer` name. */
export const WIDGETS = 'https://git.example.com/acme/widgets';
export const GEARS = 'https://git.example.com/acme/gears';

/**
 * An agent type that may start `reviewer` and its own type. It is registered for the
 * account API and its two scopes too, which its tokens have only when a test asks.
 */
export const LEAD: TreeClient = {
  id: 'lead',
  redirectUri: 'http://127.0.0.1:9/wire-suite/lead-callback',
  scope: 'openid read:notes write:notes agent:readonly agent:admin',
};

/**
 * An agent type that may start none, and is registered for no `write:notes` and
 * no action `write`. It is registered for `agent:admin`, above its mode
 * (`max_agent_mode: readonly`), so that the mode alone refuses it.
 */
export const REVIEWER: TreeClient = {
  id: 'reviewer',
  redirectUri: 'http://127.0.0.1:9/wire-suite/reviewer-callback',
  scope: 'openid read:notes agent:readonly',
};

/** An agent type with an empty list, in whose tokens' `aud` its own name is. `lead` may not start it. */
export const SOLO: TreeClient = {
  id: 'solo',
  redirectUri: 'http://127.0.0.1:9/wire-suite/solo-callback',
  scope: 'openid read:notes',
};

/** No agent: the resource server of {@link NOTES}, and the client the account is signed up through. */
export const NOTES_API: TreeClient = {
  id: 'notes-api',
  redirectUri: 'http://127.0.0.1:9/wire-suite/notes-callback',
  scope: 'openid',
};

/**
 * No agent: an ordinary app, whose tokens are bearer tokens. They name `lead` in
 * their audience, so `lead` may exchange one, which starts a tree. A person calls the
 * account API with one it gets for that API.
 */
export const NOTES_APP: TreeClient = {
  id: 'notes-app',
  redirectUri: 'http://127.0.0.1:9/wire-suite/notes-app-callback',
  scope: 'openid read:notes',
};
