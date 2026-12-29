/**
 * What `two-hosts.mjs` starts each app with, and how it reads the answers
 * (#1513). Pure: no process, network or file.
 */

/**
 * The browser apps of a release, each with the settings one copy is given.
 * Every name here is one the app's own settings module reads.
 *
 * @type {Record<string, { signsIn: boolean, environment: (copy: Record<string, string>) => Record<string, string> }>}
 */
export const APPS = {
  'ceremony-app': {
    signsIn: false,
    environment: ({ interactionApi }) => ({
      INTERACTION_API_URL: interactionApi,
    }),
  },
  'account-console': {
    signsIn: true,
    environment: ({ issuer, clientId, keyFile, url, secret }) => ({
      ACCOUNT_CONSOLE_ISSUER: issuer,
      ACCOUNT_CONSOLE_CLIENT_ID: clientId,
      ACCOUNT_CONSOLE_CLIENT_KEY_FILE: keyFile,
      ACCOUNT_CONSOLE_URL: url,
      ACCOUNT_CONSOLE_SESSION_SECRET: secret,
    }),
  },
  'admin-console': {
    signsIn: true,
    environment: ({ issuer, clientId, keyFile, url, secret, realmId }) => ({
      ADMIN_CONSOLE_ISSUER: issuer,
      ADMIN_CONSOLE_REALM_ID: realmId,
      ADMIN_CONSOLE_ADMIN_API_URL: issuer,
      ADMIN_CONSOLE_CLIENT_ID: clientId,
      ADMIN_CONSOLE_CLIENT_KEY_FILE: keyFile,
      ADMIN_CONSOLE_URL: url,
      ADMIN_CONSOLE_SESSION_SECRET: secret,
    }),
  },
  'developer-portal': {
    signsIn: true,
    environment: ({ issuer, clientId, keyFile, url }) => ({
      AUTH_SERVER_URL: issuer,
      PORTAL_ISSUER: issuer,
      PORTAL_CLIENT_ID: clientId,
      PORTAL_CLIENT_KEY_FILE: keyFile,
      PORTAL_URL: url,
    }),
  },
};

/** @typedef {{ status: number, location: string | null, body: string }} Answer */

/**
 * What is wrong with the answers to `GET /auth/login`, one per copy; empty
 * when each copy sends the browser to its own realm, as its own client, and
 * back to its own URL.
 *
 * @param {readonly { issuer: string, clientId: string, url: string }[]} copies
 * @param {readonly Answer[]} answers
 * @returns {string[]}
 */
export function signInProblems(copies, answers) {
  return copies.flatMap((copy, index) => {
    const { status, location } = answers[index];
    if (
      status < 300 ||
      status > 399 ||
      location === null ||
      !URL.canParse(location)
    ) {
      return [
        `${copy.url}/auth/login answered ${status}, not a redirect to its realm`,
      ];
    }
    const target = new URL(location);
    const expected = {
      'the authorization endpoint': [
        target.origin + target.pathname,
        `${copy.issuer}/oauth/authorize`,
      ],
      client_id: [target.searchParams.get('client_id'), copy.clientId],
      redirect_uri: [
        target.searchParams.get('redirect_uri'),
        `${copy.url}/auth/callback`,
      ],
    };
    return Object.entries(expected)
      .filter(([, [actual, wanted]]) => actual !== wanted)
      .map(
        ([name, [actual, wanted]]) =>
          `${copy.url}: ${name} is ${actual}, not ${wanted}`
      );
  });
}

/**
 * What is wrong with the sign-in pages, one per copy; empty when each shows
 * its own realm's name and nothing of the other copy's realm.
 *
 * @param {readonly { origin: string, name: string, url: string }[]} copies
 * @param {readonly Answer[]} answers
 * @returns {string[]}
 */
export function ceremonyProblems(copies, answers) {
  return copies.flatMap((copy, index) => {
    const { status, body } = answers[index];
    if (status !== 200)
      return [`${copy.url}: the sign-in page answered ${status}`];
    const problems = [];
    if (!body.includes(copy.name)) {
      problems.push(
        `${copy.url}: the sign-in page does not show its realm, ${copy.name}`
      );
    }
    for (const other of copies) {
      if (other === copy) continue;
      for (const value of [other.name, other.origin]) {
        if (body.includes(value)) {
          problems.push(
            `${copy.url}: the sign-in page names the other realm (${value})`
          );
        }
      }
    }
    return problems;
  });
}
