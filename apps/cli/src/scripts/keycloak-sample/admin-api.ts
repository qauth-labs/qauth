import {
  CLIENT_SCOPE,
  CLIENT_SCOPE_OF,
  DEFAULT_ROLE,
  EVERYBODY,
  HASHING,
  PASSWORD_POLICY,
  passwordOf,
  PEOPLE,
  REALM,
  REALM_REPRESENTATION,
} from './realm';

/** Who signs in to the admin API: the admin Keycloak makes at its first start. */
export interface Admin {
  readonly username: string;
  readonly password: string;
}

type Call = (method: string, path: string, body?: unknown) => Promise<Response>;

/** The admin API of the Keycloak at `url`. A call that fails ends the run. */
function adminApi(url: string, admin: Admin): Call {
  const send = async (target: string, init: RequestInit): Promise<Response> => {
    const response = await fetch(target, init);
    if (!response.ok) {
      const [method, body] = [init.method ?? 'GET', await response.text()];
      throw new Error(
        `${method} ${target} answered ${response.status}: ${body}`
      );
    }
    return response;
  };
  return async (method, path, body) => {
    // A token lives for a minute, so each call takes one of its own.
    const token = await send(
      `${url}/realms/master/protocol/openid-connect/token`,
      {
        method: 'POST',
        body: new URLSearchParams({
          grant_type: 'password',
          client_id: 'admin-cli',
          ...admin,
        }),
      }
    );
    const { access_token } = (await token.json()) as { access_token: string };
    return send(`${url}/admin/realms${path}`, {
      method,
      headers: {
        authorization: `Bearer ${access_token}`,
        'content-type': 'application/json',
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  };
}

/** Make the sample realm in the Keycloak at `url`, which must not have it. */
export async function buildSampleRealm(
  url: string,
  admin: Admin
): Promise<void> {
  const call = adminApi(url, admin);
  await call('POST', '', REALM_REPRESENTATION);

  const role = await (
    await call('GET', `/${REALM}/roles/${DEFAULT_ROLE}`)
  ).json();
  await call('POST', `/${REALM}/roles/${EVERYBODY}/composites`, [role]);

  const made = await call('POST', `/${REALM}/client-scopes`, CLIENT_SCOPE);
  const scopeId = made.headers.get('location')?.split('/').at(-1);
  if (scopeId === undefined)
    throw new Error('Keycloak named no id for the client scope');
  for (const client of CLIENT_SCOPE_OF) {
    await call(
      'PUT',
      `/${REALM}/clients/${client}/optional-client-scopes/${scopeId}`
    );
  }

  for (const [hashing, passwordPolicy] of Object.entries(HASHING)) {
    await call('PUT', `/${REALM}`, { passwordPolicy });
    for (const { id, username } of PEOPLE.filter(
      (person) => person.hashing === hashing
    )) {
      await call('PUT', `/${REALM}/users/${id}/reset-password`, {
        type: 'password',
        value: passwordOf(username),
        temporary: false,
      });
    }
  }
  await call('PUT', `/${REALM}`, { passwordPolicy: PASSWORD_POLICY });
}
