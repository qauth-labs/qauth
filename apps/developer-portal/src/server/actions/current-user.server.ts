import { authServerClient, type UserInfoData } from '../auth-server-client';
import { readAccessToken } from './session.server';

export type CurrentUserResult = { user: UserInfoData } | null;

/**
 * The signed-in developer, or `null`: the userinfo of the session's access
 * token, which `readAccessToken` refreshes on the server when it is due. A
 * session whose refresh token the realm refused has ended, and reads as none.
 */
export async function currentUserHandler(): Promise<CurrentUserResult> {
  const token = await readAccessToken();
  if (!token) return null;

  const result = await authServerClient.userinfo(token);
  if (!result.ok) return null;

  return { user: result.data };
}
