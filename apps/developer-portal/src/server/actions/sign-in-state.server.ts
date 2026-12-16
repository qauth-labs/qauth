import { signInIsSetUp } from '../sign-in-routes';

/** What the sign-in page shows: whether the portal can sign anybody in. */
export interface SignInState {
  readonly setUp: boolean;
}

export async function signInStateHandler(): Promise<SignInState> {
  return { setUp: signInIsSetUp() };
}
