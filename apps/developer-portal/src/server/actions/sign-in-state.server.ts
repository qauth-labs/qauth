import { signInIsSetUp, signUpIsOffered } from '../sign-in-routes';

/** What the sign-in page shows. */
export interface SignInState {
  /** Whether the portal can sign anybody in. */
  readonly setUp: boolean;
  /** Whether the realm offers sign-up now (#711). */
  readonly signUp: boolean;
}

export async function signInStateHandler(): Promise<SignInState> {
  return { setUp: signInIsSetUp(), signUp: await signUpIsOffered() };
}
