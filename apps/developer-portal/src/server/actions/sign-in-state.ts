import { createServerFn } from '@tanstack/react-start';

import { type SignInState, signInStateHandler } from './sign-in-state.server';

export type { SignInState };

export const signInStateFn = createServerFn({ method: 'GET' }).handler(
  signInStateHandler
);
