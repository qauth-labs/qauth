import { createFileRoute } from '@tanstack/react-router';

import { SectionEmpty } from '../../components/section';
import { methodHead, MethodPage } from '../../components/sign-in-methods';

/**
 * The page of one way of signing in, `/security/authenticator-app`, which the sign-in
 * and security section links to (#685): its heading, its line and the way
 * back, then the section's empty state until its own issue builds it.
 */
export const Route = createFileRoute('/_signed-in/security_/authenticator-app')({
  head: methodHead('authenticator-app'),
  component: () => (
    <MethodPage method="authenticator-app">
      <SectionEmpty />
    </MethodPage>
  ),
});
