import { emailSchema } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import { accessTokenClaimsSchema } from './access-token-claims';

describe('the email claim of an access token (#1848)', () => {
  it('is checked with the shared rule itself, never a rule of its own', () => {
    // The auth server asks the same schema before it puts an address into a
    // token. A copy here could refuse the server's own token once one changed.
    expect(accessTokenClaimsSchema.shape.email.unwrap()).toBe(emailSchema);
  });
});
