import { describe, expect, it, vi } from 'vitest';

import {
  clientCredentialRefusal,
  type ClientCutOff,
  NOT_VALID_BEFORE_MARGIN_MS,
  tokenClientRefusal,
} from './client-validity';

/**
 * Whether a client still accepts a credential it was issued (#1111): a client
 * suspended since refuses it, whether the suspension lasts or was lifted.
 */
describe('client validity', () => {
  const SUSPENDED_AT = 1_793_000_000_123;
  const REALM = '0190c8a4-0000-7000-8000-000000000001';

  describe('clientCredentialRefusal', () => {
    it('accepts everything from a client that was never suspended', () => {
      expect(clientCredentialRefusal({ notValidBefore: null }, 0)).toBeNull();
      expect(
        clientCredentialRefusal({ notValidBefore: null }, undefined)
      ).toBeNull();
      // A structural client shape that never read the column.
      expect(clientCredentialRefusal({}, 0)).toBeNull();
    });

    it('refuses a credential issued before the suspension, at it, or within the margin after it', () => {
      const client = { notValidBefore: SUSPENDED_AT };
      expect(clientCredentialRefusal(client, SUSPENDED_AT - 86_400_000)).toBe(
        'issued_before_client_suspension'
      );
      expect(clientCredentialRefusal(client, SUSPENDED_AT)).toBe(
        'issued_before_client_suspension'
      );
      expect(
        clientCredentialRefusal(
          client,
          SUSPENDED_AT + NOT_VALID_BEFORE_MARGIN_MS
        )
      ).toBe('issued_before_client_suspension');
    });

    it('accepts a credential issued after the margin', () => {
      const client = { notValidBefore: SUSPENDED_AT };
      expect(
        clientCredentialRefusal(
          client,
          SUSPENDED_AT + NOT_VALID_BEFORE_MARGIN_MS + 1
        )
      ).toBe(null);
      expect(
        clientCredentialRefusal(client, SUSPENDED_AT + 3_600_000)
      ).toBeNull();
    });

    it('refuses a credential with no issue time once the client has been suspended', () => {
      const client = { notValidBefore: SUSPENDED_AT };
      expect(clientCredentialRefusal(client, undefined)).toBe(
        'issued_before_client_suspension'
      );
      expect(clientCredentialRefusal(client, Number.NaN)).toBe(
        'issued_before_client_suspension'
      );
    });

    it('refuses every credential of a client suspended now, whenever it was issued', () => {
      const client = { notValidBefore: SUSPENDED_AT, suspended: true };
      expect(clientCredentialRefusal(client, SUSPENDED_AT + 60_000)).toBe(
        'client_suspended'
      );
      // Issued before the suspension: the reason that outlives the lift.
      expect(clientCredentialRefusal(client, SUSPENDED_AT - 60_000)).toBe(
        'issued_before_client_suspension'
      );
      expect(
        clientCredentialRefusal({ notValidBefore: null, suspended: false }, 0)
      ).toBeNull();
    });
  });

  describe('tokenClientRefusal', () => {
    /** A lookup that finds `rows` by `client_id`, and records each call. */
    function lookup(rows: Record<string, ClientCutOff>) {
      return {
        findByClientId: vi.fn(
          async (_realmId: string, clientId: string) => rows[clientId]
        ),
      };
    }

    const before = Math.floor((SUSPENDED_AT - 60_000) / 1000);
    const after = Math.floor((SUSPENDED_AT + 60_000) / 1000);

    it("reads the token's client in the realm and refuses a token issued before its suspension", async () => {
      const clients = lookup({ app: { notValidBefore: SUSPENDED_AT } });
      await expect(
        tokenClientRefusal(clients, REALM, { clientId: 'app', iat: before })
      ).resolves.toBe('issued_before_client_suspension');
      expect(clients.findByClientId).toHaveBeenCalledWith(REALM, 'app');
      await expect(
        tokenClientRefusal(clients, REALM, { clientId: 'app', iat: after })
      ).resolves.toBeNull();
    });

    it('takes an access token of an agent’s delegation chain as its client’s', async () => {
      const clients = lookup({ agent: { notValidBefore: SUSPENDED_AT } });
      await expect(
        tokenClientRefusal(clients, REALM, {
          clientId: 'agent',
          iat: before,
          act: { sub: 'agent' },
        })
      ).resolves.toBe('issued_before_client_suspension');
    });

    it('uses the client the caller holds when it is the token’s, and reads no other', async () => {
      const clients = lookup({});
      await expect(
        tokenClientRefusal(
          clients,
          REALM,
          { clientId: 'app', iat: before },
          { clientId: 'app', notValidBefore: SUSPENDED_AT }
        )
      ).resolves.toBe('issued_before_client_suspension');
      expect(clients.findByClientId).not.toHaveBeenCalled();

      // Another client's token is read in the realm.
      await expect(
        tokenClientRefusal(
          clients,
          REALM,
          { clientId: 'other', iat: before },
          { clientId: 'app', notValidBefore: SUSPENDED_AT }
        )
      ).resolves.toBe('client_unknown');
      expect(clients.findByClientId).toHaveBeenCalledWith(REALM, 'other');
    });

    it('leaves an admin’s act-chain token to the act-chain check, which reads the admin’s realm', async () => {
      const clients = lookup({ console: { notValidBefore: SUSPENDED_AT } });
      await expect(
        tokenClientRefusal(clients, REALM, {
          clientId: 'console',
          iat: before,
          act: {
            sub: 'admin',
            iss: 'https://operator.example',
            client_id: 'console',
          },
        })
      ).resolves.toBeNull();
      expect(clients.findByClientId).not.toHaveBeenCalled();
    });

    it('checks a token with an admin in its chain that was issued to another client as that client’s', async () => {
      const clients = lookup({ app: { notValidBefore: SUSPENDED_AT } });
      await expect(
        tokenClientRefusal(clients, REALM, {
          clientId: 'app',
          iat: before,
          act: {
            sub: 'admin',
            iss: 'https://operator.example',
            client_id: 'console',
          },
        })
      ).resolves.toBe('issued_before_client_suspension');
      await expect(
        tokenClientRefusal(clients, REALM, {
          clientId: 'app',
          iat: before,
          act: {
            sub: 'agent',
            act: { sub: 'admin', iss: 'https://operator.example' },
          },
        })
      ).resolves.toBe('issued_before_client_suspension');
      expect(clients.findByClientId).toHaveBeenCalledWith(REALM, 'app');
    });

    it('refuses a token of a client suspended now, issued after the suspension', async () => {
      const clients = lookup({
        app: { notValidBefore: SUSPENDED_AT, suspended: true },
      });
      await expect(
        tokenClientRefusal(clients, REALM, { clientId: 'app', iat: after })
      ).resolves.toBe('client_suspended');
    });

    it('refuses a token of a client the realm no longer holds', async () => {
      const clients = lookup({});
      for (const iat of [before, after, undefined]) {
        await expect(
          tokenClientRefusal(clients, REALM, { clientId: 'deleted', iat })
        ).resolves.toBe('client_unknown');
      }
    });

    it('refuses a token older than the row of its client, which was deleted and stored again', async () => {
      const issued = before * 1000;
      const at = (createdAt: number) => ({
        clientId: 'app',
        notValidBefore: null,
        createdAt,
      });
      const claims = { clientId: 'app', iat: before };
      const refusal = (createdAt: number) =>
        tokenClientRefusal(lookup({}), REALM, claims, at(createdAt));
      await expect(refusal(issued + 60_000)).resolves.toBe('client_unknown');
      // The same second, and clocks a few seconds apart.
      await expect(refusal(issued + 5_000)).resolves.toBeNull();
      await expect(refusal(issued - 60_000)).resolves.toBeNull();
    });

    it('refuses nothing for a token with no client_id', async () => {
      const clients = lookup({});
      await expect(
        tokenClientRefusal(clients, REALM, { iat: before })
      ).resolves.toBeNull();
      await expect(
        tokenClientRefusal(clients, REALM, { clientId: '', iat: before })
      ).resolves.toBeNull();
    });

    it('refuses a token with no iat once its client has been suspended', async () => {
      const clients = lookup({ app: { notValidBefore: SUSPENDED_AT } });
      await expect(
        tokenClientRefusal(clients, REALM, { clientId: 'app' })
      ).resolves.toBe('issued_before_client_suspension');
    });
  });
});
