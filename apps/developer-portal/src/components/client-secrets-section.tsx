import { Card, CardContent, CardHeader, CardTitle } from '@qauth-labs/ui';
import {
  type ClientAccessOutcome,
  ClientSecretsPanel,
  type ClientSecretsState,
} from '@qauth-labs/ui/client-access';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useEffect, useState } from 'react';

import {
  addClientSecretFn,
  listClientSecretsFn,
  retireClientSecretFn,
} from '../server/actions/client-secrets';
import type { OAuthClient, Result } from '../server/auth-server-client';
import { clientErrorMessage } from './client-error';

interface ClientSecretsSectionProps {
  /** The confidential client whose secrets are managed. */
  client: OAuthClient;
  /** Called when the session has expired so the page can redirect to login. */
  onUnauthenticated: () => void;
}

type ApiError = Parameters<typeof clientErrorMessage>[0];

function formatTimestamp(value: number | string): string {
  return new Date(value).toLocaleString();
}

/**
 * A confidential client's secrets (#606): the shared panel of `@qauth-labs/ui/client-access`,
 * which the admin console shows too (#701), on the developer API's calls. A 409 of an add names
 * the two-secret limit, and one of a retire the client's only secret.
 */
export function ClientSecretsSection({
  client,
  onUnauthenticated,
}: ClientSecretsSectionProps) {
  const { t } = useTranslator();
  const [state, setState] = useState<ClientSecretsState>({ status: 'loading' });

  /** A refused call as the panel takes it: a lapsed sign-in leaves the page, anything else is a message. */
  function refused(
    error: ApiError,
    conflict: string
  ): ClientAccessOutcome<never> {
    if (error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return { ok: false };
    }
    return {
      ok: false,
      message: error.code === 'CONFLICT' ? conflict : clientErrorMessage(error),
    };
  }

  async function refresh() {
    const result = await listClientSecretsFn({ data: { clientId: client.id } });
    if (result.ok) {
      setState({ status: 'ready', secrets: result.data.secrets });
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return;
    }
    setState({ status: 'error', message: clientErrorMessage(result.error) });
  }

  // Reload whenever the client changes. `refresh` closes over `client.id`.
  useEffect(() => {
    void refresh();
  }, [client.id]);

  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle>Credentials</CardTitle>
      </CardHeader>
      <CardContent>
        <ClientSecretsPanel
          clientId={client.clientId}
          state={state}
          formatTime={formatTimestamp}
          onChanged={() => void refresh()}
          add={async (label) => {
            const result = await addClientSecretFn({
              data: {
                clientId: client.id,
                ...(label === undefined ? {} : { label }),
              },
            });
            if (result.ok)
              return {
                ok: true,
                value: { clientSecret: result.data.clientSecret },
              };
            return refused(result.error, t('ui.client-secrets.error.full'));
          }}
          retire={async (secret) => {
            const result: Result<unknown> = await retireClientSecretFn({
              data: { clientId: client.id, secretId: secret.id },
            });
            if (result.ok) return { ok: true, value: undefined };
            return refused(result.error, t('ui.client-secrets.error.only'));
          }}
        />
      </CardContent>
    </Card>
  );
}
