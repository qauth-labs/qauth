import type { ClientDisplay } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import { page } from 'vitest/browser';

import { ClientBlock } from './client-block';

/** The block that names the client, as the consent page's server renders it, read in a browser. */

const TITLE = 'New app';
const WITH_ADDRESS =
  'This service first saw it a short while ago. Check the address above before you allow it.';
const WITHOUT_ADDRESS =
  'This service first saw it a short while ago. Continue only if you know this app.';

/** A client known by the URL of its metadata document. */
const KNOWN_BY_URL: ClientDisplay = {
  kind: 'cimd',
  verifiedDomain: {
    host: 'app.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  clientIdUrl: 'https://app.example.com/oauth/client.json',
  redirect: { target: 'host', host: 'app.example.com' },
  declaredName: 'Example Notes',
  newClient: true,
};

/** A client that registered itself. */
const SELF_REGISTERED: ClientDisplay = {
  kind: 'unverified',
  redirect: { target: 'host', host: 'notes-helper.example.net' },
  declaredName: 'Notes Helper',
  newClient: true,
};

/** An app on a device: its request sends the browser nowhere. */
const ON_A_DEVICE: ClientDisplay = {
  kind: 'unverified',
  declaredName: 'Example CLI',
  newClient: true,
};

function show(client: ClientDisplay): void {
  document.body.innerHTML = renderToString(
    <I18nProvider locale="en">
      <ClientBlock client={client} />
    </I18nProvider>
  );
}

const notice = () => page.getByRole('note').filter({ hasText: TITLE });

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the notice on a new app (#1870)', () => {
  it.each([
    ['one known by its URL', KNOWN_BY_URL, WITH_ADDRESS, 'app.example.com'],
    [
      'one that registered itself',
      SELF_REGISTERED,
      WITH_ADDRESS,
      'notes-helper.example.net',
    ],
  ])(
    'says of %s when the service first saw it, under the address to check',
    async (_kind, client, words, address) => {
      show(client);
      await expect.element(notice()).toBeVisible();
      await expect.element(notice()).toHaveTextContent(`${TITLE}${words}`);
      await expect.element(notice()).not.toHaveTextContent('registered');

      const before = document.createRange();
      before.setStart(document.body, 0);
      before.setEndBefore(notice().element());
      expect(before.toString()).toContain(address);
    }
  );

  it('names no address for an app on a device', async () => {
    show(ON_A_DEVICE);
    await expect
      .element(notice())
      .toHaveTextContent(`${TITLE}${WITHOUT_ADDRESS}`);
  });

  it.each([
    ['known by its URL', KNOWN_BY_URL],
    ['that registered itself', SELF_REGISTERED],
  ])('is not shown for an app %s that is not new', (_kind, client) => {
    show({ ...client, newClient: false });
    expect(notice().query()).toBeNull();
  });
});
