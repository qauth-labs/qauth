import type { ClientDisplay } from '@qauth-labs/shared-interaction-client';
import { Alert, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { asciiHost, hostParts, plainText } from './display';

/**
 * The client a read names nothing about: nothing about it is verified. A
 * consent read always names its client (#629); a screen that is given none
 * shows the client as unverified rather than leave the block empty.
 */
const UNKNOWN_CLIENT: ClientDisplay = { kind: 'unverified', newClient: false };

/** The notices of the block are part of the page, not news: a note, not an alert. */
const NOTE = 'note';

/**
 * Who the client is, in the order of ADR-019 Decision 6: what the server
 * verified first, and its first text (`data-client-lead`); then how it was
 * verified, or that nothing was; where the browser goes next; and only then
 * the name the client declared, marked as declared. Every value comes from
 * the read's `client` (`ClientDisplay`, #593), which the auth server builds
 * from its own records, and is shown as plain text (`display.ts`).
 *
 * - A client of a Client ID Metadata Document, or one an admin registered:
 *   its verified host in ASCII form, so a homograph shows as its `xn--`
 *   labels, with the registrable domain highlighted; a host under a
 *   shared-hosting suffix is flagged. Under the host of a metadata document
 *   the read carries the whole URL of, because the realm's allowlist does not
 *   vouch for the host, that URL, as text and never as a link (#917): on a
 *   host that serves many people's files, only its path says whose app it is.
 * - A federation client: its entity id and the trust marks the server
 *   validated. No client is of this class yet (#593).
 * - Any other client: "Unverified app", and that nothing about it is known.
 *   The host that receives the code is then the only thing the person can
 *   check; a device's request (#661) has none, and the notices then ask
 *   whether the person started it.
 *
 * A loopback redirect is "this device", with a warning. A client that is new
 * to the realm gets the "New app" notice, in words that are true of both
 * kinds: one that registered itself, and one known by its URL, which did not
 * (#1870). No logo is drawn: none comes from a URL a client supplied, and no
 * admin can upload one yet.
 *
 * Every screen that names a client draws this block: the consent, and the
 * device grant's screens that lead to it (#661).
 */
export function ClientBlock({
  client = UNKNOWN_CLIENT,
}: {
  readonly client?: ClientDisplay;
}) {
  const { t, rich } = useTranslator();
  const { redirect } = client;
  return (
    <div
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
      data-client=""
    >
      <ClientIdentity client={client} />
      {redirect?.target === 'host' && redirect.host !== undefined ? (
        <Text size="sm" data-redirect="host">
          {rich('ceremony.consent.redirect.host', {
            host: () => (
              <code className="font-mono wrap-anywhere">
                {asciiHost(redirect.host ?? '')}
              </code>
            ),
          })}
        </Text>
      ) : null}
      {redirect?.target === 'this_device' ? (
        <>
          <Text size="sm" data-redirect="this_device">
            {t('ceremony.consent.redirect.this-device')}
          </Text>
          <Alert variant="warning" role={NOTE}>
            <span>{t('ceremony.consent.redirect.this-device-warning')}</span>
          </Alert>
        </>
      ) : null}
      {redirect?.target === 'app' && redirect.scheme !== undefined ? (
        <Text size="sm" data-redirect="app">
          {rich('ceremony.consent.redirect.app', {
            scheme: () => (
              <code className="font-mono wrap-anywhere">
                {plainText(redirect.scheme ?? '')}
              </code>
            ),
          })}
        </Text>
      ) : null}
      {client.declaredName === undefined ? null : (
        <Text size="sm" tone="muted" data-declared-name="">
          {rich('ceremony.consent.declared-name', {
            name: () => (
              <bdi className="text-foreground wrap-anywhere">
                {plainText(client.declaredName ?? '')}
              </bdi>
            ),
          })}
        </Text>
      )}
      {client.newClient ? (
        <Alert
          variant="warning"
          role={NOTE}
          title={t('ceremony.consent.new-client')}
          data-new-client=""
        >
          <span>
            {redirect === undefined
              ? t('ceremony.consent.new-client.no-redirect')
              : t('ceremony.consent.new-client.description')}
          </span>
        </Alert>
      ) : null}
    </div>
  );
}

/** The class of the block's first line: the verified domain, or the words that stand in for it. */
const LEAD = 'text-foreground text-lg leading-snug wrap-anywhere';

/** What the server verified about the client, first, and how. */
function ClientIdentity({ client }: { readonly client: ClientDisplay }) {
  const { t, rich } = useTranslator();
  const { verifiedDomain, federation } = client;
  if (
    (client.kind === 'cimd' || client.kind === 'admin_registered') &&
    verifiedDomain
  ) {
    const { prefix, registrable } = hostParts(
      verifiedDomain.host,
      verifiedDomain.registrableDomain
    );
    return (
      <>
        <p className={LEAD} data-client-lead="verified">
          {registrable === '' ? (
            // A host that does not end in its registrable domain: nothing of it is highlighted.
            prefix
          ) : (
            <>
              {prefix === '' ? null : (
                <span className="text-muted-foreground">{prefix}</span>
              )}
              <strong className="font-semibold">{registrable}</strong>
            </>
          )}
        </p>
        {/* Before the URL: its publisher chose its length, which must not push the notice away. */}
        {verifiedDomain.sharedHosting ? (
          <Alert variant="warning" role={NOTE} data-shared-hosting="">
            <span>{t('ceremony.consent.shared-hosting')}</span>
          </Alert>
        ) : null}
        {client.kind === 'cimd' && client.clientIdUrl !== undefined ? (
          <Text size="sm" tone="muted" data-client-id-url="">
            {rich('ceremony.consent.verified.cimd-url', {
              url: () => (
                <code className="text-foreground font-mono wrap-anywhere">
                  {plainText(client.clientIdUrl ?? '')}
                </code>
              ),
            })}
          </Text>
        ) : (
          <Text size="sm" tone="muted">
            {client.kind === 'cimd'
              ? t('ceremony.consent.verified.cimd')
              : t('ceremony.consent.verified.admin')}
          </Text>
        )}
      </>
    );
  }
  if (client.kind === 'federation' && federation) {
    return (
      <>
        <p className={LEAD} data-client-lead="federation">
          <span className="font-semibold">
            {plainText(federation.entityId)}
          </span>
        </p>
        <Text size="sm" tone="muted">
          {t('ceremony.consent.verified.federation')}
        </Text>
        {federation.trustMarks.length === 0 ? null : (
          <ul className="text-body flex flex-col gap-1 text-sm">
            {federation.trustMarks.map((mark, index) => (
              <li key={index}>
                {rich('ceremony.consent.trust-mark', {
                  id: () => <Code>{plainText(mark.id)}</Code>,
                  issuer: () => <Code>{plainText(mark.issuer)}</Code>,
                })}
              </li>
            ))}
          </ul>
        )}
      </>
    );
  }
  // Unverified, or a class whose verified data the read does not hold: nothing is claimed.
  return (
    <>
      <p className={`${LEAD} font-semibold`} data-client-lead="unverified">
        {t('ceremony.consent.unverified.title')}
      </p>
      <Alert variant="warning" role={NOTE}>
        <span>
          {client.redirect === undefined
            ? t('ceremony.consent.unverified.no-redirect')
            : t('ceremony.consent.unverified.description')}
        </span>
      </Alert>
    </>
  );
}

function Code({ children }: { readonly children: ReactNode }) {
  return <code className="font-mono wrap-anywhere">{children}</code>;
}
