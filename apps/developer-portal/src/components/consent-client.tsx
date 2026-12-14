import { Alert } from '@qauth-labs/ui';

import type { ConsentClient } from '../server/auth-server-client';

/**
 * Who the app of a consent is, in the order the consent screen names a client
 * (ADR-019 Decision 6, #593, #915): what the auth server verified first, as
 * the lead line (the verified host with its registrable domain in bold, or
 * "Unverified app"), then how it was verified or that nothing was, a
 * shared-hosting warning, and only then the name the app declared about
 * itself, labelled as declared. Every value comes from the developer API's
 * `client` member, which the auth server's display rules build; this block
 * computes nothing about the client, and never shows a declared name above or
 * in place of the verified data.
 *
 * Each value is shown as plain text: React escapes markup, and a control or
 * bidirectional character that still reached the page is written out rather
 * than obeyed, so it cannot reorder the line or hide.
 */
export function ConsentClientBlock({ client }: { readonly client: ConsentClient }) {
  return (
    <div className="flex min-w-0 flex-col gap-1" data-client="">
      <ClientLead client={client} />
      <p className="text-muted-foreground text-sm">{HOW_VERIFIED[leadKind(client)]}</p>
      {client.verifiedDomain?.sharedHosting ? (
        <Alert variant="warning" role="note" data-shared-hosting="">
          <span>
            This address is on a shared hosting service, where anyone can publish an app. Make sure
            the whole address is the one you expect.
          </span>
        </Alert>
      ) : null}
      {client.declaredName === undefined ? null : (
        <p className="text-muted-foreground text-sm" data-declared-name="">
          Name declared by the app:{' '}
          <bdi className="text-foreground wrap-anywhere">{plainText(client.declaredName)}</bdi>
        </p>
      )}
      {client.newClient ? (
        <Alert variant="warning" role="note" data-new-client="">
          <span>Newly registered app.</span>
        </Alert>
      ) : null}
    </div>
  );
}

/** Whether the lead line is a verified domain, or the words that stand in for one. */
type LeadKind = 'cimd' | 'admin_registered' | 'unverified';

/**
 * The kind the lead line shows. A federation client, or a verified kind whose
 * domain the answer does not hold, claims nothing: it is shown as unverified.
 */
function leadKind(client: ConsentClient): LeadKind {
  if ((client.kind === 'cimd' || client.kind === 'admin_registered') && client.verifiedDomain) {
    return client.kind;
  }
  return 'unverified';
}

const HOW_VERIFIED: Readonly<Record<LeadKind, string>> = {
  cimd: 'The app’s details are published at this address.',
  admin_registered: 'Verified by the operator of this server.',
  unverified: 'This server could not verify who runs this app.',
};

/** The class of the lead line. */
const LEAD = 'text-foreground font-medium wrap-anywhere';

/** The first line: what the server verified about the app, or that it verified nothing. */
function ClientLead({ client }: { readonly client: ConsentClient }) {
  const verified = leadKind(client) === 'unverified' ? undefined : client.verifiedDomain;
  if (verified === undefined) {
    return (
      <div className={LEAD} data-client-lead="unverified">
        Unverified app
      </div>
    );
  }
  const { prefix, registrable } = hostParts(verified.host, verified.registrableDomain);
  return (
    <div className={LEAD} data-client-lead="verified">
      {registrable === '' ? (
        prefix
      ) : (
        <>
          {prefix === '' ? null : <span className="text-muted-foreground">{prefix}</span>}
          <strong className="font-semibold">{registrable}</strong>
        </>
      )}
    </div>
  );
}

/**
 * The characters a value may not show as they are: controls, format
 * characters (the bidirectional overrides and isolates, zero-width joiners),
 * private-use and unassigned code points, and the line and paragraph
 * separators.
 */
const NOT_SHOWN_AS_IS = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/gu;

/** `value` with each character it may not show as it is written out as `\u{XXXX}`. */
function plainText(value: string): string {
  return value.replace(
    NOT_SHOWN_AS_IS,
    (character) =>
      `\\u{${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}}`
  );
}

/** Printable ASCII: a host in this form is shown as it is. */
const ASCII_HOST = /^[\x21-\x7e]+$/;

/**
 * `host` in its ASCII form, where a homograph cannot hide: an
 * internationalized label as its `xn--` label. The API already sends it so.
 */
function asciiHost(host: string): string {
  if (ASCII_HOST.test(host)) return host.toLowerCase();
  try {
    return new URL(`https://${host}`).hostname;
  } catch {
    return plainText(host);
  }
}

/**
 * `host` split at its registrable domain, both in ASCII form. The domain is
 * highlighted only when it is the whole host or the host ends in `.` and the
 * domain, so `evilexample.com` highlights nothing of `example.com`.
 */
function hostParts(
  host: string,
  registrableDomain: string
): { prefix: string; registrable: string } {
  const shown = asciiHost(host);
  const domain = asciiHost(registrableDomain);
  if (shown === domain) return { prefix: '', registrable: shown };
  if (domain !== '' && shown.endsWith(`.${domain}`)) {
    return { prefix: shown.slice(0, shown.length - domain.length), registrable: domain };
  }
  return { prefix: shown, registrable: '' };
}
