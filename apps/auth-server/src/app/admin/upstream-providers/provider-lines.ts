import type { RenderedField } from '../../helpers/admin-operations';
import {
  fitsApprovalLine,
  labelled,
  packedLines,
  urlLines,
} from '../webhooks/approval-lines';
import type {
  AdminUpstreamProvider,
  AdminUpstreamProviderDetail,
  AdminUpstreamProviderOidc,
} from './provider-representation';

/**
 * THE LINES AN APPROVER IS SHOWN OF AN UPSTREAM PROVIDER CHANGE (#714): every
 * value in full, or no approval at all, as for a webhook's destination
 * (`../webhooks/approval-lines.ts`).
 *
 * An address may be longer than a line shows, so it is split over as many as
 * it needs, each marked as its part. An approval shows a bounded number of
 * lines (`DISPLAY_LIMITS.fields`): a change that needs more is refused before
 * it is filed, by the creation's body schema (400) or the update's state
 * check (422).
 *
 * A client secret is never shown, only that one is set. An uploaded icon is
 * shown by its size and its digest.
 *
 * Kept apart from the operations so the route schemas can use it too; it
 * imports no value from the registry or the approval engine.
 */

/** The most lines of a change, leaving room for its effect and its provider within the display's 50. */
const MAX_CHANGE_LINES = 46;

/** A provider's icon, as its line says it. */
export type ShownProviderIcon =
  | { readonly kind: 'builtin'; readonly name: string | null }
  | {
      readonly kind: 'uploaded';
      readonly sha256: string | null;
      readonly width?: number;
      readonly height?: number;
      readonly size?: number;
    };

/** The lines of a change, and why it cannot be shown in full. */
export interface ProviderChangeLines {
  readonly fields: readonly RenderedField[];
  readonly problems: readonly {
    readonly pointer: string;
    readonly message: string;
  }[];
}

const yesNo = (value: boolean): string => (value ? 'yes' : 'no');

/** The verified switch, by all it does. */
const VERIFIED_LABEL =
  'new accounts, and the email address it verified, count as verified';

function iconText(icon: ShownProviderIcon | null): string {
  if (icon === null) return '(none)';
  if (icon.kind === 'builtin') return `built-in: ${icon.name ?? '(unknown)'}`;
  const measures =
    icon.width === undefined
      ? ''
      : ` of ${icon.width} by ${icon.height} pixels and ${icon.size} bytes,`;
  return `an uploaded PNG${measures} SHA-256 ${icon.sha256 ?? '(unknown)'}`;
}

/** The icon a provider has, as {@link iconText} reads it. */
const iconOf = (
  provider: Pick<AdminUpstreamProvider, 'icon'>
): ShownProviderIcon | null =>
  provider.icon === null
    ? null
    : provider.icon.kind === 'builtin'
      ? { kind: 'builtin', name: provider.icon.name }
      : { kind: 'uploaded', sha256: provider.icon.sha256 };

const authenticationText = (oidc: AdminUpstreamProviderOidc): string =>
  oidc.token_endpoint_auth_signing_alg === null
    ? oidc.token_endpoint_auth_method
    : `${oidc.token_endpoint_auth_method}, signed with ${oidc.token_endpoint_auth_signing_alg}`;

/** One setting of a generic provider: its label, and the lines of its value. */
interface Setting {
  readonly label: string;
  readonly lines: (label: string) => RenderedField[];
}

const line =
  (value: string) =>
  (label: string): RenderedField[] => [{ label, value }];

const url =
  (value: string) =>
  (label: string): RenderedField[] =>
    urlLines(label, value);

const list =
  (values: readonly string[]) =>
  (label: string): RenderedField[] =>
    labelled(label, packedLines(values));

/** Every setting of a generic provider but its client secret, in the order shown. */
function settingsOf(oidc: AdminUpstreamProviderOidc): Setting[] {
  const { endpoints } = oidc;
  return [
    { label: 'issuer', lines: url(oidc.issuer) },
    { label: 'client id', lines: line(oidc.client_id) },
    { label: 'client authentication', lines: line(authenticationText(oidc)) },
    { label: 'scopes', lines: list(oidc.scopes) },
    {
      label: 'endpoints',
      lines: line(
        endpoints === null
          ? "from the issuer's discovery document"
          : 'set by hand'
      ),
    },
    ...(endpoints === null
      ? []
      : [
          {
            label: 'authorization endpoint',
            lines: url(endpoints.authorization),
          },
          { label: 'token endpoint', lines: url(endpoints.token) },
          { label: 'key set', lines: url(endpoints.jwks) },
          {
            label: 'userinfo endpoint',
            lines:
              endpoints.userinfo === null
                ? line('(none)')
                : url(endpoints.userinfo),
          },
          {
            label: 'response must name the issuer',
            lines: line(yesNo(endpoints.issParameterSupported)),
          },
        ]),
    { label: 'response mode', lines: line(oidc.responseMode) },
    {
      label: 'ID token algorithms',
      lines: list(oidc.idTokenSigningAlgorithms),
    },
    { label: 'reads userinfo', lines: line(yesNo(oidc.fetchUserinfo)) },
  ];
}

/** `fields`, or why they cannot be shown an approver in full. */
function shownInFull(
  fields: readonly RenderedField[],
  pointer: string
): ProviderChangeLines {
  const cut = fields.some(
    ({ value, before }) =>
      !fitsApprovalLine(value) ||
      (before !== undefined && !fitsApprovalLine(before))
  );
  return {
    fields,
    problems:
      cut || fields.length > MAX_CHANGE_LINES
        ? [
            {
              pointer,
              message:
                'the change is too long to show an approver in full: shorten its addresses, or make it in more than one change',
            },
          ]
        : [],
  };
}

/** What a creation shows. */
export interface ShownNewProvider {
  readonly provider: string;
  readonly displayName: string;
  readonly icon: ShownProviderIcon | null;
  /** `null` for the last place. */
  readonly order: number | null;
  readonly hidden: boolean;
  readonly enabled: boolean;
  readonly marksVerified: boolean;
  readonly oidc: AdminUpstreamProviderOidc;
}

/** The lines of a creation: the provider and every setting it gets, defaults included. */
export function providerCreateLines(
  provider: ShownNewProvider
): ProviderChangeLines {
  return shownInFull(
    [
      { label: 'provider', value: provider.provider },
      { label: 'name', value: provider.displayName },
      ...settingsOf(provider.oidc).flatMap(({ label, lines }) => lines(label)),
      {
        label: 'client secret',
        value: provider.oidc.clientSecretSet
          ? 'set to a new sealed value (not shown)'
          : '(none)',
      },
      { label: 'enabled', value: yesNo(provider.enabled) },
      { label: 'hidden on the sign-in page', value: yesNo(provider.hidden) },
      { label: VERIFIED_LABEL, value: yesNo(provider.marksVerified) },
      { label: 'icon', value: iconText(provider.icon) },
      {
        label: 'order',
        value: provider.order === null ? 'last' : String(provider.order),
      },
    ],
    '/oidc'
  );
}

/** What an update makes of a provider. */
export interface ShownProviderUpdate {
  /** `null` for the plugin's own name; `undefined` when it stays. */
  readonly displayName: string | null | undefined;
  /** `undefined` when it stays. */
  readonly icon: ShownProviderIcon | null | undefined;
  readonly order: number;
  readonly hidden: boolean;
  readonly marksVerified: boolean;
  readonly oidc: AdminUpstreamProviderOidc | null;
  readonly secretChanges: boolean;
  /** Whether the change unlinks every linked account, those linked after it was filed included. */
  readonly unlinks: boolean;
}

/** A value that fits one line on each side, when it changes. */
function changed(
  label: string,
  before: string,
  after: string
): RenderedField[] {
  return before === after ? [] : [{ label, value: after, before }];
}

/**
 * The lines of a change of the settings: each that changes, with the value it
 * replaces, beside it when each takes one line and on lines of its own before
 * it otherwise.
 */
function settingChanges(
  before: AdminUpstreamProviderOidc | null,
  after: AdminUpstreamProviderOidc | null
): RenderedField[] {
  if (after === null) return [];
  const old = new Map(
    (before === null ? [] : settingsOf(before)).map((s) => [s.label, s])
  );
  const next = settingsOf(after);
  const labels = new Set(next.map(({ label }) => label));
  const fields: RenderedField[] = [];
  for (const { label, lines } of next) {
    const now = lines(label);
    const was = old.get(label)?.lines(label) ?? [{ label, value: '(none)' }];
    if (JSON.stringify(now) === JSON.stringify(was)) continue;
    const [line] = now;
    const [before] = was;
    if (
      line !== undefined &&
      before !== undefined &&
      now.length === 1 &&
      was.length === 1
    ) {
      fields.push({ label, value: line.value, before: before.value });
    } else {
      fields.push(...(old.get(label)?.lines(`${label} before`) ?? []), ...now);
    }
  }
  // An endpoint a return to discovery drops.
  for (const { label, lines } of old.values()) {
    if (labels.has(label)) continue;
    const was = lines(label);
    const [before] = was;
    fields.push(
      ...(before !== undefined && was.length === 1
        ? [{ label, value: '(none)', before: before.value }]
        : [...lines(`${label} before`), { label, value: '(none)' }])
    );
  }
  return fields;
}

/** The lines of a change of `state`: what changes, each beside what it was. */
export function providerChangeLines(
  state: AdminUpstreamProviderDetail,
  update: ShownProviderUpdate
): ProviderChangeLines {
  const hadSecret = state.oidc?.clientSecretSet === true;
  const hasSecret = update.oidc?.clientSecretSet === true;
  return shownInFull(
    [
      ...(update.unlinks
        ? [
            {
              label: 'accounts unlinked',
              value: `every account linked to it when this runs (${state.linkedCredentials} now): each loses its link to the provider and no longer signs in through it; one with no other way to sign in cannot sign in until an admin sends it a link`,
            },
          ]
        : []),
      ...(update.displayName === undefined
        ? []
        : changed(
            'name',
            state.displayName,
            update.displayName ?? "the plugin's own name"
          )),
      ...settingChanges(state.oidc, update.oidc),
      ...(update.secretChanges
        ? [
            {
              label: 'client secret',
              value: 'set to a new sealed value (not shown)',
              before: hadSecret ? 'set (not shown)' : '(none)',
            },
          ]
        : changed(
            'client secret',
            hadSecret ? 'set (not shown)' : '(none)',
            hasSecret ? 'set (not shown)' : '(none)'
          )),
      ...changed(
        'hidden on the sign-in page',
        yesNo(state.hidden),
        yesNo(update.hidden)
      ),
      ...changed(
        VERIFIED_LABEL,
        yesNo(state.marksVerified),
        yesNo(update.marksVerified)
      ),
      ...(update.icon === undefined
        ? []
        : changed('icon', iconText(iconOf(state)), iconText(update.icon))),
      ...changed('order', String(state.order), String(update.order)),
    ],
    ''
  );
}

/**
 * The lines that say which provider an operation acts on, whole: its type,
 * its name and, for a generic one, its issuer.
 */
export function providerSubjectLines(
  provider: AdminUpstreamProvider
): RenderedField[] {
  return [
    {
      label: 'provider',
      value: `${provider.provider} (${provider.displayName})`,
    },
    ...(provider.oidc === null ? [] : urlLines('issuer', provider.oidc.issuer)),
    ...(provider.plugin === null
      ? []
      : [{ label: 'plugin', value: provider.plugin }]),
  ];
}

/** The lines of a new order: every provider in its new place, and in its old one. */
export function providerOrderLines(
  state: readonly AdminUpstreamProvider[],
  order: readonly string[]
): RenderedField[] {
  const names = new Map(
    state.map((provider) => [provider.provider, provider.displayName])
  );
  const shown = (types: readonly string[]) =>
    packedLines(
      types.map(
        (type, index) => `${index + 1}. ${names.get(type) ?? type} (${type})`
      )
    );
  return [
    ...labelled('order before', shown(state.map(({ provider }) => provider))),
    ...labelled('order', shown(order)),
  ];
}
