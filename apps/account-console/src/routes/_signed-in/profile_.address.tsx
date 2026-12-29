import { Heading } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  AddressChangePage,
  type AddressStep,
} from '../../components/address-change';
import {
  ADDRESS_CHANGE_CONFIRM_ACTION,
  ADDRESS_CHANGE_START_ACTION,
  ADDRESSES_PREVIEWS,
  type AddressesPreview,
  type ConsoleAddresses,
  PREVIEW_CHANGED,
  PREVIEW_NEW_ADDRESS,
} from '../../components/addresses-data';
import { headTranslator, pageTitle } from '../../components/console-shell';
import { SectionError, SectionLoading } from '../../components/section';
import { STATE_PREVIEW } from '../../components/section-route';
import { loadAddresses } from '../../server/addresses';
import { useTraceId } from '../__root';
import { useConsoleView } from '../_signed-in';

/** One state the checks' build shows: the account it shows it for, and where its change stands. */
interface StepState {
  readonly account?: AddressesPreview;
  readonly step: AddressStep;
}

/** A refusal of one of the page's actions, as the console's runner answers it. */
const refused = (name: string, status: number, code: string) =>
  ({
    kind: 'result',
    result: { kind: 'refused', status, code, name },
  }) as const;

/**
 * The states the checks' build shows by `?state=`, with nothing sent: the
 * code step, with a wrong code, a change that lapsed, and an address taken
 * meanwhile; the form after too many codes, and after the address the
 * account has already; a new sign-in address done, and a contact address
 * added to a passkey-only account.
 */
const STEP_PREVIEWS = {
  code: { step: { at: 'code', address: PREVIEW_NEW_ADDRESS } },
  'wrong-code': {
    step: {
      at: 'code',
      address: PREVIEW_NEW_ADDRESS,
      problem: refused(ADDRESS_CHANGE_CONFIRM_ACTION, 400, 'invalid_code'),
    },
  },
  lapsed: {
    step: {
      at: 'code',
      address: PREVIEW_NEW_ADDRESS,
      problem: refused(ADDRESS_CHANGE_CONFIRM_ACTION, 404, 'not_found'),
    },
  },
  taken: {
    step: {
      at: 'code',
      address: PREVIEW_NEW_ADDRESS,
      problem: refused(ADDRESS_CHANGE_CONFIRM_ACTION, 409, 'conflict'),
    },
  },
  throttled: {
    step: {
      at: 'form',
      problem: refused(ADDRESS_CHANGE_START_ACTION, 429, 'too_many_requests'),
    },
  },
  'same-address': {
    step: {
      at: 'form',
      problem: refused(ADDRESS_CHANGE_START_ACTION, 409, 'conflict'),
    },
  },
  changed: {
    step: { at: 'done', addresses: PREVIEW_CHANGED, before: PREVIEW_CHANGED },
  },
  'contact-added': {
    account: 'no-contact',
    step: {
      at: 'done',
      addresses: {
        ...ADDRESSES_PREVIEWS['no-contact'],
        contactAddress: PREVIEW_NEW_ADDRESS,
      },
      before: ADDRESSES_PREVIEWS['no-contact'],
    },
  },
} as const satisfies Record<string, StepState>;

type StepPreview = keyof typeof STEP_PREVIEWS;

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the page's loading and error states, each account of `ADDRESSES_PREVIEWS`
 * in place of the signed-in person's, and each state of `STEP_PREVIEWS`.
 */
type AddressState = 'loading' | 'error' | AddressesPreview | StepPreview;

const isAccountPreview = (value: unknown): value is AddressesPreview =>
  typeof value === 'string' && Object.hasOwn(ADDRESSES_PREVIEWS, value);

const isStepPreview = (value: unknown): value is StepPreview =>
  typeof value === 'string' && Object.hasOwn(STEP_PREVIEWS, value);

/** The page's search: `state` in the checks' build alone, nothing in any other. */
function addressSearch(search: Record<string, unknown>): {
  state?: AddressState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isAccountPreview(state) ||
    isStepPreview(state)
    ? { state }
    : {};
}

/** The page's data, on the server alone: the account API's answer, or the account a state shows. */
const addresses = createServerOnlyFn(
  (
    state: AddressesPreview | StepPreview | undefined
  ): Promise<ConsoleAddresses> => {
    if (STATE_PREVIEW && isAccountPreview(state)) {
      return Promise.resolve(ADDRESSES_PREVIEWS[state]);
    }
    if (STATE_PREVIEW && isStepPreview(state)) {
      const shown: StepState = STEP_PREVIEWS[state];
      if (shown.account !== undefined)
        return Promise.resolve(ADDRESSES_PREVIEWS[shown.account]);
    }
    return loadAddresses();
  }
);

/** The page's `head`: its name, then the console's. */
function addressHead({
  matches,
}: {
  matches: readonly { routeId: string; loaderData?: unknown }[];
}) {
  const translator = headTranslator(matches);
  return {
    meta: [
      { title: pageTitle(translator, translator.t('account.address.title')) },
    ],
  };
}

/**
 * The page's loading state, under its heading, or its error state, which
 * brings its own heading and names the request's trace id.
 */
function AddressState({ state }: { readonly state: 'loading' | 'error' }) {
  const { t } = useTranslator();
  const traceId = useTraceId();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <div className="flex flex-col gap-4" data-address-page="">
      <Heading level={1}>{t('account.address.title')}</Heading>
      <SectionLoading />
    </div>
  );
}

/**
 * The address page, `/profile/address` (#690), which the profile section
 * links to: the current address, and the change to a new one with the code
 * mailed to it (`components/address-change.tsx`), from the account API's
 * addresses, read on the server (`server/addresses.ts`). The browser keeps
 * what the server loaded (`shouldReload: false`), as the layout does. Its
 * loading and error states render inside the shell.
 */
export const Route = createFileRoute('/_signed-in/profile_/address')({
  validateSearch: addressSearch,
  loaderDeps: ({ search }) => ({
    preview:
      isAccountPreview(search.state) || isStepPreview(search.state)
        ? search.state
        : undefined,
  }),
  loader: ({ deps }) => addresses(deps.preview),
  shouldReload: false,
  head: addressHead,
  pendingComponent: () => <AddressState state="loading" />,
  errorComponent: () => <AddressState state="error" />,
  component: AddressRoute,
});

function AddressRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <AddressState state="loading" />;
  if (STATE_PREVIEW && state === 'error') return <AddressState state="error" />;
  const shown: StepState | undefined =
    STATE_PREVIEW && isStepPreview(state) ? STEP_PREVIEWS[state] : undefined;
  return (
    <AddressChangePage
      addresses={loaded}
      csrf={csrf}
      {...(shown === undefined ? {} : { preview: { step: shown.step } })}
    />
  );
}
