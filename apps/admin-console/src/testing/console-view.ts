import type { ConsoleView, RealmSummary } from '../server/console-data';

/** TEST SUPPORT: the console view of the page tests, an operator-realm admin on the operator realm. */
const REALM: RealmSummary = {
  id: '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01',
  name: 'Operator',
  issuer: 'https://operator.example',
  operator: true,
  sandboxOf: null,
};

export const CONSOLE_VIEW: ConsoleView = {
  displayName: 'Ada Operator',
  subject: 'a-1',
  csrf: 'csrf-1',
  realm: REALM,
  operator: true,
  realms: [REALM],
  selected: REALM,
};
