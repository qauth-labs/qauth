import {
  ADMIN_EVENT_RETENTION_DEFAULT_DAYS,
  ADMIN_EVENT_RETENTION_MIN_DAYS,
  EVENT_RETENTION_MAX_DAYS,
  USER_EVENT_RETENTION_DEFAULT_DAYS,
  USER_EVENT_RETENTION_MIN_DAYS,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

const link = groupDocsLink('retention');

/** Whole days from `min` to {@link EVENT_RETENTION_MAX_DAYS}: the row's CHECK constraints hold the same. */
const days = (min: number) =>
  z.number().int().min(min).max(EVENT_RETENTION_MAX_DAYS);

/**
 * Event retention (`retention`, #695; the realm row's columns since #536,
 * ADR-020 §3).
 *
 * The realm row keeps both fields in the columns #536 added
 * (`user_event_retention_days`, `admin_event_retention_days`), which the
 * retention job reads; `EVENT_RETENTION_USER_DAYS` and
 * `EVENT_RETENTION_ADMIN_DAYS` seed a new realm's. Admin events are the
 * realm's audit log: they are kept a year by default and never fewer than
 * 90 days, so a realm admin cannot cut the record of who changed what short.
 *
 * Longer is stricter. Shortening either is a security operation with the
 * effect `posture-loosening` ("shortens or switches off audit-event
 * retention", ADR-019 Decision 7); lengthening is a write. User events are
 * not the audit log, but they are what a realm's security log and an
 * investigation read, so a shorter retention of them takes the same path
 * rather than a lighter one.
 */
export const RETENTION_POLICY_GROUP = {
  userEventDays: policyField(days(USER_EVENT_RETENTION_MIN_DAYS), {
    seedEnv: 'EVENT_RETENTION_USER_DAYS',
    default: USER_EVENT_RETENTION_DEFAULT_DAYS,
    direction: 'higher-is-stricter',
    securityWhen: 'loosening',
    effects: ['posture-loosening'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'How many days the realm keeps its user events, from 1 to 36500, before the retention job deletes them, once every enabled delivery destination has finished them.',
      link,
    },
  }),
  adminEventDays: policyField(days(ADMIN_EVENT_RETENTION_MIN_DAYS), {
    seedEnv: 'EVENT_RETENTION_ADMIN_DAYS',
    default: ADMIN_EVENT_RETENTION_DEFAULT_DAYS,
    direction: 'higher-is-stricter',
    securityWhen: 'loosening',
    effects: ['posture-loosening'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'How many days the realm keeps its admin events, never fewer than 90 and at most 36500, before the retention job deletes the oldest of them.',
      link,
    },
  }),
} as const;
