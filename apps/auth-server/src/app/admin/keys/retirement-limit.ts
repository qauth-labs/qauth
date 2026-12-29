/**
 * How many emergency retirements (`keys.retire`) the admin API makes for one
 * realm in an hour, the host command's among them. Each one makes a new key,
 * ends sessions and adds to the list of key ids every node reads, so a caller
 * in a loop is stopped, while a realm whose every key is suspect is far below
 * it. The host command `auth-server:keys:retire` has no limit: an emergency
 * that needs more goes on there.
 */
export const KEY_RETIREMENTS_PER_HOUR = 12;

/** The hour, in ms. */
export const KEY_RETIREMENT_WINDOW_MS = 3_600_000;
