import { z } from 'zod';

/**
 * A first or last name of an account: one line of plain text, at most 255
 * characters, with no control or invisible character. The admin API, the user
 * import (`db:import-users`) and the CLI's realm converter all take a name by
 * this rule.
 */
export const personNameSchema = z
  .string()
  .min(1)
  .max(255)
  .refine((value) => !/\p{C}/u.test(value), {
    message: 'A name is one line of plain text',
  });
