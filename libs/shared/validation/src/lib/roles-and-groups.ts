import { z } from 'zod';

/**
 * REALM ROLES, CLIENT ROLES AND FLAT GROUPS (ADR-020 §2 D, issue #1324): the
 * rules on their names and values, shared by the admin API and the realm
 * file, so a name one takes the other takes too.
 *
 * Roles and groups reach tokens only through mappers (#703), as claim
 * values a resource server compares, so a role's name is a machine
 * identifier: ASCII letters, digits and `.`, `_`, `:`, `-`, starting with a
 * letter or digit. A group's name may hold spaces between its words. Neither
 * holds a `/`: a group path of a later hierarchy, and the realm file's key
 * of a client role (`<client_id>/<role>`), use it. A rule that is widened
 * later takes every name it took before; a narrowed one would not, so the
 * rules start narrow.
 *
 * There are no composite roles and no group hierarchy (ADR-020 §2 D): no
 * value here names another role or a parent group.
 */

/** The most characters a role's or a group's name holds. */
export const ROLE_NAME_MAX_LENGTH = 100;

/** A role's name: a letter or digit, then letters, digits, `.`, `_`, `:` or `-`. */
export const ROLE_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;

/**
 * A group's name: words of letters, digits, `.`, `_`, `:` or `-`, joined by
 * single spaces, starting with a letter or digit.
 */
export const GROUP_NAME_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9._:-]*(?: [A-Za-z0-9._:-]+)*$/;

/** The most characters a role's or a group's description holds. */
export const ROLE_DESCRIPTION_MAX_LENGTH = 500;

/** The most attributes a group holds. */
export const GROUP_ATTRIBUTES_MAX = 20;

/** The most characters an attribute's value holds. */
export const GROUP_ATTRIBUTE_VALUE_MAX_LENGTH = 255;

/** An attribute's name: a letter, then up to 63 letters, digits, `.`, `_`, `:` or `-`. */
export const GROUP_ATTRIBUTE_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9._:-]{0,63}$/;

/** The most roles one group carries. */
export const GROUP_ROLES_MAX = 100;

/** C0 and C1 controls, DEL, and the characters that reorder or hide text. */
// eslint-disable-next-line no-control-regex -- matching control characters is the entire purpose of this pattern
const UNSHOWABLE = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/u;

/** Whether `text` is shown as it is: no control, no invisible or reordering character. */
const isShowable = (text: string): boolean => !UNSHOWABLE.test(text);

/** A role's name. */
export const roleNameSchema = z
  .string()
  .max(ROLE_NAME_MAX_LENGTH)
  .regex(ROLE_NAME_PATTERN, {
    message:
      'a role name is 1 to 100 ASCII letters, digits, ".", "_", ":" or "-", starting with a letter or digit',
  });

/** A group's name. */
export const groupNameSchema = z
  .string()
  .max(ROLE_NAME_MAX_LENGTH)
  .regex(GROUP_NAME_PATTERN, {
    message:
      'a group name is 1 to 100 ASCII letters, digits, ".", "_", ":" or "-", in words joined by single spaces, starting with a letter or digit',
  });

/** A role's or a group's description: one line of shown text. */
export const roleDescriptionSchema = z
  .string()
  .min(1)
  .max(ROLE_DESCRIPTION_MAX_LENGTH)
  .refine((text) => text.trim() === text && isShowable(text), {
    message:
      'a description is one line of text with no control or invisible character, and no space at either end',
  });

/** An attribute's value: shown text, possibly empty. */
const attributeValueSchema = z
  .string()
  .max(GROUP_ATTRIBUTE_VALUE_MAX_LENGTH)
  .refine(isShowable, {
    message: 'an attribute value holds no control or invisible character',
  });

/**
 * A group's attributes: each a name and one string, at most
 * {@link GROUP_ATTRIBUTES_MAX}. A mapper (#703) may carry one into a token.
 */
export const groupAttributesSchema = z
  .record(
    z.string().regex(GROUP_ATTRIBUTE_NAME_PATTERN, {
      message:
        'an attribute name is a letter, then up to 63 ASCII letters, digits, ".", "_", ":" or "-"',
    }),
    attributeValueSchema
  )
  .refine(
    (attributes) => Object.keys(attributes).length <= GROUP_ATTRIBUTES_MAX,
    {
      message: `a group holds at most ${GROUP_ATTRIBUTES_MAX} attributes`,
    }
  );

/** A group's attributes, as stored and shown. */
export type GroupAttributes = Readonly<Record<string, string>>;
