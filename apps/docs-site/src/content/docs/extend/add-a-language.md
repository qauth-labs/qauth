---
title: Add a language
description: Copy the English message catalog, translate it, register the locale and run the checks — how the pages of libs/ui, the ceremony app and the consoles get a second language.
sidebar:
  order: 10
lastVerified: '2026-12-24'
---

QAuth 1.0 ships in English only, with the translation machinery in place
([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §3,
[ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) fork F). The pages of
`libs/ui`, the ceremony app and the account and admin consoles take every text from one message
catalog, `libs/ui/locales/en.json`, through `@qauth-labs/ui/i18n`. A language is a second catalog
beside it, in four steps:

1. [Copy the English catalog](#1-copy-the-english-catalog).
2. [Translate it](#2-translate-it).
3. [Register the locale](#3-register-the-locale).
4. [Run the checks](#4-run-the-checks).

## How a page picks its language

The server picks it for each request, with no cookie and no query parameter:

1. the language the person chose with the language picker, when the app has it installed: on a
   ceremony page, the choice of the same interaction; in the account console, the choice of the
   signed-in person;
2. else the first language of the browser's `Accept-Language` that the app has installed, matched
   by cutting subtags off the end (`de-CH` finds `de`);
3. else the realm's default language, when the app passes one and has it installed;
4. else English.

The page's `<html>` names it in `lang`, and in `dir` its direction, from the script the language
is written in (`rtl` for Arabic or Hebrew). A key a catalog leaves out shows its English message.
`LanguagePicker` of `@qauth-labs/ui/i18n` renders nothing while one locale is installed, so no
page shows a language choice in 1.0. Once a second locale is installed, the ceremony pages show
it: a form with a button per language, which keeps the person's choice on the interaction
(`interactions.locale.set` of the Interaction API). That choice comes before `Accept-Language` on
every later page of the same interaction, and ends with it. The account console shows the picker on
its profile page, and its server keeps the choice for the signed-in person until it restarts. The
admin console and the developer portal show none.

A realm may override a message per language, in its `localization.overrides` policy. The sign-in
pages and the account console show the override in place of the catalog's message. An override is
ICU MessageFormat too, at most 1000 characters, so it keeps the message's arguments and tags.
`resolveMessages(locale, overrides)` ignores a key the catalog does not have and strips every tag
the message does not have; an override a page cannot format shows the catalog's message. A
translation does not change how overrides apply.

## 1. Copy the English catalog

Name the copy by the language's BCP 47 tag:

```sh
cp libs/ui/locales/en.json libs/ui/locales/de.json
```

Each entry is a stable key, the message, and a description for translators:

```json
{
  "ceremony.error.ended.title": {
    "message": "This sign-in has ended",
    "description": "Heading of the error page for a sign-in that expired, was finished, or was started in another browser."
  }
}
```

A key's first name is the surface that shows it: `ui.` for the components of `libs/ui`,
`ceremony.` for the ceremony app, `account.` and `admin.` for the consoles.

## 2. Translate it

Translate each `message`, and keep everything else: the keys, and the descriptions, which are
for translators and never shown. Messages are ICU MessageFormat:

- **Arguments** such as `{label}` or `{step}` stay as they are, with the same names: the page
  fills them in.
- **Plurals** such as `{count, plural, one {# code} other {# codes}}` take the plural categories
  of the language (`one`, `few`, `many`, `other` and so on), and always `other`.
- **Tags** such as `<strong>…</strong>` and `<code>…</code>` become elements: the translation
  keeps each one, around the words its description names.
- **Apostrophes**: write the typographic `’` in text. ICU MessageFormat reads a straight `'`
  before `{` or `}` as a quote.

A key you leave out shows in English. A key `en.json` does not have fails the check of step 4.

## 3. Register the locale

Add the catalog to `CATALOGS` in `libs/ui/src/i18n/locales.ts`, under its tag:

```ts
import de from '../../locales/de.json';

const CATALOGS: Readonly<Record<string, Catalog>> = {
  [SOURCE_LOCALE]: SOURCE_CATALOG,
  de,
};
```

Nothing else changes. `installedLocales()` lists the language, and each app shows its pages in it
to a browser that asks for it.

## 4. Run the checks

```sh
pnpm exec nx run-many -t test lint typecheck -p ui ceremony-app account-console admin-console
```

They check:

- **The catalogs** (`libs/ui/src/i18n/catalog.test.ts`): every message is valid ICU MessageFormat,
  with a description, under a key of the agreed form. A translation has no key English lacks, and
  each of its messages takes the same arguments and tags as the English one. The test also lists
  the keys no code uses, as a warning.
- **The keys the code uses** (`src/messages.test.ts` of each app): every key passed to `t()` or
  `rich()` is in `en.json`, written as a literal, so the check can read it.
- **No text in the JSX**: the lint rule `qauth/jsx-no-literals` fails text written into the JSX of
  `libs/ui`, the ceremony app and the consoles.
- **No left or right in a class name**: the lint rule `qauth/no-physical-direction` fails a class
  such as `ml-2` or `text-left`, which keeps its side in a right-to-left language, and names the
  one that mirrors (`ms-2`, `text-start`). The browser checks of `apps/ui-checks` lay each page out
  right to left and fail what is not mirrored.

## Before you translate: the test locale

`en-XA` is English with every letter accented and each message about 30% longer. It is made from
`en.json`, so it needs no catalog. An app installs it only for its checks: the browser checks of
`apps/ui-checks` open the ceremony app's error page in it on a 360 px phone, which shows that the
page takes its text from the catalog and still fits a longer language. To see it yourself, start
the ceremony app with `CEREMONY_PSEUDO_LOCALE=on` and ask for `Accept-Language: en-XA`.

## Adding a message

New text on a page goes into `en.json` first, under a new key with a description, and the page
renders it with `t('key')` or, when the message has tags, `rich('key', { tag: … })` from
`useTranslator()`. A route's `head` renders outside the page's components, so it takes the
request's translator: `requestTranslator()` in the ceremony app, `headTranslator(matches)` in the
consoles. Dates and numbers go through the translator's `formatDate` and `formatNumber`, which use
`Intl` in the page's locale.
