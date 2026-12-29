import {
  createLiteralElement,
  isLiteralElement,
  isPluralElement,
  isSelectElement,
  isTagElement,
  type MessageFormatElement,
  parse,
} from '@formatjs/icu-messageformat-parser';

/** Each ASCII letter's accented twin: still readable, plainly not the catalog's English. */
const ACCENTED: Readonly<Record<string, string>> = Object.fromEntries(
  Array.from('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ').map(
    (letter, index) => [
      letter,
      Array.from('áƀçðéƒĝĥîĵķļɱñöþǫŕšţûṽŵẋýžÅƁÇÐÉƑĜĤÎĴĶĻṀÑÖÞǪŔŠŢÛṼŴẊÝŽ')[
        index
      ] as string,
    ]
  )
);

/** The words that make a message longer, as a translation into a longer language would. */
const PADDING = [
  'one',
  'two',
  'three',
  'four',
  'five',
  'six',
  'seven',
  'eight',
  'nine',
  'ten',
];

/** How much longer a pseudo-localized message is than its English. */
const GROWTH = 0.3;

const accent = (text: string) =>
  text.replace(/[A-Za-z]/g, (letter) => ACCENTED[letter] ?? letter);

/** The message with each literal accented: arguments, plural and select keys, tags kept. */
function accented(
  elements: readonly MessageFormatElement[]
): MessageFormatElement[] {
  return elements.map((element) => {
    if (isLiteralElement(element))
      return { ...element, value: accent(element.value) };
    if (isTagElement(element))
      return { ...element, children: accented(element.children) };
    if (isPluralElement(element) || isSelectElement(element)) {
      return {
        ...element,
        options: Object.fromEntries(
          Object.entries(element.options).map(([selector, option]) => [
            selector,
            { ...option, value: accented(option.value) },
          ])
        ),
      };
    }
    return element;
  });
}

/** How many characters of literal text the message holds, its longest branch counted. */
function textLength(elements: readonly MessageFormatElement[]): number {
  return elements.reduce((sum, element) => {
    if (isLiteralElement(element)) return sum + element.value.length;
    if (isTagElement(element)) return sum + textLength(element.children);
    if (isPluralElement(element) || isSelectElement(element)) {
      return (
        sum +
        Math.max(
          0,
          ...Object.values(element.options).map((option) =>
            textLength(option.value)
          )
        )
      );
    }
    return sum;
  }, 0);
}

/**
 * The test locale's form of an English message (ADR-020 §5, criterion 7; #574): every letter
 * accented, the whole in brackets, and padding words after it, so it is at least 30% longer, as
 * German or Finnish often is. Arguments, plural and select branches and tags keep their names, so
 * the message takes the same values as the English. A page shown in it proves its text comes from
 * the catalog (an English word stands out) and that it still fits a phone.
 *
 * @throws SyntaxError when `message` is not ICU MessageFormat, which the catalog check prevents.
 */
export function pseudoLocalize(message: string): MessageFormatElement[] {
  const elements = parse(message);
  const length = textLength(elements);
  const extra = Math.ceil(length * GROWTH);
  const padding: string[] = [];
  let added = 0;
  for (let index = 0; added < extra; index += 1) {
    const word = accent(PADDING[index % PADDING.length] as string);
    padding.push(word);
    added += word.length + 1;
  }
  return [
    createLiteralElement('['),
    ...accented(elements),
    createLiteralElement(padding.length > 0 ? ` ${padding.join(' ')}]` : ']'),
  ];
}
