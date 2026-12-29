/**
 * The comparison of `graphs:kit-check` (#561): what it holds each drawn node to. The screens here
 * are small DOM and accessibility trees in the DevTools protocol's form, so no browser runs;
 * `check.mjs` reads the real ones.
 */
import { describe, expect, it } from 'vitest';

import { drawnElements, errorLines, mismatches } from './lib.mjs';

interface Drawn {
  readonly id: string;
  readonly text?: string;
  /** The accessibility node of the element inside the marked one. */
  readonly role?: string;
  readonly name?: string;
  readonly disabled?: boolean;
  /** Its words are on the page and not in the accessibility tree (`aria-hidden`, `display: none`). */
  readonly hidden?: boolean;
}

/** One screen, the state `shown`, holding these nodes in order. */
function screen(...drawn: readonly Drawn[]) {
  const domNodes: Record<string, unknown>[] = [
    {
      nodeId: 1,
      backendNodeId: 1,
      nodeType: 1,
      attributes: ['class', 'screen', 'data-state', 'shown'],
    },
  ];
  const axNodes: Record<string, unknown>[] = [];
  let next = 2;
  for (const {
    id,
    text = '',
    role,
    name = '',
    disabled = false,
    hidden = false,
  } of drawn) {
    const [marked, element, words] = [next++, next++, next++];
    domNodes.push(
      {
        nodeId: marked,
        backendNodeId: marked,
        parentId: 1,
        nodeType: 1,
        attributes: ['data-node', id],
      },
      {
        nodeId: element,
        backendNodeId: element,
        parentId: marked,
        nodeType: 1,
        attributes: [],
      },
      {
        nodeId: words,
        backendNodeId: words,
        parentId: element,
        nodeType: 3,
        nodeValue: text,
      }
    );
    if (!hidden) {
      axNodes.push({
        backendDOMNodeId: words,
        ignored: false,
        role: { value: 'StaticText' },
      });
    }
    if (role !== undefined) {
      axNodes.push({
        backendDOMNodeId: element,
        ignored: false,
        role: { value: role },
        name: { value: name },
        properties: disabled
          ? [{ name: 'disabled', value: { value: true } }]
          : [],
      });
    }
  }
  return { domNodes, axNodes };
}

interface Want {
  readonly id: string;
  readonly role: string;
  readonly name?: string;
  readonly disabled?: boolean;
  readonly roleGiven?: boolean;
  readonly native?: string;
}

/** The rules a screen breaks, for one expected node of ui.yaml. */
function rules(
  node: Record<string, unknown>,
  want: Want,
  drawn: Drawn,
  texts: readonly string[] = []
): string[] {
  const expected = [
    { state: 'shown', index: 0, disabled: false, roleGiven: true, ...want },
  ];
  return mismatches({
    expected,
    nodes: { [want.id]: node },
    textsOf: () => texts,
    ...screen(drawn),
  }).map((finding: { rule: string }) => finding.rule);
}

const BUTTON = { type: 'action', component: 'Button', role: 'button' };
const remove = { id: 'remove', role: 'button', name: 'Remove Example Notes' };

describe('mismatches', () => {
  it('passes a button with its role, its name and its state', () => {
    const drawn = {
      id: 'remove',
      text: 'Remove',
      role: 'button',
      name: 'Remove Example Notes',
    };
    expect(rules(BUTTON, remove, drawn)).toEqual([]);
    expect(
      rules(BUTTON, { ...remove, disabled: true }, { ...drawn, disabled: true })
    ).toEqual([]);
  });

  it.each([
    [
      'another role',
      { role: 'generic', name: 'Remove Example Notes' },
      'kit-role',
    ],
    ['no accessible name', { role: 'button', name: '' }, 'kit-name'],
    [
      'its text for a name the graph gives',
      { role: 'button', name: 'Remove' },
      'kit-name',
    ],
    [
      'the disabled state where the graph has it enabled',
      { role: 'button', name: 'Remove Example Notes', disabled: true },
      'kit-disabled',
    ],
  ])('fails a button drawn with %s', (_label, drawn, rule) => {
    expect(
      rules(BUTTON, remove, { id: 'remove', text: 'Remove', ...drawn })
    ).toEqual([rule]);
  });

  it('fails a button drawn enabled where the graph disables it', () => {
    const drawn = {
      id: 'remove',
      role: 'button',
      name: 'Remove Example Notes',
    };
    expect(rules(BUTTON, { ...remove, disabled: true }, drawn)).toEqual([
      'kit-disabled',
    ]);
  });

  it('fails a node that is not on the screen', () => {
    expect(rules(BUTTON, remove, { id: 'other', role: 'button' })).toEqual([
      'kit-role',
    ]);
  });

  it('holds the words on a button that has a name of its own', () => {
    const drawn = {
      id: 'remove',
      text: '',
      role: 'button',
      name: 'Remove Example Notes',
    };
    expect(rules(BUTTON, remove, drawn, ['Remove'])).toEqual(['kit-text']);
    expect(
      rules(BUTTON, remove, { ...drawn, text: 'Remove' }, ['Remove'])
    ).toEqual([]);
  });

  it('holds a field to its label, which delurio gives among its texts', () => {
    const field = { type: 'field', component: 'TextField', role: 'textbox' };
    const want = { id: 'name', role: 'textbox' };
    const drawn = { id: 'name', text: 'Name', role: 'textbox', name: 'Name' };
    expect(rules(field, want, drawn, ['Name'])).toEqual([]);
    expect(rules(field, want, { ...drawn, name: '' }, ['Name'])).toEqual([
      'kit-name',
    ]);
  });

  it('fails a control the graph names nowhere, or gives no role', () => {
    const drawn = { id: 'remove', role: 'button' };
    expect(rules(BUTTON, { id: 'remove', role: 'button' }, drawn)).toEqual([
      'kit-name',
    ]);
    expect(
      rules(
        { type: 'action' },
        { ...remove, role: 'action', roleGiven: false },
        drawn
      )
    ).toEqual(['kit-role']);
  });

  it('holds a native control to its name and its state, as WAI-ARIA gives it no role', () => {
    const want = {
      id: 'file',
      role: 'field',
      roleGiven: false,
      native: 'file',
      name: 'Logo',
    };
    const node = { type: 'field', native: 'file' };
    expect(
      rules(node, want, { id: 'file', role: 'button', name: 'Logo' })
    ).toEqual([]);
    expect(rules(node, want, { id: 'file', role: 'button', name: '' })).toEqual(
      ['kit-name']
    );
  });

  it('holds an alert to its words, and to a name of its own where the graph gives one', () => {
    const alert = { type: 'alert', component: 'Alert', role: 'alert' };
    const words = ['It was not done.'];
    const want = { id: 'failed', role: 'alert', name: 'It was not done.' };
    const drawn = { id: 'failed', text: 'It was not done.', role: 'alert' };
    expect(rules(alert, want, drawn, words)).toEqual([]);
    expect(rules(alert, want, { ...drawn, text: '' }, words)).toEqual([
      'kit-text',
    ]);
    expect(rules(alert, { ...want, name: 'Failed' }, drawn, words)).toEqual([
      'kit-name',
    ]);
    expect(
      rules(
        alert,
        { ...want, name: 'Failed' },
        { ...drawn, name: 'Failed' },
        words
      )
    ).toEqual([]);
  });

  it('holds a node with a role to its words where delurio expects no name', () => {
    const note = { type: 'alert', component: 'Alert', role: 'note' };
    const want = { id: 'warning', role: 'note' };
    const drawn = { id: 'warning', text: 'Unverified app', role: 'note' };
    expect(rules(note, want, drawn, ['Unverified app'])).toEqual([]);
    expect(
      rules(note, want, { ...drawn, text: '' }, ['Unverified app'])
    ).toEqual(['kit-text']);
  });

  it('holds a text to its words, and to words a screen reader reads', () => {
    const want = { id: 'intro', role: 'text', name: 'Say this.' };
    const text = { type: 'text', component: 'Text' };
    const says = ['Say this.'];
    expect(
      rules(text, want, { id: 'intro', text: ' Say\n this. ' }, says)
    ).toEqual([]);
    expect(rules(text, want, { id: 'intro', text: 'Say that.' }, says)).toEqual(
      ['kit-text']
    );
    expect(
      rules(text, want, { id: 'intro', text: 'Say this.', hidden: true }, says)
    ).toEqual(['kit-text']);
  });

  it('holds a list and a status the graph gives no role to the role of their type', () => {
    const list = { type: 'list', component: 'List' };
    const want = { id: 'keys', role: 'list', name: 'Keys' };
    expect(
      rules(list, want, { id: 'keys', role: 'list', name: 'Keys' })
    ).toEqual([]);
    expect(rules(list, want, { id: 'keys', role: 'list' })).toEqual([
      'kit-name',
    ]);
    expect(rules(list, want, { id: 'keys', role: 'generic' })).toEqual([
      'kit-role',
    ]);
  });

  it("reads Chromium's image as WAI-ARIA's img", () => {
    const image = {
      type: 'text',
      component: 'Text',
      role: 'img',
      name: { key: 'qr' },
    };
    const drawn = { id: 'qr', role: 'image', name: 'QR code' };
    expect(
      rules(image, { id: 'qr', role: 'img', name: 'QR code' }, drawn)
    ).toEqual([]);
  });
});

describe('drawnElements', () => {
  it('gives an element inside another to its own node only', () => {
    const list = drawnElements([
      {
        nodeId: 1,
        backendNodeId: 1,
        nodeType: 1,
        attributes: ['data-state', 'shown'],
      },
      {
        nodeId: 2,
        backendNodeId: 2,
        parentId: 1,
        nodeType: 1,
        attributes: ['data-node', 'list'],
      },
      {
        nodeId: 3,
        backendNodeId: 3,
        parentId: 2,
        nodeType: 1,
        attributes: ['data-node', 'item'],
      },
      {
        nodeId: 4,
        backendNodeId: 4,
        parentId: 3,
        nodeType: 3,
        nodeValue: 'One',
      },
      {
        nodeId: 5,
        backendNodeId: 5,
        parentId: 2,
        nodeType: 1,
        attributes: ['data-node', 'item'],
      },
      {
        nodeId: 6,
        backendNodeId: 6,
        parentId: 5,
        nodeType: 3,
        nodeValue: 'Two',
      },
    ]);
    expect(list.get('shown list')).toEqual([{ ids: [2], texts: [] }]);
    expect(list.get('shown item')).toEqual([
      { ids: [3, 4], texts: [{ id: 4, value: 'One' }] },
      { ids: [5, 6], texts: [{ id: 6, value: 'Two' }] },
    ]);
  });
});

describe('errorLines', () => {
  it('gives each finding once, at its node, with every state it is found in', () => {
    const source =
      'nodes:\n  open:\n    type: action\n  close:\n    type: action\n';
    const finding = {
      id: 'close',
      rule: 'kit-name',
      message: 'the drawn button has no name',
    };
    expect(
      errorLines('graphs/x/ui.yaml', source, [
        { ...finding, state: 'asking' },
        { ...finding, state: 'pending' },
        { rule: 'kit-missing', message: 'no kit' },
      ])
    ).toEqual([
      'graphs/x/ui.yaml:4:3: error: close: the drawn button has no name (asking, pending) [kit-name]',
      'graphs/x/ui.yaml:1:1: error: no kit [kit-missing]',
    ]);
  });
});
