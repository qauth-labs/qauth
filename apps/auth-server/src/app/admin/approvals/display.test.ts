import { describe, expect, it } from 'vitest';

import { DISPLAY_LIMITS, displayText } from '../../approvals/display-text';
import type {
  AdminOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  ApprovalRenderError,
  type RenderableApproval,
  renderOperation,
  storedDisplay,
} from './display';

/**
 * WHAT AN APPROVER IS SHOWN (#512, ADR-019 Decision 6): typed display data
 * from the operation's renderer, every string capped and stripped of control,
 * bidirectional and invisible characters, and the requester's reason quoted
 * apart from the operation.
 */

/** What no shown string holds: controls, bidirectional and zero-width characters. */
const UNSAFE_SHOWN =
  // eslint-disable-next-line no-control-regex -- matching control characters is the entire purpose of this pattern
  /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;

const RLO = '\u202e';
const LRI = '\u2066';
const ZWSP = '\u200b';

/**
 * A registry of one operation whose renderer is `render`. It reads state
 * (`loadState`), as an operation that shows a `before` must (#902), unless
 * `readsState` is false.
 */
function registryOf(
  render: AdminOperation['render'] | undefined,
  readsState = true
) {
  const operation = {
    id: 'keys.rotate',
    render,
    ...(readsState
      ? { loadState: async () => STATE, stateVersion: () => '7' }
      : {}),
  } as unknown as AdminOperation;
  return { get: (id: string) => (id === operation.id ? operation : undefined) };
}

/** The state the approval of {@link APPROVAL} was filed against. */
const STATE = { comment: `old${ZWSP}` };

const APPROVAL: RenderableApproval = {
  operationId: 'keys.rotate',
  request: {
    method: 'POST',
    params: { realmId: 'r', keyId: `signing${RLO}1` },
    query: {},
    body: { comment: `rotate${LRI}now` },
  },
  reason: `Please approve <b>now</b>${RLO}gnp.exe\n`,
  state: STATE,
};

const rotate = (request: RenderInput) => {
  const params = request.params as { keyId: string };
  const body = request.body as { comment: string };
  const state = request.state as { comment: string };
  return {
    title: `Rotate the signing key ${params.keyId}`,
    fields: [
      { label: 'Key', value: params.keyId },
      { label: 'Comment', value: body.comment, before: state.comment },
    ],
  };
};

describe('the display rules (#512, ADR-019 Decision 6)', () => {
  // Acceptance criterion: the renderer output escapes control and
  // bidirectional characters and quotes the reason.
  it('escapes control and bidirectional characters in the output and quotes the reason', () => {
    const display = renderOperation(APPROVAL, registryOf(rotate));
    expect(display).toEqual({
      operation: 'keys.rotate',
      title: 'Rotate the signing key signing\\u{202E}1',
      fields: [
        { label: 'Key', value: 'signing\\u{202E}1' },
        {
          label: 'Comment',
          value: 'rotate\\u{2066}now',
          before: 'old\\u{200B}',
        },
      ],
      reason: {
        type: 'quote',
        source: 'requester',
        text: 'Please approve <b>now</b>\\u{202E}gnp.exe\\u{000A}',
      },
    });
    // Nothing the page shows holds such a character, and the reason never
    // reaches the operation's own lines.
    const shown = JSON.stringify(display);
    expect(shown).not.toMatch(UNSAFE_SHOWN);
    expect(
      [display.title, ...display.fields.map((field) => field.value)].join(' ')
    ).not.toContain('Please approve');
    expect(Object.isFrozen(display)).toBe(true);
  });

  it('shows no reason when the requester gave none', () => {
    expect(
      renderOperation({ ...APPROVAL, reason: null }, registryOf(rotate)).reason
    ).toBeNull();
  });

  it('escapes every control, format and separator character, and a lone surrogate', () => {
    for (const unsafe of [
      '\u0000',
      '\u0007',
      '\u001b',
      '\u007f',
      '\u0085',
      '\u00ad',
      '\u061c',
      '\u200e',
      '\u200f',
      '\u202a',
      '\u202d',
      '\u2028',
      '\u2029',
      '\u2069',
      '\ufeff',
      '\u{e0041}',
      '\ud800',
      '\udc00',
    ]) {
      const shown = displayText(`a${unsafe}b`, 100);
      expect(shown, JSON.stringify(unsafe)).toMatch(/^a\\u\{[0-9A-F]{4,5}\}b$/);
    }
    // Code points Unicode renders as nothing, outside the classes above.
    for (const codePoint of [
      0x3164, 0x115f, 0xffa0, 0x034f, 0xfe00, 0xfe0f, 0x180b, 0xe0100,
      // Blank or a box, though not default-ignorable.
      0x2800, 0xfffc,
    ]) {
      const shown = displayText(`a${String.fromCodePoint(codePoint)}b`, 100);
      expect(shown, codePoint.toString(16)).toBe(
        `a\\u{${codePoint.toString(16).toUpperCase().padStart(4, '0')}}b`
      );
    }
    // Private use, which a font may draw as anything; unassigned, the
    // noncharacters among them; and every space but U+0020.
    for (const codePoint of [
      0xe000, 0xf8ff, 0xf0000, 0x10fffd, 0x0378, 0xfdd0, 0xffff, 0x10ffff,
      0x00a0, 0x1680, 0x2000, 0x2009, 0x200a, 0x202f, 0x205f, 0x3000,
    ]) {
      const shown = displayText(`a${String.fromCodePoint(codePoint)}b`, 100);
      expect(shown, codePoint.toString(16)).toBe(
        `a\\u{${codePoint.toString(16).toUpperCase().padStart(4, '0')}}b`
      );
    }
    // Letters, emoji, combining marks and the ordinary space stay as they are.
    expect(displayText('Zürich 🔑 é', 100)).toBe('Zürich 🔑 é');
  });

  it('doubles a backslash, so a text that spells an escape out never passes for one', () => {
    expect(displayText(`spelled \\u{202E} out`, 100)).toBe(
      `spelled \\\\u{202E} out`
    );
    expect(displayText(`real ${RLO} one`, 100)).toBe(`real \\u{202E} one`);
  });

  it('shows three combining marks on a character, and escapes any after them', () => {
    const acute = String.fromCodePoint(0x0301);
    expect(displayText(`e${acute}${acute}${acute}`, 100)).toBe(
      `e${acute}${acute}${acute}`
    );
    expect(displayText(`e${acute.repeat(5)}x${acute}`, 100)).toBe(
      `e${acute.repeat(3)}\\u{0301}\\u{0301}x${acute}`
    );
  });

  it('caps a string by code points, with an ellipsis, never cutting an escape or a pair', () => {
    expect(displayText('abcdef', 6)).toBe('abcdef');
    expect(displayText('abcdefg', 6)).toBe('abcde…');
    expect(Array.from(displayText('🔑'.repeat(10), 5))).toHaveLength(5);
    expect(displayText('🔑'.repeat(10), 5)).toBe('🔑🔑🔑🔑…');
    // The escape is shown whole or not at all.
    expect(displayText(`abcd${RLO}`, 8)).toBe('abcd…');
    const long = renderOperation(
      { ...APPROVAL, reason: 'x'.repeat(DISPLAY_LIMITS.reason + 1) },
      registryOf(rotate)
    );
    expect(Array.from(long.reason?.text ?? '')).toHaveLength(
      DISPLAY_LIMITS.reason
    );
  });

  it('hands the renderer a frozen copy of the filed request, and nothing the requester wrote', () => {
    let seen: RenderInput | undefined;
    renderOperation(
      APPROVAL,
      registryOf((request) => {
        seen = request;
        return { title: 'Rotate' };
      })
    );
    expect(seen).toEqual({
      operationId: 'keys.rotate',
      method: 'POST',
      params: { realmId: 'r', keyId: `signing${RLO}1` },
      query: {},
      body: { comment: `rotate${LRI}now` },
      state: STATE,
    });
    expect(Object.isFrozen(seen?.params)).toBe(true);
    expect(Object.isFrozen(seen?.state)).toBe(true);
    expect(seen?.state).not.toBe(STATE);
    expect(JSON.stringify(seen)).not.toContain('Please approve');
  });

  it('refuses an operation with no renderer, and a renderer that throws or returns anything else', () => {
    expect(() => renderOperation(APPROVAL, registryOf(undefined))).toThrow(
      ApprovalRenderError
    );
    const refused = [
      () => {
        throw new Error('broken');
      },
      () => 'Rotate',
      () => ({ title: '' }),
      () => ({ title: 'Rotate', html: '<b>x</b>' }),
      () => ({ title: 'Rotate', fields: [{ label: 'Key', value: 3 }] }),
      () => ({
        title: 'Rotate',
        fields: [{ label: 'Key', value: 'k', markup: '<i>' }],
      }),
      () => ({
        title: 'Rotate',
        fields: Array.from({ length: DISPLAY_LIMITS.fields + 1 }, () => ({
          label: 'a',
          value: 'b',
        })),
      }),
    ];
    for (const render of refused) {
      expect(() =>
        renderOperation(
          APPROVAL,
          registryOf(render as unknown as AdminOperation['render'])
        )
      ).toThrow(ApprovalRenderError);
    }
  });
});

// Issue #902: a value a change replaces (`before`, ADR-020 §5) is shown from
// the state the approval is filed against, whose version it binds, never
// from the request.
describe('the value a change replaces (#902)', () => {
  /** A request whose body claims what the stored value is. */
  const CLAIMING: RenderableApproval = {
    ...APPROVAL,
    request: {
      ...APPROVAL.request,
      body: { comment: 'new', before: 'forged by the requester' },
    },
    reason: 'the stored comment is forged by the requester',
    state: { comment: 'stored' },
  };

  /** A renderer that shows the comment beside the value it replaces, from `from`. */
  const comparing = (from: 'state' | 'body') => (request: RenderInput) => {
    const body = request.body as { comment: string; before?: string };
    const state = request.state as { comment: string } | undefined;
    return {
      title: 'Change the comment',
      fields: [
        {
          label: 'Comment',
          value: body.comment,
          before:
            from === 'state'
              ? (state?.comment ?? '(no state)')
              : String(body.before),
        },
      ],
    };
  };

  // Acceptance criterion: a renderer that sets `before` gets the loaded
  // state, and a requester-supplied value cannot appear as `before`.
  it('gives the renderer of an operation that reads state the state it was filed against, and shows its value as before', () => {
    const display = renderOperation(CLAIMING, registryOf(comparing('state')));
    expect(display.fields).toEqual([
      { label: 'Comment', value: 'new', before: 'stored' },
    ]);
    expect(display.fields.map((field) => field.before).join(' ')).not.toContain(
      'forged'
    );
  });

  it('files nothing for an operation that reads no state whose renderer shows a before', () => {
    // Without a state, a `before` could only repeat the request: here, the
    // value its body claims is stored.
    for (const from of ['body', 'state'] as const) {
      expect(
        () => renderOperation(CLAIMING, registryOf(comparing(from), false)),
        from
      ).toThrow(/reads no state/);
    }
    // A state handed in beside such an operation is not one its approval
    // binds: the renderer never gets it.
    let seen: RenderInput | undefined;
    renderOperation(
      CLAIMING,
      registryOf((request) => {
        seen = request;
        return { title: 'Change the comment' };
      }, false)
    );
    expect(seen !== undefined && 'state' in seen).toBe(false);
  });

  it('counts a before the field inherits, and not one left undefined', () => {
    const inherited = () => ({
      title: 'Change the comment',
      fields: [
        Object.assign(Object.create({ before: 'stored' }), {
          label: 'Comment',
          value: 'new',
        }),
      ],
    });
    expect(() =>
      renderOperation(CLAIMING, registryOf(inherited, false))
    ).toThrow(/reads no state/);
    const unset = () => ({
      title: 'Change the comment',
      fields: [{ label: 'Comment', value: 'new', before: undefined }],
    });
    expect(renderOperation(CLAIMING, registryOf(unset, false)).fields).toEqual([
      { label: 'Comment', value: 'new' },
    ]);
  });

  it('files nothing for an operation that reads state when no state was read', () => {
    const unread: RenderableApproval = { ...CLAIMING, state: undefined };
    expect(() =>
      renderOperation(unread, registryOf(comparing('body')))
    ).toThrow(ApprovalRenderError);
  });

  it('shows the fields of an operation that reads no state when none has a before', () => {
    const display = renderOperation(
      CLAIMING,
      registryOf(
        (request) => ({
          title: 'Change the comment',
          fields: [
            {
              label: 'Comment',
              value: (request.body as { comment: string }).comment,
            },
          ],
        }),
        false
      )
    );
    expect(display.fields).toEqual([{ label: 'Comment', value: 'new' }]);
  });
});

describe('the display data an approval stored (#901)', () => {
  const rendered = () => renderOperation(APPROVAL, registryOf(rotate));
  /** `rendered()` as the database hands it back: JSON, not the frozen object. */
  const fromDatabase = () =>
    JSON.parse(JSON.stringify(rendered())) as Record<string, unknown>;

  it('is served as it was rendered at filing, frozen again', () => {
    const served = storedDisplay(fromDatabase());
    expect(served).toEqual(rendered());
    expect(Object.isFrozen(served)).toBe(true);
    expect(Object.isFrozen(served.fields)).toBe(true);
    expect(Object.isFrozen(served.fields[0])).toBe(true);
    expect(
      storedDisplay({ ...fromDatabase(), reason: null }).reason
    ).toBeNull();
  });

  it('refuses a stored value that is not display data, or holds what the display rules escape', () => {
    const stored = fromDatabase();
    const fields = stored['fields'] as Record<string, unknown>[];
    const refused: unknown[] = [
      null,
      'Rotate',
      [],
      { ...stored, html: '<b>x</b>' },
      { ...stored, title: 3 },
      { ...stored, title: `Rotate${RLO}` },
      { ...stored, title: 'x'.repeat(DISPLAY_LIMITS.title + 1) },
      { ...stored, fields: 'none' },
      { ...stored, fields: [{ ...fields[0], markup: '<i>' }] },
      { ...stored, fields: [{ ...fields[0], label: '' }] },
      { ...stored, fields: [{ ...fields[0], value: `k${ZWSP}` }] },
      { ...stored, fields: [{ ...fields[1], before: 7 }] },
      {
        ...stored,
        fields: Array.from(
          { length: DISPLAY_LIMITS.fields + 1 },
          () => fields[0]
        ),
      },
      { ...stored, reason: { type: 'quote', source: 'operation', text: 'x' } },
      {
        ...stored,
        reason: { type: 'quote', source: 'requester', text: `x\n` },
      },
      { ...stored, reason: 'Please approve' },
    ];
    for (const value of refused) {
      expect(() => storedDisplay(value), JSON.stringify(value)).toThrow(
        ApprovalRenderError
      );
    }
  });
});
