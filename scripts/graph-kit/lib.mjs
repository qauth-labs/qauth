/**
 * The comparison behind `graphs:kit-check` (#561): what delurio says each node of a screen must
 * expose, against the accessibility tree a browser built of the drawn screen. It is a pure function
 * of the two, so its test needs no browser; `check.mjs` draws the screens and reads the tree.
 */

/** The names Chromium gives a role that WAI-ARIA 1.2 names otherwise. */
const ARIA_NAME = { image: 'img' };

/** Roles of a control: what stands for a `native` node, which has a kind of input instead of a role. */
const CONTROL_ROLES = new Set([
  'button',
  'checkbox',
  'combobox',
  'link',
  'option',
  'radio',
  'searchbox',
  'spinbutton',
  'textbox',
]);

/** One line of words: what a name and a text are compared as. */
export function words(value) {
  return (value ?? '').replace(/\s+/g, ' ').trim();
}

/** A DOM node's attributes (`[name, value, name, value, …]` in the DevTools protocol) as a map. */
function attributesOf(node) {
  const map = new Map();
  for (let i = 0; i < (node.attributes?.length ?? 0); i += 2) {
    map.set(node.attributes[i], node.attributes[i + 1]);
  }
  return map;
}

/**
 * The elements the drawn page marks with a node of the graph, by state and node id, in the order of
 * the page. Each holds the DOM nodes that are its own: those inside it, up to an element that is
 * marked with another node, such as the items of a list.
 */
export function drawnElements(domNodes) {
  const children = new Map();
  for (const node of domNodes) {
    if (node.parentId === undefined) continue;
    if (!children.has(node.parentId)) children.set(node.parentId, []);
    children.get(node.parentId).push(node);
  }
  const drawn = new Map();
  const walk = (node, state, owner) => {
    const attributes = attributesOf(node);
    const inState = attributes.get('data-state') ?? state;
    let own = owner;
    const id = attributes.get('data-node');
    if (id !== undefined) {
      own = { ids: [], texts: [] };
      const key = `${inState} ${id}`;
      if (!drawn.has(key)) drawn.set(key, []);
      drawn.get(key).push(own);
    }
    if (own !== undefined) {
      own.ids.push(node.backendNodeId);
      if (node.nodeType === 3)
        own.texts.push({ id: node.backendNodeId, value: node.nodeValue });
    }
    for (const child of children.get(node.nodeId) ?? [])
      walk(child, inState, own);
  };
  for (const node of domNodes)
    if (node.parentId === undefined) walk(node, undefined, undefined);
  return drawn;
}

/** The accessibility tree's exposed nodes, by the DOM node each stands for. */
function exposedNodes(axNodes) {
  const exposed = new Map();
  for (const node of axNodes) {
    if (node.ignored || node.backendDOMNodeId === undefined) continue;
    const role = node.role?.value;
    exposed.set(node.backendDOMNodeId, {
      role: ARIA_NAME[role] ?? role,
      name: words(node.name?.value),
      disabled: (node.properties ?? []).some(
        (property) =>
          property.name === 'disabled' && property.value?.value === true
      ),
    });
  }
  return exposed;
}

/**
 * Every way the drawn screens differ from the graph: `{ state, id, rule, message }`.
 *
 * `expected` is delurio's (`renderCheckScreens`), `nodes` the graph's `nodes` of ui.yaml, `textsOf`
 * the words delurio gives a node (`nodeTexts`), and `domNodes` and `axNodes` the DevTools protocol's
 * `DOM.getFlattenedDocument` and `Accessibility.getFullAXTree`.
 *
 * - `kit-role`: no element of the node has its role. A plain text has none to hold; a control must
 *   have one, or say which `native` control it is.
 * - `kit-name`: the element's accessible name is not the node's. A control always has one. WAI-ARIA
 *   names an alert or a paragraph by no words of its own, so one whose name is what it says is held
 *   to its words.
 * - `kit-text`: what the accessibility tree reads of the node is not its words: they are missing, or
 *   hidden from it. Where a control or a heading is named by its words, `kit-name` holds them.
 * - `kit-disabled`: it is enabled where the graph disables it, or the other way round.
 */
export function mismatches({ expected, nodes, textsOf, domNodes, axNodes }) {
  const drawn = drawnElements(domNodes);
  const exposed = exposedNodes(axNodes);
  const found = [];
  for (const want of expected) {
    const node = nodes[want.id];
    const report = (rule, message) =>
      found.push({ state: want.state, id: want.id, rule, message });
    const element = drawn.get(`${want.state} ${want.id}`)?.[want.index];
    if (element === undefined) {
      report('kit-role', 'it is not on the drawn screen');
      continue;
    }
    const control = node.type === 'action' || node.type === 'field';
    if (control && !want.roleGiven && want.native === undefined) {
      report(
        'kit-role',
        'the graph gives the control neither a role nor a native kind'
      );
      continue;
    }
    const texts = textsOf(want.id);
    const says = words(texts[want.index] ?? texts[0]);
    const reads = words(
      element.texts
        .map(({ id, value }) => (exposed.has(id) ? value : ''))
        .join('')
    );
    // A field's name is its label, which delurio gives among its texts. It gives no name where the
    // graph leaves it open, such as a table named by one of two messages.
    const name = words(want.name ?? (control ? says : undefined));
    const namedByContent = control || want.role === 'heading';
    const heldByName = namedByContent && name === says;
    if (says !== '' && !heldByName && want.role !== 'img' && reads !== says) {
      report('kit-text', `it reads "${reads}"; the graph says "${says}"`);
    }
    // The type of a node with no role of its own is no role of WAI-ARIA when it is a text.
    if (want.role === 'text') continue;

    const own = element.ids.flatMap((id) => exposed.get(id) ?? []);
    const candidates = own.filter((ax) =>
      want.roleGiven ? ax.role === want.role : CONTROL_ROLES.has(ax.role)
    );
    const what = want.roleGiven ? want.role : want.native;
    if (candidates.length === 0) {
      const roles = [...new Set(own.map((ax) => ax.role))].join(', ') || 'none';
      report(
        'kit-role',
        `no element of it has the role ${what}; it exposes ${roles}`
      );
      continue;
    }
    if (control && name === '') {
      report('kit-name', 'the graph gives the control no accessible name');
      continue;
    }
    if (
      name !== '' &&
      !candidates.some((ax) => ax.name === name) &&
      (namedByContent || name !== says)
    ) {
      const drawnName =
        candidates[0].name === ''
          ? 'has no accessible name'
          : `is named "${candidates[0].name}"`;
      report(
        'kit-name',
        `the drawn ${what} ${drawnName}; the graph expects "${name}"`
      );
    }
    if (candidates.every((ax) => ax.disabled !== want.disabled)) {
      report(
        'kit-disabled',
        want.disabled
          ? `the drawn ${what} is enabled where the graph disables it`
          : `the drawn ${what} is disabled where the graph does not`
      );
    }
  }
  return found;
}

/** The findings of one graph as GNU error lines, each once with every state it is found in. */
export function errorLines(file, source, findings) {
  const lines = source.split('\n');
  const grouped = new Map();
  for (const { state, id, rule, message } of findings) {
    const key = JSON.stringify([id, rule, message]);
    if (!grouped.has(key)) grouped.set(key, { id, rule, message, states: [] });
    const { states } = grouped.get(key);
    if (state !== undefined && !states.includes(state)) states.push(state);
  }
  return [...grouped.values()].map(({ id, rule, message, states }) => {
    const line =
      id === undefined
        ? 0
        : lines.findIndex((text) => text.startsWith(`  ${id}:`));
    const where = states.length === 0 ? '' : ` (${states.join(', ')})`;
    const what = id === undefined ? message : `${id}: ${message}`;
    return `${file}:${Math.max(line, 0) + 1}:${id === undefined ? 1 : 3}: error: ${what}${where} [${rule}]`;
  });
}
