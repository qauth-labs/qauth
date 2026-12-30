/**
 * The rules behind the second half of `graphs:check` (#564): what delurio's checker does not hold a
 * domain to yet. Pure functions of the graph files' text; `check.mjs` reads them from disk.
 */
import { keyAt, readYaml } from '@delurio/cli/yaml';

/** A file `delurio extract` writes; every other domain file is a hand-written overlay. */
const GENERATED = /\.generated\.yaml$/;
/** The names #564 lists, on the name with its first letter in upper case, so that `code` is one. */
const SENSITIVE_NAME = /(?:Hash|Secret|Token|Jwk|Code|Password)$|Private/;
/** The keywords of a field's schema that give a value of it. */
const VALUES = ['examples', 'default', 'const', 'enum'];
/** What a field with such a name says when it holds no secret: delurio has no sensitivity for it. */
const NOT_SECRET = /^not secret: \S/;
const SCOPE = /\bqauth:[a-z]+:[a-z]+\b/g;

/** An entry of a map in the files, or nothing where the map is not there. */
const entriesOf = (map) => Object.entries(map ?? {});

/**
 * The files' fields by `<Entity>.<field>`: what the files say of it together, and where it is
 * written first. The files are given generated ones first.
 */
function mergedFields(files) {
  const fields = new Map();
  for (const file of files) {
    for (const [entity, given] of entriesOf(file.data.entities)) {
      for (const [field, schema] of entriesOf(given?.fields)) {
        const name = `${entity}.${field}`;
        const known = fields.get(name) ?? {
          field,
          file,
          path: ['entities', entity, 'fields', field],
        };
        fields.set(name, { ...known, schema: { ...known.schema, ...schema } });
      }
    }
  }
  return fields;
}

/** The secrets among `names` that a string of `value`, at any depth, points at as `<Entity>.<field>`. */
function pointedAt(value, names) {
  if (typeof value === 'string') {
    return (value.match(/\b[A-Z]\w*\.\w+/g) ?? []).filter((name) =>
      names.has(name)
    );
  }
  if (typeof value !== 'object' || value === null) return [];
  return Object.values(value).flatMap((child) => pointedAt(child, names));
}

/**
 * The names of the secret fields of a domain, `<Entity>.<field>`, sorted. `domain` is as in
 * {@link findingsOf}.
 */
export function secretsOf(domain) {
  return [...mergedFields(parse(domain))]
    .filter(([, { schema }]) => schema.sensitivity === 'credential')
    .map(([name]) => String(name))
    .sort();
}

/** The domain's files with their YAML read, the generated ones first. */
function parse(domain) {
  return domain
    .map(({ file, text }) => ({ file, text, data: readYaml(text) ?? {} }))
    .sort(
      (a, b) => Number(GENERATED.test(b.file)) - Number(GENERATED.test(a.file))
    );
}

/**
 * Every way the graphs break a rule, as GNU error lines like delurio's own.
 *
 * `domain` holds the `kind: domain` files of graphs/domain and `graphs` the flow.yaml and ui.yaml
 * files, each `{ file, text }`.
 *
 * - `overlay-unknown`: an overlay gives an entity or a field that no generated file has. An entity
 *   with no table is written whole, with the `required` a generated entity always gives.
 * - `secret-projected`: a field of `sensitivity: credential` is where a value leaves the server: in
 *   a policy's `read`, an example of the entity or of the field, a node that shows it (`holds`, or a
 *   placeholder of its words), or a response, which is a flow's `response` and the `result` and
 *   refusals of an action others call.
 * - `sensitivity-missing`: a field whose name reads like a secret's is neither `credential` nor says,
 *   in its `note`, `not secret: <why>`. Another sensitivity alone is not enough: no rule here holds
 *   an `internal` value to anything.
 * - `scope-unknown`: a policy of a declared actor names no scope that the actor's note lists.
 */
export function findingsOf({ domain, graphs }) {
  const files = parse(domain);
  const fields = mergedFields(files);
  const secrets = new Set(secretsOf(domain));
  const found = [];
  const report = ({ file, text }, path, rule, message) => {
    const { line, column } = keyAt(text, path.map(String));
    found.push(`${file}:${line}:${column}: error: ${message} [${rule}]`);
  };

  const generated = new Map();
  for (const { file, data } of files) {
    if (!GENERATED.test(file)) continue;
    for (const [entity, given] of entriesOf(data.entities)) {
      const known = generated.get(entity) ?? [];
      generated.set(
        entity,
        new Set([...known, ...Object.keys(given?.fields ?? {})])
      );
    }
  }
  const actors = Object.assign({}, ...files.map(({ data }) => data.actors));

  for (const source of files) {
    const { data } = source;
    for (const [entity, given] of entriesOf(data.entities)) {
      const path = ['entities', entity];
      const known = generated.get(entity);
      if (known === undefined && given?.required === undefined) {
        report(
          source,
          path,
          'overlay-unknown',
          `no table generates the entity ${entity}`
        );
      }
      for (const [field, schema] of entriesOf(given?.fields)) {
        const at = [...path, 'fields', field];
        if (known !== undefined && !known.has(field)) {
          report(
            source,
            at,
            'overlay-unknown',
            `no column generates ${entity}.${field}`
          );
        }
        // A column's own default, which the code gives, is no value that was written here.
        if (GENERATED.test(source.file) || !secrets.has(`${entity}.${field}`))
          continue;
        for (const key of VALUES.filter((of) => schema?.[of] !== undefined)) {
          const message = `${key} gives a value of the secret ${entity}.${field}`;
          report(source, [...at, key], 'secret-projected', message);
        }
      }
      for (const [index, example] of entriesOf(given?.examples)) {
        for (const field of Object.keys(example ?? {})) {
          if (!secrets.has(`${entity}.${field}`)) continue;
          const at = [...path, 'examples', index, field];
          report(
            source,
            at,
            'secret-projected',
            `an example gives the secret ${entity}.${field}`
          );
        }
      }
    }
    for (const [index, policy] of entriesOf(data.policies)) {
      const path = ['policies', index];
      for (const [place, name] of entriesOf(policy.read)) {
        // `Client.clientSecretHash`, or `clientSecretHash` alone.
        const secret = [...secrets].find(
          (of) => of === name || of.split('.')[1] === name
        );
        if (secret === undefined) continue;
        const at = [...path, 'read', place];
        report(
          source,
          at,
          'secret-projected',
          `a policy lets ${policy.actor} read ${secret}`
        );
      }
      const scopes = actors[policy.actor]?.note?.match(SCOPE);
      if (
        actors[policy.actor] !== undefined &&
        !scopes?.includes(policy.needs)
      ) {
        const message = `the actor ${policy.actor} holds no scope ${policy.needs}`;
        report(source, [...path, 'needs'], 'scope-unknown', message);
      }
    }
    for (const [name, action] of entriesOf(data.actions)) {
      if (action?.route === undefined && action?.serverFn === undefined)
        continue;
      for (const key of ['result', 'refusals']) {
        for (const secret of pointedAt(action[key], secrets)) {
          const at = ['actions', name, key];
          report(
            source,
            at,
            'secret-projected',
            `the answer of ${name} gives ${secret}`
          );
        }
      }
    }
  }

  for (const [name, { field, file, path, schema }] of fields) {
    if (!SENSITIVE_NAME.test(field[0].toUpperCase() + field.slice(1))) continue;
    if (
      schema.sensitivity === 'credential' ||
      NOT_SECRET.test(schema.note ?? '')
    )
      continue;
    const message = `${name} reads like a secret: it is \`sensitivity: credential\`, or its note says \`not secret: <why>\``;
    report(file, path, 'sensitivity-missing', message);
  }

  for (const graph of graphs) {
    // Reading every graph takes seconds, and few name a secret.
    if (![...secrets].some((name) => graph.text.includes(name))) continue;
    const data = readYaml(graph.text) ?? {};
    for (const [id, node] of entriesOf(data.nodes)) {
      // A field takes the value that is typed into it; one drawn with a value shows it.
      const shows =
        node.type !== 'field' || (node.value ?? { literal: '' }).literal !== '';
      if (shows && secrets.has(node.holds)) {
        report(
          graph,
          ['nodes', id, 'holds'],
          'secret-projected',
          `${id} shows ${node.holds}`
        );
      }
      for (const key of ['name', 'text', 'value']) {
        for (const secret of pointedAt(node[key], secrets)) {
          report(
            graph,
            ['nodes', id, key],
            'secret-projected',
            `${id} shows ${secret}`
          );
        }
      }
    }
    for (const [id, state] of entriesOf(data.states)) {
      for (const secret of pointedAt(state?.response, secrets)) {
        const at = ['states', id, 'response'];
        report(
          graph,
          at,
          'secret-projected',
          `the response of ${id} gives ${secret}`
        );
      }
    }
  }
  return found;
}
