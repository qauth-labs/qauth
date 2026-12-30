import { CONSOLE_ORIGIN } from './render';

/**
 * TEST SUPPORT: a response of the console as the flow graphs write one (`response` of a state, delurio's
 * SPEC.md §2): its status, its headers under the names a graph gives them (`Content-Type`), a `Location` of
 * the console as its path, and its body, read when it is JSON.
 */
export async function flowAnswer(response: Response) {
  const headers = Object.fromEntries(
    [...response.headers].map(([name, value]) => [
      name.replace(/(^|-)[a-z]/g, (start) => start.toUpperCase()),
      name === 'location' && value.startsWith(`${CONSOLE_ORIGIN}/`)
        ? value.slice(CONSOLE_ORIGIN.length)
        : value,
    ])
  );
  const text = await response.text();
  const json = (response.headers.get('content-type') ?? '').includes('json');
  return {
    status: response.status,
    headers,
    body: json ? (JSON.parse(text) as Record<string, unknown>) : text,
  };
}
