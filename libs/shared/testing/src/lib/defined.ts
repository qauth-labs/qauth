/**
 * TEST SUPPORT — a value the test knows is there, read from where its type
 * says it may be missing: an array index, a record key, a regular
 * expression's group. Throws when it is missing, so the test fails there.
 *
 * Inside `expect(...)`, `?.` is enough when the matcher fails on `undefined`.
 */
export function defined<T>(value: T | undefined): T {
  if (value === undefined)
    throw new Error('The test expected a value here and got undefined');
  return value;
}
