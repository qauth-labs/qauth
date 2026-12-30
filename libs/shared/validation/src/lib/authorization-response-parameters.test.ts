import { describe, expect, it } from 'vitest';

import {
  AUTHORIZATION_RESPONSE_PARAMETERS,
  authorizationResponseParameterIn,
} from './authorization-response-parameters';

describe('authorizationResponseParameterIn (#929)', () => {
  it.each(AUTHORIZATION_RESPONSE_PARAMETERS)(
    'finds %s in the query',
    (name) => {
      expect(
        authorizationResponseParameterIn(`https://app.example/cb?${name}=x`)
      ).toBe(name);
    }
  );

  it('finds the parameter among others, on every kind of redirect URI', () => {
    expect(
      authorizationResponseParameterIn('https://app.example/cb?tab=1&state=a')
    ).toBe('state');
    expect(
      authorizationResponseParameterIn('http://127.0.0.1:8080/cb?iss=x')
    ).toBe('iss');
    expect(
      authorizationResponseParameterIn('com.example.app:/cb?error=e')
    ).toBe('error');
    expect(
      authorizationResponseParameterIn(
        'cursor://anysphere.cursor-mcp/cb?code=1'
      )
    ).toBe('code');
  });

  it('names the first one the query carries', () => {
    expect(
      authorizationResponseParameterIn('https://app.example/cb?error=e&code=1')
    ).toBe('error');
  });

  it('finds a parameter without a value, or with an empty one', () => {
    expect(
      authorizationResponseParameterIn('https://app.example/cb?code')
    ).toBe('code');
    expect(
      authorizationResponseParameterIn('https://app.example/cb?state=')
    ).toBe('state');
  });

  it('reads a name as a client does, percent-decoded', () => {
    expect(
      authorizationResponseParameterIn('https://app.example/cb?%63ode=1')
    ).toBe('code');
    expect(
      authorizationResponseParameterIn('https://app.example/cb?error%5Furi=x')
    ).toBe('error_uri');
  });

  it('accepts a query of other parameters, and a value that only reads like one', () => {
    for (const uri of [
      'https://app.example/cb',
      'https://app.example/cb?',
      'https://app.example/cb?tab=1',
      'https://app.example/cb?CODE=1&codes=2&my_state=3',
      'https://app.example/cb?next=code%3D1',
      'https://app.example/code/state/cb',
    ]) {
      expect(authorizationResponseParameterIn(uri), uri).toBeUndefined();
    }
  });

  it('leaves a URI that does not parse to the rule that refuses it', () => {
    expect(
      authorizationResponseParameterIn('not a url?code=1')
    ).toBeUndefined();
  });
});
