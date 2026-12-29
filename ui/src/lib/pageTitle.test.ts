import { describe, expect, it } from 'vitest';

import { pageTitle } from './pageTitle';

describe('pageTitle', () => {
  it('names the page, then the app', () => {
    expect(pageTitle('/keys', true)).toBe('Keys · Cloistr Signer');
    expect(pageTitle('/requests', true)).toBe('Requests · Cloistr Signer');
    expect(pageTitle('/frost', true)).toBe('Threshold keys · Cloistr Signer');
  });

  it('says Welcome when signed out, whatever the address', () => {
    expect(pageTitle('/keys', false)).toBe('Welcome · Cloistr Signer');
  });

  it('falls back to the app name for an unknown page', () => {
    expect(pageTitle('/nope', true)).toBe('Cloistr Signer');
  });
});
