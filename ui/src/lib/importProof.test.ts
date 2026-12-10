import { describe, expect, it } from 'vitest';
import { generateSecretKey, getPublicKey, verifyEvent } from 'nostr-tools/pure';
import { bytesToHex } from 'nostr-tools/utils';
import { importProof } from './importProof';

describe('importProof', () => {
  it('is a valid signature by the key over this session and purpose', () => {
    const sk = generateSecretKey();
    const ev = importProof(bytesToHex(sk), 'session-1');
    // Through JSON, as it is sent: verifyEvent trusts a cached flag otherwise.
    expect(verifyEvent(JSON.parse(JSON.stringify(ev)))).toBe(true);
    expect(ev.pubkey).toBe(getPublicKey(sk));
    expect(ev.kind).toBe(27235);
    expect(ev.tags).toEqual([
      ['challenge', 'session-1'],
      ['action', 'frost-migrate-b'],
    ]);
  });
});
