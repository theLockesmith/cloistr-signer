import { finalizeEvent, type VerifiedEvent } from 'nostr-tools/pure';
import { hexToBytes } from 'nostr-tools/utils';

/**
 * Signs an import session with the key being imported, which is how the signer
 * knows this browser holds it (verifyImportProof in
 * internal/api/frost_migrate_b.go). The event is never published.
 */
export function importProof(nsecHex: string, sessionId: string): VerifiedEvent {
  return finalizeEvent(
    {
      kind: 27235,
      created_at: Math.floor(Date.now() / 1000),
      tags: [
        ['challenge', sessionId],
        ['action', 'frost-migrate-b'],
      ],
      content: '',
    },
    hexToBytes(nsecHex),
  );
}
