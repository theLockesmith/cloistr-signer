import type { VerifiedEvent } from 'nostr-tools/pure';
/**
 * API client for cloistr-signer
 */

import type {
  User,
  LoginRequest,
  LoginResponse,
  RegisterRequest,
  Key,
  CreateKeyRequest,
  ImportKeyRequest,
  KeyPermissions,
  UpdateKeyRequest,
  PendingRequest,
  App,
  FrostKey,
  DashboardStats,
  ApiError,
  FrostUserDkgRound1Request,
  FrostUserDkgRound1Response,
  FrostUserDkgRound2Request,
  FrostUserDkgRound2Response,
  FrostUserDkgFinalizeRequest,
  FrostUserDkgFinalizeResponse,
  FrostUserDkgRecoveryResponse,
  PasskeyRegistrationFinishRequest,
  LightningLinkChallengeResponse,
  LightningLinkStatusResponse,
  LightningKey,
} from '../types/api';

const API_BASE = '/api/v1';

/**
 * An API failure that keeps the server's machine-readable code (e.g.
 * "key_locked", "mfa_required") so pages can act on it, not just show text.
 */
export class ApiRequestError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiRequestError';
    this.status = status;
    this.code = code;
  }
}

class ApiClient {
  private token: string | null = null;

  setToken(token: string | null) {
    this.token = token;
  }

  private async fetch<T>(
    path: string,
    options: RequestInit = {}
  ): Promise<T> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(options.headers as Record<string, string>),
    };

    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }

    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
      credentials: 'include', // Include cookies
    });

    if (!response.ok) {
      const error: ApiError = await response.json().catch(() => ({
        error: `HTTP ${response.status}: ${response.statusText}`,
      }));
      throw new ApiRequestError(error.error, response.status, error.code);
    }

    // Handle empty responses
    const text = await response.text();
    if (!text) return {} as T;

    return JSON.parse(text);
  }

  // Auth endpoints
  async login(data: LoginRequest): Promise<LoginResponse> {
    return this.fetch('/users/login', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async register(data: RegisterRequest): Promise<LoginResponse> {
    return this.fetch('/users/register', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  /** Sign out of this session only; other devices stay signed in. */
  async logout(): Promise<void> {
    return this.fetch('/users/session/logout', { method: 'POST' });
  }

  /** Sign out everywhere: every session, loaded keys, seals and app consents. */
  async logoutEverywhere(): Promise<void> {
    return this.fetch('/users/logout', { method: 'POST' });
  }

  async getMe(): Promise<User> {
    return this.fetch('/users/me');
  }

  // Renews an "until I sign out" sign-in: a fresh token and expiry. 409
  // not_sliding for a fixed-lifetime sign-in.
  async refreshSession(): Promise<{ token: string; expires_at: string }> {
    return this.fetch('/users/session/refresh', { method: 'POST' });
  }

  // Permanently delete the signed-in account (keys, grants, Vault objects).
  // Requires the password, the MFA code if MFA is enabled, and the username
  // typed exactly as confirmation.
  async deleteAccount(password: string, confirm: string, mfaCode?: string): Promise<{ deleted: boolean; retained?: string[] }> {
    return this.fetch('/users/me', {
      method: 'DELETE',
      body: JSON.stringify({ password, confirm, ...(mfaCode ? { mfa_code: mfaCode } : {}) }),
    });
  }

  // Export one of the user's own keys. The value is shown once and must not be
  // cached or stored by the caller.
  async exportKey(
    keyId: string,
    req: { password: string; confirm: string; format: 'nsec' | 'ncryptsec'; mfaCode?: string; exportPassword?: string },
  ): Promise<{ format: string; value: string; pubkey: string; npub: string }> {
    return this.fetch(`/keys/${encodeURIComponent(keyId)}/export`, {
      method: 'POST',
      cache: 'no-store',
      body: JSON.stringify({
        password: req.password,
        confirm: req.confirm,
        format: req.format,
        ...(req.mfaCode ? { mfa_code: req.mfaCode } : {}),
        ...(req.format === 'ncryptsec' ? { export_password: req.exportPassword } : {}),
      }),
    });
  }

  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    return this.fetch('/users/password', {
      method: 'PUT',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    });
  }

  // Passkey (WebAuthn) registration endpoints.
  // The server accepts the auth_token cookie; credentials:'include' is set
  // globally on this.fetch via the RequestInit spread below and via the
  // base fetch wrapper (it always passes credentials:'include').

  /**
   * Begin passkey registration. Returns raw W3C CredentialCreationOptions
   * (the JSON value you pass as `navigator.credentials.create({ publicKey })`
   * after converting challenge / user.id / excludeCredentials[].id from
   * base64url to ArrayBuffer).
   */
  async passkeyRegisterBegin(): Promise<Record<string, unknown>> {
    return this.fetch('/users/passkey/register/begin', { method: 'POST' });
  }

  /**
   * Finish passkey registration. `name` is the user-supplied label for the
   * new credential. `body` is the serialised PublicKeyCredential from the
   * browser (rawId, id, type, and response.attestationObject +
   * response.clientDataJSON encoded as base64url strings).
   */
  async passkeyRegisterFinish(
    name: string,
    body: PasskeyRegistrationFinishRequest,
  ): Promise<{ success: boolean }> {
    return this.fetch(
      `/users/passkey/register/finish?name=${encodeURIComponent(name)}`,
      { method: 'POST', body: JSON.stringify(body) },
    );
  }

  // Key endpoints
  async listKeys(): Promise<Key[]> {
    return this.fetch('/keys');
  }

  async getKey(id: string): Promise<Key> {
    return this.fetch(`/keys/${id}`);
  }

  async createKey(data: CreateKeyRequest): Promise<Key> {
    return this.fetch('/keys', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  /**
   * Approve a client-initiated nostrconnect:// URI ("Login With Cloistr").
   * Grants the app signing authority over the selected key. Requires a session
   * and that the authenticated user owns the key.
   */
  async nostrConnect(data: {
    uri: string;
    key_id: string;
  }): Promise<{ success: boolean; app_name?: string; app_url?: string; client_pubkey: string }> {
    return this.fetch('/nostrconnect', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async importKey(data: ImportKeyRequest): Promise<Key> {
    return this.fetch('/keys/import', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async deleteKey(id: string): Promise<void> {
    return this.fetch(`/keys/${id}`, { method: 'DELETE' });
  }

  async updateKeyPermissions(id: string, permissions: KeyPermissions): Promise<Key> {
    return this.fetch(`/keys/${id}/permissions`, {
      method: 'PUT',
      body: JSON.stringify(permissions),
    });
  }

  async updateKey(id: string, fields: UpdateKeyRequest): Promise<Key> {
    return this.fetch(`/keys/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(fields),
    });
  }

  /**
   * Make this key the account's identity key. Exactly one key per account can
   * be primary, so this demotes the previous one.
   *
   * Deliberately a separate call from updateKey: promoting a key changes the
   * pubkey that identifies you across Cloistr and the only key that can
   * authorise an nsec password recovery, so it must never ride along with a
   * rename or a relay edit.
   */
  async setPrimaryKey(id: string): Promise<{ id: string; pubkey: string; is_primary: boolean }> {
    return this.fetch(`/keys/${id}/primary`, { method: 'PUT' });
  }

  async getBunkerUrl(id: string): Promise<{ bunker_uri: string; signer_pubkey: string; relays: string[]; secret?: string }> {
    return this.fetch(`/bunker/${id}`);
  }

  // FROST 2-of-N user-cosigner DKG endpoints (docs/frost-2-of-n-design.md §4.2).
  // The orchestrator in ui/src/lib/frost.ts drives all three; consumers
  // typically call createFrostKey() rather than these directly.
  async frostUserDkgRound1(
    body: FrostUserDkgRound1Request,
  ): Promise<FrostUserDkgRound1Response> {
    return this.fetch('/frost/user-dkg/round1', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async frostUserDkgRound2(
    body: FrostUserDkgRound2Request,
  ): Promise<FrostUserDkgRound2Response> {
    return this.fetch('/frost/user-dkg/round2', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async frostUserDkgFinalize(
    body: FrostUserDkgFinalizeRequest,
  ): Promise<FrostUserDkgFinalizeResponse> {
    return this.fetch('/frost/user-dkg/finalize', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  /** Fetch recovery materials for a FROST key the authenticated user owns.
   * The server decrypts the at-DKG share via the user's Vault token and
   * returns it plus the verification share. Returns 409 if the key
   * predates recovery support (created before P3e-b), 404 if not owned
   * or not found, 424 if Vault is unavailable. */
  async frostUserDkgRecovery(keyId: string): Promise<FrostUserDkgRecoveryResponse> {
    return this.fetch(`/frost/user-dkg/recovery/${encodeURIComponent(keyId)}`);
  }

  /** Register this browser's ephemeral cosign-listener pubkey with the
   * signer. The signer p-tags kind:24135 cosign requests to this
   * pubkey so the browser can filter for them. */
  async frostRegisterCosignListener(ephemeralPubkey: string): Promise<void> {
    return this.fetch('/frost/cosign-listener/register', {
      method: 'POST',
      body: JSON.stringify({ ephemeral_pubkey: ephemeralPubkey }),
    });
  }

  /** P7 Path A: convert an existing Vault-encrypted local key to
   * FROST-user shape. Pubkey preserved. Returns the user share so the
   * browser can immediately store it in IndexedDB. */

  /** P7 Path B round 1 - reserve target pubkey. */
  async frostMigrateBInit(body: { pubkey: string; name: string }): Promise<{
    session_id: string;
    expires_at_unix: number;
  }> {
    return this.fetch('/keys/frost-migrate-b/init', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  /** P7 Path B round 2 - finalize with browser-computed split. */
  async frostMigrateBFinalize(body: {
    session_id: string;
    p_signer_hex: string;
    r_user_hex: string;
    proof: VerifiedEvent;
    relays?: string[];
  }): Promise<{
    key_id: string;
    pubkey: string;
    signer_verification_share_hex: string;
    user_verification_share_hex: string;
  }> {
    return this.fetch('/keys/frost-migrate-b/finalize', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }


  /** P7 Path C / admin direct-sign round 1: begin a FROST signing session
   * for an event the SPA wants to sign with a FROST-user key we own. */
  async frostSignRound1(body: { key_id: string; event_hash_hex: string }): Promise<{
    session_id: string;
    signer_hiding_hex: string;
    signer_binding_hex: string;
  }> {
    return this.fetch('/frost/sign/round1', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  /** P7 Path C / admin direct-sign round 2: send WASM-computed partial +
   * commitment, receive 64-byte BIP-340 signature. */
  async frostSignRound2(body: {
    session_id: string;
    user_hiding_hex: string;
    user_binding_hex: string;
    user_partial_hex: string;
  }): Promise<{ signature_hex: string }> {
    return this.fetch('/frost/sign/round2', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }


  /** P5 share-transfer upload: encrypted ciphertext + salt + iv. */
  async frostShareTransferUpload(body: {
    key_id: string;
    ciphertext_b64: string;
    salt_hex: string;
    iv_hex: string;
  }): Promise<{ session_id: string; expires_at_unix: number }> {
    return this.fetch('/frost/share-transfer/upload', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  /** P5 share-transfer download by session id. Consume-on-read. */
  async frostShareTransferDownload(sessionId: string): Promise<{
    key_id: string;
    pubkey: string;
    ciphertext_b64: string;
    salt_hex: string;
    iv_hex: string;
  }> {
    return this.fetch(`/frost/share-transfer/${encodeURIComponent(sessionId)}`);
  }

  async frostMigratePathA(keyId: string): Promise<{
    key_id: string;
    pubkey: string;
    user_share_hex: string;
    user_verification_share_hex: string;
    signer_verification_share_hex: string;
  }> {
    return this.fetch(`/keys/${encodeURIComponent(keyId)}/frost-migrate`, {
      method: 'POST',
    });
  }


  // Request endpoints
  async listRequests(): Promise<PendingRequest[]> {
    return this.fetch('/requests');
  }

  async approveRequest(id: string): Promise<void> {
    return this.fetch(`/requests/${id}/approve`, { method: 'POST' });
  }

  async rejectRequest(id: string): Promise<void> {
    // The backend route is /deny. It also accepts /reject as an alias for the
    // sake of already-built bundles, but /deny is the real one.
    return this.fetch(`/requests/${id}/deny`, { method: 'POST' });
  }

  // App endpoints
  async listApps(): Promise<App[]> {
    return this.fetch('/apps');
  }

  async revokeApp(id: string): Promise<void> {
    return this.fetch(`/apps/${id}`, { method: 'DELETE' });
  }

  // FROST endpoints
  async listFrostKeys(): Promise<FrostKey[]> {
    return this.fetch('/frost/keys');
  }

  async createFrostKey(name: string, threshold: number, participants: number): Promise<FrostKey> {
    return this.fetch('/frost/keys', {
      method: 'POST',
      body: JSON.stringify({ name, threshold, participants }),
    });
  }

  async joinFrostSession(sessionId: string): Promise<void> {
    return this.fetch(`/frost/sessions/${sessionId}/join`, { method: 'POST' });
  }

  // Stats endpoints
  async getDashboardStats(): Promise<DashboardStats> {
    return this.fetch('/stats');
  }

  // Admin endpoints
  async listUsers(): Promise<User[]> {
    return this.fetch('/admin/users');
  }

  async deleteUser(id: string): Promise<void> {
    return this.fetch(`/admin/users/${id}`, { method: 'DELETE' });
  }

  async toggleUserAdmin(id: string, isAdmin: boolean): Promise<void> {
    return this.fetch(`/admin/users/${id}/admin`, {
      method: 'PUT',
      body: JSON.stringify({ is_admin: isAdmin }),
    });
  }

  // Lightning wallet linking endpoints.

  async lightningLinkChallenge(): Promise<LightningLinkChallengeResponse> {
    return this.fetch('/users/lightning/link/challenge', { method: 'POST' });
  }

  async lightningStatus(sessionId: string): Promise<LightningLinkStatusResponse> {
    return this.fetch(
      `/users/lightning/status?session_id=${encodeURIComponent(sessionId)}`,
    );
  }

  async lightningListKeys(): Promise<LightningKey[]> {
    return this.fetch('/users/lightning/keys');
  }

  async lightningDeleteKey(id: string): Promise<void> {
    return this.fetch(`/users/lightning/keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }
}

export const apiClient = new ApiClient();
export default apiClient;
