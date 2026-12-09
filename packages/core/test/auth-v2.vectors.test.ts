import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ACCOUNT_LOGIN_ROW,
  AUDIENCE_API,
  AUDIENCE_FORUM,
  AccountKeys,
  HEADER_SESSION,
  HEADER_TAG,
  SDK_CLIENT_LABEL,
  SESSION_RENEW_MARGIN_SECS,
  SESSION_TTL_SECS,
  SessionCredential,
  type TrustAnchorKey,
  WarrenAuthV2Error,
  decodePublicKey,
  evaluateSignatureSet,
  isCountableClientLabel,
  loginMessage,
  parseAuthRefusal,
  parseSessionGrant,
  requestMessage,
  sessionHeaders,
  sigSuiteByTextId,
  signLogin,
  signatureSetFromJson,
} from '../src/index.js';
import { synth } from './fixtures/synth.js';

/** Replays `vectors/auth_v2.json`: the login, the session grant and the request tag. */
const vectorsPath = (name: string) =>
  fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url));
const auth = JSON.parse(readFileSync(vectorsPath('auth_v2.json'), 'utf8'));
const accountKeys = JSON.parse(readFileSync(vectorsPath('account_keys_v1.json'), 'utf8'));

const NOW = 1_800_000_000;

function login(name: string) {
  const found = auth.logins.find((c: { name: string }) => c.name === name);
  if (!found) throw new Error(`no vector ${name}`);
  return found;
}

function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function anchorKeys(keySet: {
  keys: { alg: string; purpose: string; public_key_hex: string }[];
}): TrustAnchorKey[] {
  return keySet.keys.map((k) => ({
    key: decodePublicKey(sigSuiteByTextId(k.alg)!.id, hexToBytes(k.public_key_hex)),
    purpose: k.purpose as TrustAnchorKey['purpose'],
  }));
}

/** Whether `signatures` (the JSON set) cover the login row over `message`. */
function coversLoginRow(
  keys: readonly TrustAnchorKey[],
  message: Uint8Array,
  signatures: unknown,
): boolean {
  const set = signatureSetFromJson(signatures);
  return evaluateSignatureSet(keys, ACCOUNT_LOGIN_ROW, message, set, 'objects') === null;
}

function fieldsOf(request: Record<string, unknown>) {
  return {
    kind: request.kind as string,
    subject: request.subject as string,
    ...(request.device_id !== undefined ? { deviceId: request.device_id as string } : {}),
    audience: request.audience as string,
    timestamp: request.timestamp as number,
    nonceHex: request.nonce_hex as string,
    client: request.client as string,
  };
}

describe('authentication /v2 login (auth_v2.json)', () => {
  it('the_login_message_of_every_vector_login_is_byte_stable', () => {
    const withMessage = auth.logins.filter((c: { message_utf8?: string }) => c.message_utf8);
    expect(withMessage.length).toBe(3);
    for (const c of withMessage) {
      expect(loginMessage(fieldsOf(JSON.parse(c.request_json)))).toBe(c.message_utf8);
    }
  });

  it('a_malformed_login_field_is_refused_before_anything_is_signed', () => {
    const fields = fieldsOf(
      JSON.parse(login('an_account_logs_in_with_its_composite_key').request_json),
    );
    for (const bad of [
      { ...fields, client: 'warren-app/1.2.0\nx' },
      { ...fields, nonceHex: '00' },
      { ...fields, nonceHex: 'AB'.repeat(16) },
      { ...fields, subject: '' },
      { ...fields, audience: 'a'.repeat(129) },
      { ...fields, client: 'warren app/1.2.0' },
    ]) {
      expect(() => loginMessage(bad)).toThrow(WarrenAuthV2Error);
    }
  });

  it('an_account_login_is_the_vector_request_byte_for_byte', () => {
    const v = login('an_account_logs_in_with_its_composite_key');
    const keys = AccountKeys.fromWalletSeed(walletSeed(accountKeys.phrases.twenty_four_words));
    const request = signLogin(
      keys,
      {
        kind: 'account',
        subject: keys.address(),
        deviceId: base64url(synth('device-a', 16)),
        audience: AUDIENCE_API,
        timestamp: NOW,
        nonceHex: bytesToHex(synth('login-nonce', 16)),
        client: 'warren-app/1.2.0',
      },
      synth('login-a'),
    );
    expect(JSON.stringify(request)).toBe(v.request_json);
    keys.dispose();
  });

  it('a_login_signed_with_a_fresh_hedge_verifies_against_the_registered_key_set', () => {
    const v = login('an_account_logs_in_with_its_composite_key');
    const keys = AccountKeys.fromWalletSeed(walletSeed(accountKeys.phrases.twenty_four_words));
    const fields = fieldsOf(JSON.parse(v.request_json));
    const request = signLogin(keys, fields);
    expect(JSON.stringify(request)).not.toBe(v.request_json);
    const message = utf8ToBytes(loginMessage(fields));
    const registered = anchorKeys(v.key_set);
    expect(coversLoginRow(registered, message, request.signatures)).toBe(true);
    const tampered = utf8ToBytes(loginMessage({ ...fields, timestamp: NOW + 1 }));
    expect(coversLoginRow(registered, tampered, request.signatures)).toBe(false);
    keys.dispose();
  });

  it('the_login_row_gives_the_account_and_node_logins_their_vector_signature_verdict', () => {
    for (const name of [
      'an_account_logs_in_with_its_composite_key',
      'a_node_logs_in_without_a_device',
      'a_hybrid_only_account_refuses_a_login_signed_by_the_legacy_key_alone',
      'a_login_whose_timestamp_changed_after_signing_is_refused',
      'a_login_whose_device_changed_after_signing_is_refused',
      'a_login_entry_of_an_unknown_suite_is_ignored',
    ]) {
      const v = login(name);
      const request = JSON.parse(v.request_json);
      const covered = coversLoginRow(
        anchorKeys(v.key_set),
        utf8ToBytes(loginMessage(fieldsOf(request))),
        request.signatures,
      );
      expect([name, covered]).toEqual([name, v.verdict === 'valid']);
    }
    const noSuite = JSON.parse(
      login('a_login_whose_entry_names_no_suite_is_malformed').request_json,
    );
    expect(() => signatureSetFromJson(noSuite.signatures)).toThrow();
  });
});

function walletSeed(phrase: string): Uint8Array {
  const derivation = JSON.parse(readFileSync(vectorsPath('key_derivation_v1.json'), 'utf8'));
  const v = derivation.vectors.find((x: { mnemonic: string }) => x.mnemonic === phrase);
  return hexToBytes(v.wallet_seed_hex);
}

/** The server's session key, as `identity_v2_ref.session_key` states it. */
function serverSessionKey(secret: Uint8Array, audience: string, sessionId: Uint8Array): Uint8Array {
  const len = new Uint8Array(8);
  new DataView(len.buffer).setBigUint64(0, BigInt(audience.length));
  return hmac(
    sha256,
    secret,
    concatBytes(utf8ToBytes('warren/auth-session/v2'), len, utf8ToBytes(audience), sessionId),
  );
}

describe('authentication /v2 session (auth_v2.json)', () => {
  const session = auth.session;

  it('the_vector_grant_gives_a_credential_whose_tags_and_headers_are_the_vectors', () => {
    expect(auth.headers).toEqual({
      session: HEADER_SESSION,
      tag: HEADER_TAG,
      timestamp: 'X-Warren-Timestamp',
      nonce: 'X-Warren-Nonce',
    });
    expect(auth.session_ttl_secs).toBe(SESSION_TTL_SECS);
    const credential = SessionCredential.fromGrant(
      parseSessionGrant(session.grant_json),
      AUDIENCE_API,
    );
    expect(credential.expiresAtUnixSecs).toBe(session.expires_at_unix_secs);
    for (const r of session.requests) {
      expect(
        requestMessage(AUDIENCE_API, r.method, r.path, r.timestamp, r.nonce_hex, r.body_utf8),
      ).toBe(r.message_utf8);
      const headers = credential.signRequest(
        r.method,
        r.path,
        r.body_utf8,
        r.timestamp,
        r.nonce_hex,
      );
      expect(Object.fromEntries(sessionHeaders(headers))).toEqual(r.headers);
    }
  });

  it('a_session_credential_of_one_audience_is_refused_at_another', () => {
    const grant = parseSessionGrant(session.grant_json);
    expect(() => SessionCredential.fromGrant(grant, AUDIENCE_FORUM)).toThrow(
      expect.objectContaining({ code: 'wrong_audience' }),
    );
    const refusal = session.refusals.find(
      (r: { name: string }) => r.name === 'a_session_credential_is_refused_on_another_audience',
    );
    const r0 = session.requests[0];
    expect(refusal.tag_hex).toBe(r0.tag_hex);
    const forumKey = serverSessionKey(
      hexToBytes(session.server_secret_hex),
      AUDIENCE_FORUM,
      hexToBytes(session.session_id_hex),
    );
    const forumTag = hmac(
      sha256,
      forumKey,
      utf8ToBytes(
        requestMessage(AUDIENCE_FORUM, r0.method, r0.path, r0.timestamp, r0.nonce_hex, ''),
      ),
    );
    expect(bytesToHex(forumTag)).not.toBe(refusal.tag_hex);
    const apiKey = serverSessionKey(
      hexToBytes(session.server_secret_hex),
      AUDIENCE_API,
      hexToBytes(session.session_id_hex),
    );
    expect(bytesToHex(apiKey)).toBe(session.session_key_hex);
  });

  it('the_session_key_never_shows_in_a_serialization_of_the_credential', () => {
    const credential = SessionCredential.fromGrant(
      parseSessionGrant(session.grant_json),
      AUDIENCE_API,
    );
    const shown = JSON.stringify(credential);
    expect(shown).not.toContain(session.session_key_hex);
    expect(shown).not.toContain('"key"');
    expect(Object.keys(credential)).not.toContain('key');
  });

  it('a_grant_with_a_malformed_id_or_key_is_refused', () => {
    const grant = parseSessionGrant(session.grant_json);
    for (const bad of [
      { ...grant, session_id_hex: grant.session_id_hex.slice(2) },
      { ...grant, session_key_hex: grant.session_key_hex.toUpperCase() },
    ]) {
      expect(() => SessionCredential.fromGrant(bad, AUDIENCE_API)).toThrow(
        expect.objectContaining({ code: 'malformed' }),
      );
    }
    expect(() => parseSessionGrant('{"session_id_hex":1}')).toThrow(WarrenAuthV2Error);
    expect(() => parseSessionGrant('not json')).toThrow(WarrenAuthV2Error);
  });

  it('a_session_is_renewed_from_the_margin_before_its_expiry', () => {
    const credential = SessionCredential.fromGrant(
      parseSessionGrant(session.grant_json),
      AUDIENCE_API,
    );
    const expiry = session.expires_at_unix_secs;
    expect(SESSION_RENEW_MARGIN_SECS).toBe(120);
    expect(credential.needsRenewal(expiry - SESSION_RENEW_MARGIN_SECS - 1)).toBe(false);
    expect(credential.needsRenewal(expiry - SESSION_RENEW_MARGIN_SECS)).toBe(true);
  });

  it('the_refusal_bodies_a_client_acts_on_parse_to_their_codes', () => {
    for (const [name, refusal] of Object.entries(auth.refusals) as [
      string,
      { status: number; body_utf8: string },
    ][]) {
      expect(parseAuthRefusal({ status: refusal.status, body: refusal.body_utf8 })).toBe(name);
    }
    expect(parseAuthRefusal({ status: 403, body: '{"error":"update_required"}' })).toBeUndefined();
    expect(parseAuthRefusal({ status: 401, body: 'nope' })).toBeUndefined();
  });

  it('a_client_label_is_countable_exactly_when_the_server_counts_it_by_name', () => {
    expect(auth.client_labels.length).toBe(7);
    for (const { client, label } of auth.client_labels) {
      expect([client, isCountableClientLabel(client)]).toEqual([client, label !== 'other']);
    }
    expect(isCountableClientLabel(SDK_CLIENT_LABEL)).toBe(true);
  });
});
