import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex } from '@noble/hashes/utils';
import {
  PolicyRow,
  SIG_POLICY_HYBRID,
  SIG_POLICY_HYBRID_WITH_HASH_ANCHOR,
  SIG_SUITE_ACCOUNT_HASH_ANCHOR,
  SIG_SUITE_FROZEN_FORMATS,
  SIG_SUITE_WALLET,
} from '../crypto/sig-registry.js';
import {
  type CompositeKey,
  HOLDER_SEED_LEN,
  type SignaturePublicKey,
  anchorPublicKeyFromMaterial,
  compositeKeyFromMaterial,
  compositeSign,
  decodePublicKey,
  deriveKeyMaterial,
  keyIdOf,
  wipeCompositeKey,
} from '../crypto/signature.js';
import { type SignatureEntry, type TrustAnchorKey, signatureSetMessage } from '../crypto/sigset.js';
import { encodeSignedSuccession, encodeSuccessionStatement } from '../crypto/succession.js';
import { type WarrenKeyPair, keyPairFromSeed } from './derivation.js';
import { encodeAddress } from './ss58.js';

/** The key class an account's keys derive under (`warren/identity/v1`). */
const ACCOUNT_KEY_CLASS = 'identity';

/** The holder kind of an account, as the `/v2` requests name it. */
export const ACCOUNT_KIND = 'account';

/**
 * The row a login, a device revocation or any other object of an account is
 * verified under: the wallet composite, alone (warren-contract
 * `HolderKind::login_row`).
 */
export const ACCOUNT_LOGIN_ROW: PolicyRow = PolicyRow.of(
  SIG_POLICY_HYBRID,
  [SIG_SUITE_WALLET.id],
  [SIG_SUITE_WALLET.id],
);

/**
 * The row a succession of an account's key set is verified under: the
 * wallet composite and the account's hash-based anchor together
 * (warren-contract `HolderKind::succession_row`).
 */
export const ACCOUNT_SUCCESSION_ROW: PolicyRow = PolicyRow.of(
  SIG_POLICY_HYBRID_WITH_HASH_ANCHOR,
  [SIG_SUITE_WALLET.id, SIG_SUITE_ACCOUNT_HASH_ANCHOR.id],
  [SIG_SUITE_WALLET.id, SIG_SUITE_ACCOUNT_HASH_ANCHOR.id],
);

/** The signature set entry of `signature` by `key`. */
function entryOf(key: SignaturePublicKey, signature: Uint8Array): SignatureEntry {
  return { alg: { kind: 'known', id: key.alg }, keyId: keyIdOf(key), signature };
}

/**
 * A key holder's key set as a client holds it: its address and its keys,
 * generation 1 for a set that was only registered.
 */
export interface KeySet {
  readonly kind: string;
  /** The holder's address (`wb...` or `wq...`). Keep it out of every log. */
  readonly subject: string;
  /** The 32 bytes the address carries. */
  readonly accountId: Uint8Array;
  readonly generation: number;
  readonly keys: readonly TrustAnchorKey[];
}

/** `POST /v2/keys/register` and `POST /v2/keys/succession` body. */
export interface KeyStatementRequest {
  kind: string;
  subject: string;
  /** The signed statement, lowercase hex. */
  statement_hex: string;
}

/** Answer of an applied, or already held, {@link KeyStatementRequest}. */
export interface KeySetAnswer {
  generation: number;
}

/**
 * The keys of an account, derived from its 32-byte wallet seed as
 * `vectors/key_derivation_v1.json` freezes them: the legacy Ed25519 address
 * key (the `wb...` address), the `MLDSA65-Ed25519-SHA512` login key, and the
 * SLH-DSA-SHA2-192s account anchor that only signs successions.
 *
 * The login key is expanded on first use; the anchor's public key, a slow
 * hash-based key generation, only when a registration needs it. Call
 * {@link AccountKeys.dispose} when done: it zeroizes every secret it holds.
 */
export class AccountKeys {
  // Runtime-private (#), so no serialization or inspection of the object
  // shows a secret byte.
  readonly #pair: WarrenKeyPair;
  readonly #loginMaterial: Uint8Array;
  readonly #anchorMaterial: Uint8Array;
  #login: CompositeKey | undefined;
  #anchorPublic: Uint8Array | undefined;
  #disposed = false;

  private constructor(seed32: Uint8Array) {
    this.#pair = keyPairFromSeed(seed32);
    this.#loginMaterial = deriveKeyMaterial(seed32, ACCOUNT_KEY_CLASS, SIG_SUITE_WALLET, 'objects');
    this.#anchorMaterial = deriveKeyMaterial(
      seed32,
      ACCOUNT_KEY_CLASS,
      SIG_SUITE_ACCOUNT_HASH_ANCHOR,
      'succession_only',
    );
  }

  /** The keys, unless {@link dispose} wiped them: a wiped key must never sign. */
  #live(): this {
    if (this.#disposed) throw new Error('the account keys were disposed');
    return this;
  }

  /** Derives the account keys of a 32-byte wallet seed, which the caller keeps and wipes. */
  static fromWalletSeed(seed32: Uint8Array): AccountKeys {
    if (seed32.length !== HOLDER_SEED_LEN) throw new RangeError('a wallet seed is 32 bytes');
    return new AccountKeys(seed32);
  }

  /** The 32-byte Ed25519 address key. */
  addressPublicKey(): Uint8Array {
    return this.#pair.publicKey.slice();
  }

  /**
   * The Ed25519 address key pair that signs `/v1` requests. The pair itself,
   * not a copy: {@link dispose} wipes it.
   */
  addressKeyPair(): WarrenKeyPair {
    return this.#live().#pair;
  }

  /** The account's `wb...` address. */
  address(): string {
    return encodeAddress(this.#pair.publicKey);
  }

  #loginKey(): CompositeKey {
    this.#login ??= compositeKeyFromMaterial(this.#live().#loginMaterial);
    return this.#login;
  }

  /** The 1984-byte composite login key. */
  loginPublicKey(): Uint8Array {
    return this.#loginKey().publicKey.slice();
  }

  /** The 48-byte account anchor key. Slow the first time. */
  anchorPublicKey(): Uint8Array {
    this.#anchorPublic ??= anchorPublicKeyFromMaterial(this.#live().#anchorMaterial);
    return this.#anchorPublic.slice();
  }

  /** The key set a registration names: the login key, then the anchor. */
  keySet(): KeySet {
    this.#live();
    return {
      kind: ACCOUNT_KIND,
      subject: this.address(),
      accountId: this.addressPublicKey(),
      generation: 1,
      keys: [
        { key: decodePublicKey(SIG_SUITE_WALLET.id, this.loginPublicKey()), purpose: 'objects' },
        {
          key: decodePublicKey(SIG_SUITE_ACCOUNT_HASH_ANCHOR.id, this.anchorPublicKey()),
          purpose: 'succession_only',
        },
      ],
    };
  }

  /**
   * One signature-set entry of the login key over `body`, hedged with `hedge`
   * (fresh CSPRNG bytes when absent).
   */
  signObject(body: Uint8Array, hedge?: Uint8Array): SignatureEntry {
    const key = this.#live().#loginKey();
    return entryOf(
      { alg: SIG_SUITE_WALLET.id, bytes: key.publicKey },
      compositeSign(key, signatureSetMessage(body), hedge),
    );
  }

  /**
   * The registration of the `wb...` address: the succession statement at
   * generation 1 naming {@link keySet}, signed by the address key (Ed25519,
   * the legacy row) and by the login key (its proof of possession), in that
   * order. `loginHedge` is for replaying the vectors; leave it out otherwise.
   */
  registration(loginHedge?: Uint8Array): KeyStatementRequest {
    const set = this.keySet();
    const statement = encodeSuccessionStatement({
      subject: set.accountId,
      generation: 1,
      keys: set.keys,
    });
    const addressEntry = entryOf(
      { alg: SIG_SUITE_FROZEN_FORMATS.id, bytes: this.#pair.publicKey },
      ed25519.sign(signatureSetMessage(statement), this.#pair.secretKey),
    );
    const signed = encodeSignedSuccession({
      statement,
      signatures: { entries: [addressEntry, this.signObject(statement, loginHedge)] },
    });
    return { kind: ACCOUNT_KIND, subject: set.subject, statement_hex: bytesToHex(signed) };
  }

  /** Zeroizes every secret the keys hold; signing with them afterwards throws. */
  dispose(): void {
    this.#disposed = true;
    this.#pair.secretKey.fill(0);
    this.#loginMaterial.fill(0);
    this.#anchorMaterial.fill(0);
    if (this.#login) wipeCompositeKey(this.#login);
  }
}
