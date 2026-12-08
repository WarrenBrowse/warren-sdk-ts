import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex } from '@noble/hashes/utils';
import { type WarrenKeyPair, keyPairFromSeed } from './derivation.js';
import {
  ALG_ED25519_LEGACY,
  ALG_MLDSA65_ED25519,
  ALG_SLH_DSA_SHA2_192S,
  type AnchorKey,
  type CompositeKey,
  type SetEntry,
  anchorPublicKeyFromMaterial,
  boundMessage,
  compositeKeyFromMaterial,
  compositeSign,
  deriveKeyMaterial,
  encodeSigned,
  encodeStatement,
  keyId,
  wipeCompositeKey,
} from './sigsuite.js';
import { encodeAddress } from './ss58.js';

/** The key class an account's keys derive under (`warren/identity/v1`). */
const ACCOUNT_KEY_CLASS = 'identity';

/** The holder kind of an account, as the `/v2` requests name it. */
export const ACCOUNT_KIND = 'account';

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
  readonly keys: readonly AnchorKey[];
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
    this.#loginMaterial = deriveKeyMaterial(
      seed32,
      ACCOUNT_KEY_CLASS,
      ALG_MLDSA65_ED25519,
      'objects',
    );
    this.#anchorMaterial = deriveKeyMaterial(
      seed32,
      ACCOUNT_KEY_CLASS,
      ALG_SLH_DSA_SHA2_192S,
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
    if (seed32.length !== 32) throw new RangeError('a wallet seed is 32 bytes');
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
        { alg: ALG_MLDSA65_ED25519, purpose: 'objects', publicKey: this.loginPublicKey() },
        {
          alg: ALG_SLH_DSA_SHA2_192S,
          purpose: 'succession_only',
          publicKey: this.anchorPublicKey(),
        },
      ],
    };
  }

  /**
   * One signature-set entry of the login key over `body`, hedged with `hedge`
   * (fresh CSPRNG bytes when absent).
   */
  signObject(body: Uint8Array, hedge?: Uint8Array): SetEntry {
    const key = this.#live().#loginKey();
    return {
      alg: ALG_MLDSA65_ED25519,
      keyId: keyId(ALG_MLDSA65_ED25519, key.publicKey),
      signature: compositeSign(key, boundMessage(body), hedge),
    };
  }

  /**
   * The registration of the `wb...` address: the succession statement at
   * generation 1 naming {@link keySet}, signed by the address key (Ed25519,
   * the legacy row) and by the login key (its proof of possession), in that
   * order. `loginHedge` is for replaying the vectors; leave it out otherwise.
   */
  registration(loginHedge?: Uint8Array): KeyStatementRequest {
    const set = this.keySet();
    const statement = encodeStatement(set.accountId, 1, set.keys);
    const bound = boundMessage(statement);
    const addressEntry: SetEntry = {
      alg: ALG_ED25519_LEGACY,
      keyId: keyId(ALG_ED25519_LEGACY, this.#pair.publicKey),
      signature: ed25519.sign(bound, this.#pair.secretKey),
    };
    const signed = encodeSigned(statement, [addressEntry, this.signObject(statement, loginHedge)]);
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
