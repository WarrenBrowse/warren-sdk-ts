/**
 * Anonymous session-token manager (Privacy Pass, doc 64), the TypeScript twin of
 * the Rust `warren-api::tokens::TokenManager`.
 *
 * It splits token issuance from token redemption in time, which is the anonymity
 * property at stake: minting at connect time lets the account API correlate the
 * wallet-named issuance with the anonymous session. {@link TokenManager.refresh}
 * mints every published epoch AHEAD of need (call it on unlock and on a coarse
 * timer, NEVER at connect), and {@link TokenManager.sessionStack} /
 * {@link TokenManager.takeCurrentStack} only read pre-minted tokens at connect
 * and never talk to the issuer.
 *
 * Every batch is derived from the wallet (the `blindingKey`), so every client of
 * a wallet holds the same tokens: a manager without a key reads and vends what
 * a store holds but refuses to mint.
 *
 * The settle ledger mirrors the corrected core policy exactly: an epoch is
 * settled (never re-asked) only when it was minted into the store OR when the
 * issuer returns its definitive once-per-account-epoch `already_issued` reject.
 * A transient failure (transport error, 5xx, or a reject that can heal like
 * `not_subscribed`) is deliberately left retryable, so one blip does not
 * silently downgrade a whole epoch to the wallet-signed fallback path.
 */

import { bytesToHex } from '@noble/hashes/utils';
import { base64urlnopad } from '@scure/base';
import type { DeviceRegistration, DeviceView } from '../api/dto.js';
import { WarrenApiError } from '../api/errors.js';
import { WarrenDeviceError } from '../device/index.js';
import { WarrenEdgeError } from './errors.js';
import {
  type EpochMint,
  type TokenIssuerDirectory,
  type TokenTransport,
  currentEpoch,
  mintEpochs,
} from './token-acquire.js';
import { TOKEN_LEN, tokenSerial } from './token.js';

/**
 * The issuer's once-per-account-epoch reject code. The only refusal that is
 * definitive for the rest of the epoch (`warren-api` `token.rs::reject_reason`),
 * hence the only one that settles an epoch client-side.
 */
const REJECT_ALREADY_ISSUED = 'already_issued';

/** Current on-disk bundle schema. */
const BUNDLE_VERSION = 1;

/**
 * Persistence seam for the token store. Implementations hold ONLY redeemable
 * anonymous bearer tokens (base64url-encoded serialized `SessionToken`s) and the
 * published epoch length, NEVER the wallet mnemonic or pubkey: the blind-RSA
 * construction already unlinks these tokens from the account, so a lost or
 * stolen store leaks no identity, only spendable-but-unlinkable credentials.
 *
 * The default is in-memory ({@link InMemoryTokenPersistence}, browser-safe); a
 * Node caller injects a file-backed one so pre-minted tokens survive a process
 * restart (`@warrenbrowse/sdk-node` `fileTokenPersistence`).
 */
export interface TokenPersistence {
  /** The last saved bundle JSON, or `undefined` when nothing is persisted. */
  load(): string | undefined;
  /** Create-or-replace the persisted bundle with `serialized` (JSON). */
  save(serialized: string): void;
}

/** In-memory persistence: the process's own RAM, lost on restart. */
export class InMemoryTokenPersistence implements TokenPersistence {
  private bundle: string | undefined;

  load(): string | undefined {
    return this.bundle;
  }

  save(serialized: string): void {
    this.bundle = serialized;
  }
}

/**
 * A live session's hold on the token it presents ({@link TokenManager.claim}).
 * While held, the token's serial stays out of the manager's
 * {@link TokenManager.sessionStack}; {@link release} gives it back. Releasing
 * twice is harmless.
 */
export interface SessionTokenLease {
  /** Gives the serial back to the manager's stack. */
  release(): void;
}

/** What a caller of {@link TokenManager.refresh} may want to hear before it ends. */
export interface TokenRefreshOptions {
  /**
   * Called at most once, as soon as nothing more is to be waited for on the
   * current epoch: it is in stock (at once when an earlier run left it there),
   * its batch has just been served, or the issuer answered that it was issued
   * already. The later epochs are still being minted then. Never called when
   * the current epoch is left to be asked for again.
   */
  onCurrentSettled?: () => void;
}

/** Test and embedding options for a {@link TokenManager}. */
export interface TokenManagerOptions {
  /**
   * Where {@link TokenManager.sessionStack} starts in the epoch's batch. Drawn
   * at random per manager by default: every client of a wallet holds the same
   * batch in the same order, so a fixed start would send all of them to the
   * first serial.
   */
  rotation?: number;
  /**
   * The registered device this manager asks as (warren-core doc 115). Every
   * {@link TokenManager.refresh} registers it first, through the transport's
   * `registerDevice`, and names it on every issue request, which is what lets
   * the account list it, revoke it, and supersede an older client of the
   * wallet that holds the tokens.
   */
  device?: DeviceRegistration;
  /**
   * Called with the name the registry answered a registration with when it
   * differs from the one this manager held: a rename made from another device
   * of the account. Keep it with the identity (`keepDeviceName`) so the next
   * start registers under it.
   */
  onDeviceName?: (name: string) => void;
}

interface PersistedBundle {
  v: number;
  /** Published epoch length in seconds; the current epoch is `now / epochSecs`. */
  epochSecs: number;
  /** Serialized tokens (base64url-nopad) keyed by epoch (stringified number). */
  epochs: Record<string, string[]>;
}

/**
 * Keeps a store of pre-minted anonymous tokens topped up and vends the
 * per-session stack presented to the exit.
 *
 * Construct once, inject the wallet-signed {@link TokenTransport}
 * (`WarrenApiClient.tokenTransport()`) and optionally a {@link TokenPersistence}.
 * Any persisted tokens are loaded immediately, so a restarted process can spend
 * them via {@link takeCurrentStack} without a network round-trip.
 */
export class TokenManager {
  private readonly store = new Map<number, Uint8Array[]>();
  /** Epochs settled THIS process (minted, or definitively `already_issued`).
   * Not persisted: a restart asks only for the epochs its stock lacks, and the
   * issuer's ledger answers those. */
  private readonly settled = new Set<number>();
  private directory: TokenIssuerDirectory | undefined;
  /** Epoch length carried across restarts by the persisted bundle, so
   * {@link takeCurrentStack} maps `now` to an epoch before the first refresh. */
  private epochSecs: number | undefined;
  /** Hex serials the live sessions of this manager were admitted on. */
  private readonly held = new Set<string>();
  private readonly rotation: number;
  private readonly blindingKey: Uint8Array | undefined;
  /** The registration this manager sends, renames included. */
  private device: DeviceRegistration | undefined;
  private readonly onDeviceName: ((name: string) => void) | undefined;
  /** Set once the registry or the issuer answered `device_revoked`; never cleared. */
  private revoked = false;

  /**
   * `blindingKey` ({@link blindingKeyFromSeed} with the class's purpose:
   * `BLINDING_PURPOSE_SESSION` for {@link WarrenApiClient.tokenTransport},
   * `BLINDING_PURPOSE_BROWSER_PROXY` for the browser-proxy lane) makes the
   * account's batch a function of the wallet. The issuer signs one batch per
   * account, class and epoch and serves it again only to a client sending it
   * bit for bit, so every client of a wallet must derive the same one. It is
   * copied, so the caller may wipe its own buffer.
   *
   * Without a key the manager only reads its store ({@link sessionStack},
   * {@link takeCurrentStack}): {@link refresh} refuses to mint.
   *
   * @throws {WarrenDeviceError} `no_registrar` when `options.device` is given
   * over a transport without `registerDevice`.
   */
  constructor(
    private readonly transport: TokenTransport,
    private readonly persistence: TokenPersistence = new InMemoryTokenPersistence(),
    blindingKey?: Uint8Array,
    options?: TokenManagerOptions,
  ) {
    if (options?.device !== undefined && transport.registerDevice === undefined) {
      throw new WarrenDeviceError(
        'no_registrar',
        'a token manager issuing as a device needs a transport that registers it',
      );
    }
    this.blindingKey = blindingKey === undefined ? undefined : new Uint8Array(blindingKey);
    this.rotation = options?.rotation ?? randomRotation();
    this.device = options?.device === undefined ? undefined : { ...options.device };
    this.onDeviceName = options?.onDeviceName;
    this.loadPersisted();
  }

  /**
   * Whether the device this manager asks as was revoked from another device
   * of the account. Sticky: every later {@link refresh} throws
   * `device_revoked` without a request, and the stock is gone. The app
   * disconnects, says "This device was disconnected from another device of
   * your account", and forgets the device identity (`forgetDeviceIdentity`).
   */
  get deviceRevoked(): boolean {
    return this.revoked;
  }

  /**
   * The device's name as this manager last knew it: the one it was given, a
   * rename ({@link setDeviceName}), or the one the registry answered. Keep it
   * out of every log. `undefined` without a device.
   */
  deviceName(): string | undefined {
    return this.device?.name;
  }

  /**
   * Registers the device under `name` from the next {@link refresh} on, once
   * the account renamed it (`WarrenApiClient.renameDevice`). The registry
   * keeps a known device's name whatever a registration carries; this matters
   * once it deleted the row (a device unseen for 90 days). Does nothing
   * without a device.
   */
  setDeviceName(name: string): void {
    if (this.device) this.device = { ...this.device, name };
  }

  /**
   * Fetches the issuer directory, drops spent epochs, and mints every published
   * epoch from the current one forward that is neither settled nor in stock
   * under the key the directory publishes for it: the current epoch first, on
   * its own, then the later ones, as many per request as the API takes. One
   * refused epoch or failed request never blocks the others, and only a
   * definitive `already_issued` refusal settles an epoch (a transient failure
   * stays retryable for the next tick).
   *
   * Drive this on unlock and on a coarse timer, NEVER at connect time, so
   * issuance timing does not mirror session timing.
   *
   * @throws {WarrenEdgeError} `no_blinding_key` when the manager holds no
   * wallet blinding key (nothing is sent); `token_issuer` only when the
   * directory fetch itself fails or carries an unusable epoch length.
   * @throws {WarrenApiError} with status `401` when the issuer refuses the
   * signature (`clock_skew` for a device clock outside its window, `server`
   * otherwise): the pass ends there. For a manager given a device, also
   * `device_revoked` (sticky, see {@link deviceRevoked}), `device_unregistered`
   * when the issuer still does not know the device once it registered again,
   * and `device_limit_reached` when the account holds as many devices as it
   * may (not sticky: the next pass registers again). A registration that
   * fails otherwise, a server without the registry included, lets the pass
   * issue. Any other per-epoch mint refusal or transport error is swallowed
   * and left retryable.
   */
  async refresh(nowUnixSecs: number, options?: TokenRefreshOptions): Promise<void> {
    const blindingKey = this.blindingKey;
    if (blindingKey === undefined) {
      throw new WarrenEdgeError(
        'no_blinding_key',
        'a token manager mints only from a wallet blinding key',
      );
    }
    if (this.revoked) throw revokedError();
    // Told once, as soon as a session has something to start on: stock kept
    // from an earlier run is enough, and nothing waits for the issuer then.
    let announce = options?.onCurrentSettled;
    const announceOnce = (epoch: number | undefined) => {
      if (epoch === undefined) return;
      if (!this.settled.has(epoch) && this.available(epoch) === 0) return;
      const told = announce;
      announce = undefined;
      told?.();
    };
    announceOnce(this.epochAt(nowUnixSecs));
    // The issuer's keys do not depend on the device: both are asked for at
    // once, and a refused registration ends the pass without waiting for them.
    const [, directory] = await Promise.all([
      this.registerAtStart(),
      this.transport.getDirectory(),
    ]);
    const current = currentEpoch(directory, nowUnixSecs);

    this.pruneBefore(current);
    for (const epoch of [...this.settled]) {
      if (epoch < current) this.settled.delete(epoch);
    }
    this.directory = directory;
    this.epochSecs = directory.epoch_secs;

    const targets = directory.keys
      .filter(({ epoch, token_key_id }) => {
        if (epoch < current || this.settled.has(epoch)) return false;
        // A batch in stock is the one the issuer would serve again.
        return !this.stockedUnder(epoch, token_key_id);
      })
      .map(({ epoch }) => epoch)
      .sort((a, b) => a - b);

    // The current epoch on its own first: it is the one a session waits for.
    const ahead = targets.filter((epoch) => epoch !== current);
    const pass = { registered: false };
    for (const epochs of ahead.length < targets.length ? [[current], ahead] : [ahead]) {
      await this.mintAsDevice(directory, epochs, blindingKey, pass);
      announceOnce(current);
    }
    // epochSecs may change even when nothing minted, so always persist.
    this.persist();
  }

  /** Whether `epoch`'s stock was signed under the key `keyIdHex` names. */
  private stockedUnder(epoch: number, keyIdHex: string): boolean {
    const tokens = this.store.get(epoch) ?? [];
    return tokens.length > 0 && tokens.every((token) => tokenKeyIdHex(token) === keyIdHex);
  }

  /** Stocks what an epoch was served, or learns what its refusal settles. */
  private settle(mint: EpochMint): void {
    // A revocation answered while this batch was in flight wins: a revoked
    // device holds nothing.
    if (this.revoked) return;
    if ('tokens' in mint) {
      this.settled.add(mint.epoch);
      // The issuer serves an account one batch per epoch, whole: it takes the
      // place of any stock of that epoch rather than adding to it.
      this.store.set(
        mint.epoch,
        mint.tokens.map((t) => t.serialize()),
      );
    } else if (
      mint.error instanceof WarrenEdgeError &&
      mint.error.rejectReason === REJECT_ALREADY_ISSUED
    ) {
      // The issuer's once-per-account-epoch ledger already holds this
      // account: re-asking can never succeed, so settle and stop asking.
      this.settled.add(mint.epoch);
    }
    // Anything else proves nothing about the ledger: leave the epoch
    // un-settled so the next refresh retries it, rather than downgrading
    // every session of that epoch to the wallet-signed path on one blip.
  }

  /**
   * Registers the device at the start of a pass: that is how a revocation
   * reaches a device whose epochs are all stocked, within one refresh period,
   * and it keeps the registry's version and last-seen day current. Any
   * failure other than a revocation or the device cap is left to the issue
   * requests: a server without the registry answers 404 here and still issues.
   */
  private async registerAtStart(): Promise<void> {
    if (this.device === undefined) return;
    try {
      this.adopt(await this.register(this.device));
    } catch (err) {
      if (!(err instanceof WarrenApiError)) return;
      if (err.code === 'device_revoked') {
        this.revoke();
        throw err;
      }
      if (err.code === 'device_limit_reached') throw err;
    }
  }

  /**
   * Mints `epochs` as this manager's device and settles each. A request that
   * failed leaves its epochs retryable and lets the others go, unless its
   * refusal answers every epoch alike, which ends the pass. A device the issuer
   * does not know yet (the registration that opened the pass failed, or lost a
   * race) is registered and the request made again; `pass` keeps a pass to one
   * such retry.
   */
  private async mintAsDevice(
    directory: TokenIssuerDirectory,
    epochs: readonly number[],
    blindingKey: Uint8Array,
    pass: { registered: boolean },
  ): Promise<void> {
    const device = this.device;
    const batches = mintEpochs(
      this.transport,
      directory,
      epochs,
      directory.quota_per_epoch,
      blindingKey,
      device?.device_id,
    );
    for await (const mints of batches) {
      const refusal = requestRefusal(mints);
      if (refusal?.code === 'device_unregistered' && device !== undefined && !pass.registered) {
        pass.registered = true;
        try {
          this.adopt(await this.register(device));
        } catch (err) {
          this.endPassOn(err);
          continue;
        }
        const again = mints.map(({ epoch }) => epoch);
        await this.mintAsDevice(directory, again, blindingKey, pass);
        continue;
      }
      if (refusal !== undefined) this.endPassOn(refusal);
      for (const mint of mints) this.settle(mint);
      // Kept as it comes: a pass cut short (a torn-down worker) loses nothing
      // it was served, and a reader of the store finds an announced epoch.
      this.persist();
    }
  }

  /** Throws `err` when it answers every epoch of the pass alike. */
  private endPassOn(err: unknown): void {
    if (!(err instanceof WarrenApiError)) return;
    if (err.code === 'device_revoked') {
      this.revoke();
      throw err;
    }
    // A refused signature answers every epoch alike.
    if (err.status === 401 || answersEveryEpoch(err)) {
      this.persist();
      throw err;
    }
  }

  private register(device: DeviceRegistration): Promise<DeviceView> {
    // The constructor refuses a device over a transport without a registrar.
    const register = this.transport.registerDevice as NonNullable<TokenTransport['registerDevice']>;
    return register.call(this.transport, device);
  }

  /** Takes the name the registry answered with, which carries a rename made elsewhere. */
  private adopt(view: DeviceView): void {
    if (this.device === undefined || this.device.name === view.name) return;
    this.device = { ...this.device, name: view.name };
    this.onDeviceName?.(view.name);
  }

  /** Records a revocation: the stock goes with it, since a revoked device presents nothing. */
  private revoke(): void {
    this.revoked = true;
    this.store.clear();
    this.persist();
  }

  /**
   * Every token of the epoch `now` falls in, serialized, for ONE session to
   * walk in this order: starting at this manager's rotation and leaving out the
   * serials its live sessions hold ({@link claim}). Nothing is consumed and
   * nothing is minted (the Rust `TokenManager::session_stack`).
   *
   * Every client of the wallet holds the same tokens, and an exit refuses a
   * serial another session holds anywhere in the fleet with the same rejection
   * it gives an invalid token. So a session claims the lead, presents it, and on
   * a refusal moves to the next token. An empty stack means no token is free
   * this epoch.
   */
  sessionStack(nowUnixSecs: number): Uint8Array[] {
    const epoch = this.epochAt(nowUnixSecs);
    if (epoch === undefined) return [];
    const tokens = this.store.get(epoch) ?? [];
    if (tokens.length === 0) return [];
    const start = this.rotation % tokens.length;
    return [...tokens.slice(start), ...tokens.slice(0, start)]
      .filter((token) => {
        const serial = tokenSerial(token);
        return serial !== undefined && !this.held.has(bytesToHex(serial));
      })
      .map((token) => new Uint8Array(token));
  }

  /**
   * Holds `token`'s serial for a session about to present it, so no other
   * session of this manager leads with it until the lease is released.
   * `undefined` when a live session already holds it, or when the bytes are no
   * token.
   */
  claim(token: Uint8Array): SessionTokenLease | undefined {
    const serial = tokenSerial(token);
    if (serial === undefined) return undefined;
    const key = bytesToHex(serial);
    if (this.held.has(key)) return undefined;
    this.held.add(key);
    let live = true;
    return {
      release: () => {
        if (!live) return;
        live = false;
        this.held.delete(key);
      },
    };
  }

  /**
   * Pops ONE pre-minted token for the epoch `now` falls in and returns it
   * serialized, removing it from the store. For a credential spent once per
   * epoch (the browser-proxy class); a tunnel session walks
   * {@link sessionStack} instead, since every client of the wallet holds the
   * same session tokens. Returns an empty array when no token is available for
   * this epoch. NEVER mints (no issuer call at connect).
   */
  takeCurrentStack(nowUnixSecs: number): Uint8Array[] {
    const epoch = this.epochAt(nowUnixSecs);
    if (epoch === undefined) return [];
    const tokens = this.store.get(epoch);
    if (!tokens || tokens.length === 0) return [];
    const token = tokens.pop();
    if (tokens.length === 0) this.store.delete(epoch);
    this.persist();
    return token ? [token] : [];
  }

  /**
   * The epoch `nowUnixSecs` falls in, or `undefined` before a refresh (or a
   * persisted bundle) has taught the manager the published epoch length.
   *
   * A caller that must not spend a token per attempt uses this to know how
   * long the token it already holds stays the right one. The browser-proxy
   * tier is the case that needs it: the issuer grants a handful of credentials
   * for the whole epoch, so spending one per reconnect empties the account
   * after a few toggles of the same hour.
   */
  epochAt(nowUnixSecs: number): number | undefined {
    const epochSecs = this.epochSecs;
    if (epochSecs === undefined || epochSecs <= 0) return undefined;
    return Math.floor(nowUnixSecs / epochSecs);
  }

  /**
   * Until when (unix seconds) the stock covers every epoch from the current one
   * on, with no gap: the start of the current epoch when it holds none for it.
   * `heldEpoch` counts as stocked, for a caller that already popped its
   * credential of that epoch ({@link takeCurrentStack}). `undefined` before the
   * manager knows the epoch length.
   */
  stockedUntil(nowUnixSecs: number, heldEpoch?: number): number | undefined {
    const current = this.epochAt(nowUnixSecs);
    if (current === undefined || this.epochSecs === undefined) return undefined;
    let end = current;
    while (end === heldEpoch || this.available(end) > 0) end += 1;
    return end * this.epochSecs;
  }

  /** Tokens currently available for `epoch` (test/observability). */
  available(epoch: number): number {
    return this.store.get(epoch)?.length ?? 0;
  }

  /** Epochs that still hold at least one token, ascending. */
  epochs(): number[] {
    return [...this.store.keys()].sort((a, b) => a - b);
  }

  private pruneBefore(minEpoch: number): void {
    for (const epoch of [...this.store.keys()]) {
      if (epoch < minEpoch) this.store.delete(epoch);
    }
  }

  private persist(): void {
    const epochs: Record<string, string[]> = {};
    for (const [epoch, tokens] of this.store) {
      epochs[String(epoch)] = tokens.map((t) => base64urlnopad.encode(t));
    }
    const bundle: PersistedBundle = {
      v: BUNDLE_VERSION,
      epochSecs: this.epochSecs ?? 0,
      epochs,
    };
    this.persistence.save(JSON.stringify(bundle));
  }

  private loadPersisted(): void {
    const raw = this.persistence.load();
    if (raw === undefined) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // A corrupt bundle fails closed to empty: the next refresh re-mints.
      return;
    }
    if (typeof parsed !== 'object' || parsed === null) return;
    const bundle = parsed as Partial<PersistedBundle>;
    if (bundle.v !== BUNDLE_VERSION) return;
    if (typeof bundle.epochSecs === 'number' && bundle.epochSecs > 0) {
      this.epochSecs = bundle.epochSecs;
    }
    if (typeof bundle.epochs !== 'object' || bundle.epochs === null) return;
    for (const [key, encoded] of Object.entries(bundle.epochs)) {
      const epoch = Number(key);
      if (!Number.isInteger(epoch) || epoch < 0 || !Array.isArray(encoded)) continue;
      const tokens: Uint8Array[] = [];
      for (const b64 of encoded) {
        if (typeof b64 !== 'string') continue;
        let bytes: Uint8Array;
        try {
          bytes = base64urlnopad.decode(b64);
        } catch {
          continue; // Skip a corrupt entry rather than handing bad bytes on.
        }
        if (bytes.length === TOKEN_LEN) tokens.push(bytes);
      }
      if (tokens.length > 0) this.store.set(epoch, tokens);
    }
  }
}

/** What the API refused a whole request with; an epoch's own refusal is none. */
function requestRefusal(mints: readonly EpochMint[]): WarrenApiError | undefined {
  for (const mint of mints) {
    if ('error' in mint && mint.error instanceof WarrenApiError) return mint.error;
  }
  return undefined;
}

/** The key id a serialized token names: type (2), nonce (32), challenge digest (32), then it. */
function tokenKeyIdHex(token: Uint8Array): string {
  return bytesToHex(token.subarray(66, 98));
}

/** The device refusals that every epoch of a pass would answer alike. */
function answersEveryEpoch(err: WarrenApiError): boolean {
  return err.code === 'device_unregistered' || err.code === 'device_limit_reached';
}

function revokedError(): WarrenApiError {
  return new WarrenApiError(
    'device_revoked',
    'this device was disconnected from another device of the account',
    { status: 403 },
  );
}

/** A uniformly drawn start for {@link TokenManager.sessionStack}. */
function randomRotation(): number {
  const out = new Uint32Array(1);
  globalThis.crypto.getRandomValues(out);
  return out[0] ?? 0;
}
