/**
 * v7 session-token acquisition: fetch the issuer directory, blind a batch of
 * token pre-images, hand the blinded requests to the wallet-signed issuance
 * endpoint, and finalize the returned blind signatures into spendable
 * {@link Token}s. Wire-compatible with the Warren account API
 * (`GET /v1/tokens/keys`, `POST /v1/tokens/issue`) and the Rust
 * `warren-api-client` mint flow.
 *
 * Transport-agnostic on purpose: the caller supplies `getDirectory` and the
 * wallet-signed `issue` callback (the account API POST is signed by the
 * subscriber wallet; that is the ONE step that names the account, and the
 * blind-RSA construction unlinks the finalized tokens from it). This keeps the
 * crypto/flow here testable without a live API or a wallet.
 */

import { bytesToHex } from '@noble/hashes/utils';
import { base64urlnopad } from '@scure/base';
import type { DeviceId, DeviceRegistration, DeviceView } from '../api/dto.js';
import { tokenSuiteForType } from '../crypto/token-suite.js';
import { WarrenEdgeError } from './errors.js';
import { deterministicTokenRandom } from './token-blinding.js';
import {
  type IssuerPublicKey,
  type Token,
  type TokenClientState,
  blindToken,
  challengeDigestForEpoch,
  finalizeToken,
  issuerPublicKeyFromSpki,
} from './token.js';

/** One issuer key entry in a {@link TokenIssuerDirectory} (`GET /v1/tokens/keys`). */
export interface TokenIssuerKey {
  epoch: number;
  /** Hex `SHA-256(spki)`; must equal the derived key id. */
  token_key_id: string;
  /** base64url-nopad RSASSA-PSS `SubjectPublicKeyInfo` DER. */
  spki_b64: string;
  not_before: number;
  not_after: number;
}

/** The anonymous session-token issuer directory. */
export interface TokenIssuerDirectory {
  issuer_name: string;
  token_type: number;
  epoch_secs: number;
  context_label: string;
  quota_per_epoch: number;
  prefetch_epochs: number;
  keys: TokenIssuerKey[];
}

/** The wallet-signed `POST /v1/tokens/issue` request body. */
export interface TokenIssueRequest {
  epochs: { epoch: number; blinded: string[] }[];
  /**
   * The registered device asking (warren-core doc 115). Omitted, never null,
   * when the client names none, so its body is the original one.
   */
  device_id?: DeviceId;
}

/** The `POST /v1/tokens/issue` response body. */
export interface TokenIssueResponse {
  epochs: {
    epoch: number;
    issued: boolean;
    blind_signatures?: string[];
    token_key_id?: string;
    reject_reason?: string;
  }[];
}

/** The transport the caller injects (real fetch + wallet signing, or a fake). */
export interface TokenTransport {
  /** `GET /v1/tokens/keys`. */
  getDirectory(): Promise<TokenIssuerDirectory>;
  /** Wallet-signed `POST /v1/tokens/issue`. */
  issue(request: TokenIssueRequest): Promise<TokenIssueResponse>;
  /**
   * Wallet-signed `POST /v1/devices`, for a token manager that issues as a
   * registered device. `WarrenApiClient`'s transports carry it.
   */
  registerDevice?(registration: DeviceRegistration): Promise<DeviceView>;
}

/**
 * Resolves the {@link IssuerPublicKey} for `epoch` from a directory, verifying
 * that the directory's token type is a suite of the registry, that the key's
 * modulus is that suite's size, and that the derived key id matches the
 * published `token_key_id`.
 *
 * @throws {WarrenEdgeError} `token_issuer` if the token type names no known
 * suite, no key covers `epoch`, the modulus has another size, or the key id
 * does not match.
 */
export function issuerKeyForEpoch(directory: TokenIssuerDirectory, epoch: number): IssuerPublicKey {
  const suite = tokenSuiteForType(directory.token_type);
  if (suite === undefined) {
    throw new WarrenEdgeError('token_issuer', 'the directory token type is not a known suite');
  }
  const entry = directory.keys.find((k) => k.epoch === epoch);
  if (!entry) {
    throw new WarrenEdgeError('token_issuer', `no issuer key for epoch ${epoch}`);
  }
  const pk = issuerPublicKeyFromSpki(base64urlnopad.decode(entry.spki_b64));
  // Sized in whole bytes, as the engine reads it (`warrenguard-token`).
  if (Math.ceil(pk.n.toString(2).length / 8) * 8 !== suite.modulusBits) {
    throw new WarrenEdgeError('token_issuer', 'issuer key modulus is not the token suite size');
  }
  const derivedKeyId = bytesToHex(pk.keyId);
  if (derivedKeyId !== entry.token_key_id) {
    throw new WarrenEdgeError(
      'token_issuer',
      'issuer key id does not match the derived SHA-256(spki)',
    );
  }
  return pk;
}

/**
 * The current epoch number for `directory` at `nowUnixSecs` (`now / epoch_secs`).
 *
 * @throws {WarrenEdgeError} `token_issuer` if the directory's `epoch_secs` is not positive.
 */
export function currentEpoch(directory: TokenIssuerDirectory, nowUnixSecs: number): number {
  if (directory.epoch_secs <= 0) {
    throw new WarrenEdgeError('token_issuer', 'directory epoch_secs must be positive');
  }
  return Math.floor(nowUnixSecs / directory.epoch_secs);
}

/**
 * Mints up to `count` session tokens for one specific `epoch` against an
 * already-fetched `directory`: blinds `count` pre-images against the epoch key,
 * POSTs them via the wallet-signed transport, and finalizes the returned blind
 * signatures. Returns fewer than `count` only if the issuer signed fewer
 * (quota); throws if the epoch was rejected.
 *
 * Splitting the directory fetch out (vs {@link acquireTokens}) lets a token
 * manager fetch the directory once and mint several prefetch epochs from it,
 * matching the Rust `mint_tokens` shape.
 *
 * The batch is derived from the wallet through `blindingKey`
 * ({@link blindingKeyFromSeed} with the class's purpose), never from the
 * CSPRNG: the issuer signs one batch per account, class and epoch and serves
 * that same batch again to whoever sends it bit for bit, so every client of a
 * wallet (the desktop app, the Rust SDK, a reinstall that lost its store) must
 * build the identical one. A random batch would reserve the epoch and lock the
 * wallet's other clients out of it.
 *
 * `deviceId` names the registered device asking on the issue request.
 *
 * @throws {WarrenEdgeError} `epoch_rejected` (carrying the issuer's
 * `rejectReason`) if the issuer refused the epoch; `token_issuer` if the
 * issuer's response is otherwise inconsistent.
 */
export async function mintEpoch(
  transport: TokenTransport,
  directory: TokenIssuerDirectory,
  epoch: number,
  count: number,
  blindingKey: Uint8Array,
  deviceId?: DeviceId,
): Promise<Token[]> {
  const batch = blindEpoch(directory, epoch, count, blindingKey);
  const [response] = await requestEpochs(transport, [batch], deviceId);
  return finishEpoch(batch, response);
}

/**
 * The longest issue request sent, in bytes of its epochs' JSON: `warren-api`
 * refuses a body over 16 KiB, and the device id takes its share of it.
 */
const MAX_EPOCHS_JSON_BYTES = 15_000;

/** What one epoch of a request came back with: its tokens, or why not. */
export type EpochMint = { epoch: number; tokens: Token[] } | { epoch: number; error: unknown };

/**
 * {@link mintEpoch} for several epochs at once, asking for as many of them per
 * request as the API takes: the issuer judges each epoch of a request on its
 * own, so a refusal of one leaves the others their tokens. Yields what each
 * epoch came back with, request by request, in the order given. A request that
 * failed whole yields the transport's error for each of its epochs, and the
 * next requests still go.
 */
export async function* mintEpochs(
  transport: TokenTransport,
  directory: TokenIssuerDirectory,
  epochs: readonly number[],
  count: number,
  blindingKey: Uint8Array,
  deviceId?: DeviceId,
): AsyncGenerator<EpochMint[]> {
  let pending: EpochBatch[] = [];
  let size = 0;
  const send = async (batches: EpochBatch[]): Promise<EpochMint[]> => {
    let responses: Awaited<ReturnType<typeof requestEpochs>>;
    try {
      responses = await requestEpochs(transport, batches, deviceId);
    } catch (error) {
      return batches.map(({ epoch }): EpochMint => ({ epoch, error }));
    }
    return batches.map((batch, i): EpochMint => {
      try {
        return { epoch: batch.epoch, tokens: finishEpoch(batch, responses[i]) };
      } catch (error) {
        return { epoch: batch.epoch, error };
      }
    });
  };
  for (const epoch of epochs) {
    let batch: EpochBatch;
    try {
      batch = blindEpoch(directory, epoch, count, blindingKey);
    } catch (error) {
      yield [{ epoch, error }];
      continue;
    }
    const bytes = JSON.stringify({ epoch, blinded: batch.blinded }).length + 1;
    if (pending.length > 0 && size + bytes > MAX_EPOCHS_JSON_BYTES) {
      yield await send(pending);
      pending = [];
      size = 0;
    }
    pending.push(batch);
    size += bytes;
  }
  if (pending.length > 0) yield await send(pending);
}

/** One epoch's blinded batch, with what unblinds its answer. */
interface EpochBatch {
  epoch: number;
  pk: IssuerPublicKey;
  blinded: string[];
  states: TokenClientState[];
}

function blindEpoch(
  directory: TokenIssuerDirectory,
  epoch: number,
  count: number,
  blindingKey: Uint8Array,
): EpochBatch {
  const pk = issuerKeyForEpoch(directory, epoch);
  const wanted = Math.min(count, directory.quota_per_epoch);
  const challengeDigest = challengeDigestForEpoch(
    directory.issuer_name,
    directory.context_label,
    BigInt(epoch),
  );

  const blinded: string[] = [];
  const states: TokenClientState[] = [];
  for (let i = 0; i < wanted; i++) {
    const { blindedRequest, state } = blindToken(pk, challengeDigest, {
      random: deterministicTokenRandom(blindingKey, epoch, i),
    });
    blinded.push(base64urlnopad.encode(blindedRequest));
    states.push(state);
  }
  return { epoch, pk, blinded, states };
}

/** Sends `batches` in one issue request; the answers, in the same order. */
async function requestEpochs(
  transport: TokenTransport,
  batches: readonly EpochBatch[],
  deviceId: DeviceId | undefined,
): Promise<(TokenIssueResponse['epochs'][number] | undefined)[]> {
  const response = await transport.issue({
    epochs: batches.map(({ epoch, blinded }) => ({ epoch, blinded })),
    ...(deviceId !== undefined ? { device_id: deviceId } : {}),
  });
  return batches.map(({ epoch }) => response.epochs.find((e) => e.epoch === epoch));
}

function finishEpoch(
  { epoch, pk, states }: EpochBatch,
  epochResult: TokenIssueResponse['epochs'][number] | undefined,
): Token[] {
  if (!epochResult || !epochResult.issued) {
    throw new WarrenEdgeError(
      'epoch_rejected',
      `issuer did not sign epoch ${epoch}${
        epochResult?.reject_reason ? `: ${epochResult.reject_reason}` : ''
      }`,
      epochResult?.reject_reason ? { rejectReason: epochResult.reject_reason } : undefined,
    );
  }
  const sigs = epochResult.blind_signatures ?? [];
  return sigs.map((sigB64, i) => {
    const state = states[i];
    if (!state) {
      throw new WarrenEdgeError(
        'token_issuer',
        'issuer returned more blind signatures than requested',
      );
    }
    return finalizeToken(pk, base64urlnopad.decode(sigB64), state);
  });
}

/**
 * Acquires up to `count` session tokens for the epoch `nowUnixSecs` falls in:
 * fetches the directory, then mints that single epoch ({@link mintEpoch})
 * from the wallet-derived `blindingKey`.
 *
 * The returned tokens' `serialize()` bytes are the 354-byte `SessionToken`s an
 * `IpRequestV7` carries (`WarrenEdgeConnection.openTunnel`).
 *
 * Minting at connect time correlates issuance with session timing (doc 64); a
 * {@link TokenManager} that refreshes ahead of need and only pops here is the
 * anti-correlation-safe path. This one-shot remains for tests and the raw flow.
 *
 * @throws {WarrenEdgeError} `epoch_rejected` if the issuer refused the epoch;
 * `token_issuer` if the issuer's response is otherwise inconsistent.
 */
export async function acquireTokens(
  transport: TokenTransport,
  opts: { nowUnixSecs: number; count?: number; blindingKey: Uint8Array },
): Promise<{ epoch: number; tokens: Token[] }> {
  const directory = await transport.getDirectory();
  const epoch = currentEpoch(directory, opts.nowUnixSecs);
  const tokens = await mintEpoch(
    transport,
    directory,
    epoch,
    opts.count ?? directory.quota_per_epoch,
    opts.blindingKey,
  );
  return { epoch, tokens };
}
