import type { TrustAnchor } from '../crypto/succession.js';
import {
  AnchorFollower,
  type AnchorStore,
  InMemoryAnchorStore,
  InMemoryV3MarkStore,
  type V3MarkStore,
  anchorSuccessionPath,
  markedByAll,
  parseV3Marks,
} from '../discovery/anchor-trust.js';
import {
  BROWSER_PROXY_DIRECTORY_PATH,
  BROWSER_PROXY_DIRECTORY_PATH_V3,
  MULTIHOP_DIRECTORY_PATH_V3,
  RELAY_LIST_PATH_V3,
  SESSION_TOKEN_DIRECTORY_PATH,
  SESSION_TOKEN_DIRECTORY_PATH_V3,
  verifyIssuerDirectoryV3,
  verifyMultihopDirectoryV3,
  verifyRelayListV3,
} from '../discovery/documents-v3.js';
import {
  type EnvelopeTrust,
  MAX_ENVELOPE_LEN,
  WarrenEnvelopeError,
} from '../discovery/envelope.js';
import { WarrenDiscoveryError, WarrenDocumentError } from '../discovery/errors.js';
import {
  type VerifiedDirectory,
  WarrenDirectoryError,
  isDirectoryExpired,
  verifyMultihopDirectory,
} from '../discovery/multihop.js';
import { type VerifiedRelayList, isExpired } from '../discovery/relay.js';
import { type GenerationStore, InMemoryGenerationStore, holdToFloor } from '../discovery/stores.js';
import { verifySignedRelayList } from '../discovery/verify.js';
import type { TokenIssuerDirectory, TokenTransport } from '../edge/token-acquire.js';
import {
  type AnchorName,
  type ProductChannel,
  multihopRootPubkeysFor,
  serverPubkeysFor,
} from '../product.js';
import type { WarrenApiClient } from './client.js';
import { WarrenApiError } from './errors.js';

/** Options of a {@link SignedDocumentReader}. */
export interface SignedDocumentReaderOptions {
  /** The API client the documents are fetched through. */
  client: WarrenApiClient;
  /** The channel whose anchors the `/v3` documents are verified under. */
  channel: ProductChannel;
  /**
   * Where a reached anchor is persisted: the statements past the shipped
   * generation, replayed at construction. Omitted: per instance.
   */
  anchorStore?: AnchorStore;
  /**
   * Where the `/v3` routes that served a verified document are marked, one
   * store per API: a marked route answering `404` is refused, never read on
   * its legacy route. Omitted: per instance.
   */
  v3MarkStore?: V3MarkStore;
  /** The keys the legacy relay list and directory are pinned to; omitted, the channel's. */
  serverPins?: readonly string[];
  /** The roots the legacy directory is pinned to; omitted, the channel's. */
  rootPins?: readonly string[];
  /**
   * The anchors to start from instead of the ones the channel ships: a
   * private deployment's, or a test's.
   */
  anchors?: Partial<Record<AnchorName, TrustAnchor>>;
  /**
   * The anti-rollback floor of each document that counts generations, one
   * store per document (each has its own sequence), held on every route.
   * Omitted: a floor of the reader's own, which a restart forgets.
   */
  generationStores?: Partial<Record<FlooredDocument, GenerationStore>>;
  /** Wall clock, unix epoch seconds, the expiry is judged against. Defaults to the system clock. */
  now?: () => number;
}

/** The documents that carry a generation and an expiry. */
export type FlooredDocument = 'relayList' | 'multihopDirectory';

/** What one read is held to beyond the signature. */
export interface ReadPolicy {
  /** The floor this read is held to and raises, instead of the reader's. */
  generationStore?: GenerationStore;
}

const ANCHORS: readonly AnchorName[] = ['server', 'multihopRoot'];

/** Whether `error` is a refusal under the held anchor, which a newer generation may lift. */
function refusedUnderHeldAnchor(error: unknown): boolean {
  return (
    (error instanceof WarrenEnvelopeError && error.code === 'refused') ||
    (error instanceof WarrenDocumentError && error.code === 'operational_certificate')
  );
}

/**
 * The statements of a published chain of `subject`, none for a body that
 * does not parse, names another subject, or is longer than an envelope may
 * be: each statement costs signature verifications, so a chain is held to
 * the bound of the documents it signs.
 */
function chainOf(raw: string, subject: string): readonly string[] {
  if (raw.length > MAX_ENVELOPE_LEN) return [];
  try {
    const parsed = JSON.parse(raw) as { subject?: unknown; statements_hex?: unknown } | null;
    const statements = parsed?.statements_hex;
    if (
      parsed?.subject === subject &&
      Array.isArray(statements) &&
      statements.every((s) => typeof s === 'string')
    ) {
      return statements;
    }
  } catch {
    // A chain that does not parse moves nothing.
  }
  return [];
}

/**
 * Reads the server-signed documents from their `/v3` routes, verified under
 * the channel's anchors, and follows each anchor's succession (plan rules R5
 * and R13).
 *
 * - A `/v3` route that answers `404` (an API that signs no set) sends the
 *   read to the legacy route and its verifier. Any other failure on `/v3`,
 *   a refused signature included, throws: a fallback there would let whoever
 *   answers for the API downgrade a client to the legacy signature.
 * - A `/v3` route that served a document which verified and passed the
 *   policy is marked for good, in the reader's {@link V3MarkStore}: a later
 *   `404` there is a refusal, never a fallback. Only a party able to break
 *   the transport can turn the answer of a server that signs into a `404`.
 *   A store that marks every route, or that cannot be read, refuses a `404`
 *   on every `/v3` document route, never on a succession route.
 * - A channel whose table holds no current anchor key reads the legacy route
 *   only, as the contract's `DirectoryTrustV3::shipped` leaves it.
 * - The first read follows each anchor's published chain
 *   (`/v3/anchors/{anchor}/succession`); a document refused under the held
 *   anchor follows it again and is verified once more. The held generation
 *   never drops: a shorter or older chain served later changes nothing.
 * - The relay list and the multi-hop directory are refused once expired or
 *   below their anti-rollback floor, whichever route served them, as
 *   `acceptSignedRelayList` and `acceptMultihopDirectory` refuse them; an
 *   accepted one raises its floor, a refused one records nothing.
 */
export class SignedDocumentReader {
  private readonly client: WarrenApiClient;
  private readonly channel: ProductChannel;
  private readonly options: SignedDocumentReaderOptions;
  private readonly followers: Readonly<Record<AnchorName, AnchorFollower | null>>;
  private readonly floors: Readonly<Record<FlooredDocument, GenerationStore>>;
  private readonly now: () => number;
  private readonly markStore: V3MarkStore;
  /** The `/v3` routes that served a verified document: a `404` there is refused. */
  private readonly marked: Set<string>;
  /** The store marks every `/v3` document route ({@link markedByAll}). */
  private readonly allMarked: boolean;
  private started: Promise<void> | undefined;

  constructor(options: SignedDocumentReaderOptions) {
    this.options = options;
    this.client = options.client;
    this.channel = options.channel;
    this.markStore = options.v3MarkStore ?? new InMemoryV3MarkStore();
    const stored = storedMarks(this.markStore);
    this.allMarked = stored === 'all';
    this.marked = new Set(stored === 'all' ? [] : stored);
    this.floors = {
      relayList: options.generationStores?.relayList ?? new InMemoryGenerationStore(),
      multihopDirectory:
        options.generationStores?.multihopDirectory ?? new InMemoryGenerationStore(),
    };
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
    const store = options.anchorStore ?? new InMemoryAnchorStore();
    const follower = (anchor: AnchorName): AnchorFollower | null => {
      const given = options.anchors?.[anchor];
      return given !== undefined
        ? new AnchorFollower(given, store)
        : AnchorFollower.shipped(options.channel, anchor, store);
    };
    this.followers = {
      server: follower('server'),
      multihopRoot: follower('multihopRoot'),
    };
  }

  /** The generation held for `anchor`, `undefined` when the channel has none to verify `/v3` under. */
  anchorGeneration(anchor: AnchorName): number | undefined {
    return this.followers[anchor]?.generation;
  }

  /**
   * Follows each anchor's succession chain once. The first read calls it; a
   * caller may call it at start. A chain the API cannot serve leaves the
   * anchors where they are.
   */
  start(): Promise<void> {
    this.started ??= this.follow(ANCHORS).then(
      () => undefined,
      (error: unknown) => {
        if (!(error instanceof WarrenApiError)) throw error;
      },
    );
    return this.started;
  }

  /**
   * The relay list, from `GET /v3/exits`, or `GET /v1/exits` on its `404`.
   * @throws {WarrenDiscoveryError} `expired` or `rolled_back` for a list the
   * policy refuses, besides what the route and its verifier throw.
   */
  relayList(policy: ReadPolicy = {}): Promise<VerifiedRelayList> {
    return this.read(
      RELAY_LIST_PATH_V3,
      ['server'],
      (raw, trust) => verifyRelayListV3(raw, trust('server')),
      async () => verifySignedRelayList(await this.client.exits(), this.serverPins()),
      (list) =>
        holdToFloor(
          list.generation,
          isExpired(list, this.now()),
          policy.generationStore ?? this.floors.relayList,
          (code, message) => {
            throw new WarrenDiscoveryError(code, message);
          },
        ),
    );
  }

  /**
   * The multi-hop directory, from `GET /v3/multihop/directory`, or the `/v2`
   * and `/v1` routes on its `404`; `null` when no route publishes one.
   * @throws {WarrenDirectoryError} `expired` or `rolled_back` for a
   * directory the policy refuses, besides what the route and its verifier
   * throw.
   */
  multihopDirectory(policy: ReadPolicy = {}): Promise<VerifiedDirectory | null> {
    return this.read<VerifiedDirectory | null>(
      MULTIHOP_DIRECTORY_PATH_V3,
      ['server', 'multihopRoot'],
      (raw, trust) =>
        verifyMultihopDirectoryV3(raw, {
          server: trust('server'),
          root: trust('multihopRoot'),
        }),
      async () => {
        const raw = await this.client.multihopDirectory();
        return raw === null
          ? null
          : verifyMultihopDirectory(raw, this.serverPins(), this.rootPins());
      },
      (directory) => {
        if (directory === null) return;
        holdToFloor(
          directory.generation,
          isDirectoryExpired(directory, this.now()),
          policy.generationStore ?? this.floors.multihopDirectory,
          (code, message) => {
            throw new WarrenDirectoryError(code, message);
          },
        );
      },
    );
  }

  /** The session token issuer directory, from `GET /v3/tokens/keys`, or `/v1` on its `404`. */
  tokenDirectory(): Promise<TokenIssuerDirectory> {
    return this.read(
      SESSION_TOKEN_DIRECTORY_PATH_V3,
      ['server'],
      (raw, trust) => issuerDirectory(raw, SESSION_TOKEN_DIRECTORY_PATH, trust('server')),
      () => this.client.getTokenDirectory(),
    );
  }

  /** The browser proxy issuer directory, from `GET /v3/browser-proxy/keys`, or `/v1` on its `404`. */
  browserProxyDirectory(): Promise<TokenIssuerDirectory> {
    return this.read(
      BROWSER_PROXY_DIRECTORY_PATH_V3,
      ['server'],
      (raw, trust) => issuerDirectory(raw, BROWSER_PROXY_DIRECTORY_PATH, trust('server')),
      () => this.client.browserProxyTokenTransport().getDirectory(),
    );
  }

  /** {@link WarrenApiClient.tokenTransport}, its directory read through this reader. */
  tokenTransport(): TokenTransport {
    return {
      ...this.client.tokenTransport(),
      getDirectory: () => this.tokenDirectory(),
    };
  }

  /** {@link WarrenApiClient.browserProxyTokenTransport}, its directory read through this reader. */
  browserProxyTokenTransport(): TokenTransport {
    return {
      ...this.client.browserProxyTokenTransport(),
      getDirectory: () => this.browserProxyDirectory(),
    };
  }

  private serverPins(): readonly string[] {
    return this.options.serverPins ?? serverPubkeysFor(this.channel);
  }

  private rootPins(): readonly string[] {
    return this.options.rootPins ?? multihopRootPubkeysFor(this.channel);
  }

  /**
   * Reads the document of the `/v3` route `path`, or of its legacy route on
   * a `404` while `path` is unmarked, and holds it to `accept` whichever
   * route served it. A `/v3` document that verified and passed `accept`
   * marks `path`.
   */
  private async read<T>(
    path: string,
    anchors: readonly AnchorName[],
    verify: (raw: string, trust: (anchor: AnchorName) => EnvelopeTrust) => T,
    legacy: () => Promise<T>,
    accept: (document: T) => void = () => undefined,
  ): Promise<T> {
    const fromLegacy = async (): Promise<T> => {
      const document = await legacy();
      accept(document);
      return document;
    };
    if (anchors.some((anchor) => this.followers[anchor] === null)) return fromLegacy();
    await this.start();
    const raw = await this.client.document(path);
    if (raw === null) {
      if (this.marked.has(path) || (markedByAll(path) && this.marksAll())) {
        throw new WarrenApiError(
          'server',
          `${path} answered 404 after it served a verified document`,
          { status: 404 },
        );
      }
      return fromLegacy();
    }
    const document = await this.verifyFollowing(raw, anchors, verify);
    accept(document);
    this.mark(path);
    return document;
  }

  /**
   * Whether every `/v3` document route is marked: by the store as it was
   * read, or by a heal it went through since, there or in another holder.
   */
  private marksAll(): boolean {
    if (this.allMarked) return true;
    try {
      return this.markStore.allRoutesMarked?.() === true;
    } catch {
      return true;
    }
  }

  /** Marks `path` for good, in memory first: a store that cannot be written keeps it for this reader. */
  private mark(path: string): void {
    // A store that marks every route keeps that form.
    if (this.allMarked || this.marked.has(path)) return;
    this.marked.add(path);
    try {
      this.markStore.storeRoutes([...this.marked].sort());
    } catch {
      // Nothing of the store's error (a path, a user name) goes further.
    }
  }

  /**
   * Verifies `raw` under the held anchors; one refused under them follows
   * their chains and is verified once more if they moved.
   */
  private async verifyFollowing<T>(
    raw: string,
    anchors: readonly AnchorName[],
    verify: (raw: string, trust: (anchor: AnchorName) => EnvelopeTrust) => T,
  ): Promise<T> {
    const trust = (anchor: AnchorName): EnvelopeTrust => {
      const follower = this.followers[anchor];
      if (follower === null) throw new Error('unreachable: read() checked every anchor');
      return follower.trust();
    };
    // The generations the document is verified under: a read running beside
    // this one may advance them before this one follows the chain.
    const held = this.generations(anchors);
    try {
      return verify(raw, trust);
    } catch (error) {
      if (!refusedUnderHeldAnchor(error)) throw error;
      try {
        await this.follow(anchors);
      } catch {
        throw error;
      }
      if (this.generations(anchors) === held) throw error;
      return verify(raw, trust);
    }
  }

  /** The generations held for `anchors`, as one comparable key. */
  private generations(anchors: readonly AnchorName[]): string {
    return anchors.map((anchor) => this.followers[anchor]?.generation ?? -1).join('/');
  }

  /**
   * Follows the chains of `anchors`. A chain that names another subject
   * moves nothing: the contract's reader refuses it.
   */
  private async follow(anchors: readonly AnchorName[]): Promise<void> {
    for (const anchor of anchors) {
      const follower = this.followers[anchor];
      if (follower === null) continue;
      const raw = await this.client.document(anchorSuccessionPath(anchor));
      if (raw === null) continue;
      follower.follow(chainOf(raw, follower.subject));
    }
  }
}

/**
 * The routes `store` holds, or `'all'` when it marks every route. A store
 * that cannot be read, or holds anything but a list of route paths, counts
 * as every route marked, so no mark it held is lost. Paths this build does
 * not read are kept, for a build that does.
 */
function storedMarks(store: V3MarkStore): readonly string[] | 'all' {
  try {
    const routes = store.loadRoutes();
    if (store.allRoutesMarked?.() === true) return 'all';
    if (routes === undefined) return [];
    const parsed = parseV3Marks(routes);
    return typeof parsed === 'object' ? parsed.routes : 'all';
  } catch {
    return 'all';
  }
}

function issuerDirectory(raw: string, path: string, trust: EnvelopeTrust): TokenIssuerDirectory {
  const { directory } = verifyIssuerDirectoryV3(raw, path, trust);
  try {
    return JSON.parse(directory) as TokenIssuerDirectory;
  } catch (cause) {
    throw new WarrenDocumentError('body', 'the issuer directory is not JSON', {
      cause,
    });
  }
}
