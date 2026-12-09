import type { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import {
  API_BASE_URL_BY_CHANNEL,
  type ProductChannel,
  SignedDocumentReader,
  type V3MarkStore,
  type VerifiedRelayList,
  WarrenApiClient,
  acceptSignedRelayList,
  apiBaseUrl,
  encodeDeviceIdentity,
  parseDeviceId,
  productChannel,
  seedFromMnemonic,
  serverPubkeysFor,
} from '@warrenbrowse/sdk-core';
import {
  ProxyTunnel,
  type ProxyTunnelOptions,
  WarrenV3MarkStoreError,
  fileAnchorStore,
  fileDeviceIdentityPersistence,
  fileGenerationStore,
  fileV3MarkStore,
  proxyDatapathStatus,
  v3MarkFileName,
} from '@warrenbrowse/sdk-node';
import type { ExtensionDevice, HostRequest } from '../protocol.js';
import { NativeFrameDecoder, encodeNativeFrame } from './framing.js';
import { HostSession, type HostTunnelFactory } from './session.js';

/**
 * Configuration of the native host process. The host is identity-less: the
 * account mnemonic arrives per-connect from the extension's vault, never here.
 */
export interface NativeHostConfig {
  /** An explicit API base (`WARREN_API_BASE`), which wins over any channel. */
  apiBase?: string;
  /** Pinned discovery signer (64-hex). When empty, the host TOFUs the list signer. */
  serverPubkeyPin?: string;
  multihopRootPinHex?: string;
  stateDir?: string;
}

/** Reads the host configuration from the environment. No secrets are read here. */
export function configFromEnv(env: NodeJS.ProcessEnv = process.env): NativeHostConfig {
  return {
    ...(env.WARREN_API_BASE ? { apiBase: env.WARREN_API_BASE } : {}),
    ...(env.WARREN_SERVER_PUBKEY_PIN ? { serverPubkeyPin: env.WARREN_SERVER_PUBKEY_PIN } : {}),
    ...(env.WARREN_MULTIHOP_ROOT_PIN ? { multihopRootPinHex: env.WARREN_MULTIHOP_ROOT_PIN } : {}),
    ...(env.WARREN_STATE_DIR ? { stateDir: env.WARREN_STATE_DIR } : {}),
  };
}

/**
 * The API the host reaches for an extension of `channel`. The extension is the
 * channel authority: the host's own build may target the other channel, and a
 * beta extension served by a prod-built host would otherwise get the prod
 * API's 410 on every request. The build's channel only answers an extension
 * that named none.
 */
export function hostApiBase(config: NativeHostConfig, channel: ProductChannel | undefined): string {
  if (config.apiBase) return config.apiBase;
  return channel ? API_BASE_URL_BY_CHANNEL[channel] : apiBaseUrl;
}

/**
 * Resolves the discovery pins: the configured key, or every key of the
 * channel's set in the contract's table (two during a rotation). Never the
 * signer of whatever list the API serves: that would let whoever answers for
 * the API name its own key. The extension names the channel, as it does for
 * {@link hostApiBase}; the build's channel answers one that names none.
 * @throws {UnprovisionedAnchorError} for a channel with no key to pin.
 */
export function resolveServerPins(
  config: NativeHostConfig,
  channel: ProductChannel | undefined,
): readonly string[] {
  return config.serverPubkeyPin
    ? [config.serverPubkeyPin]
    : serverPubkeysFor(channel ?? productChannel);
}

/** The directory the host keeps its state in: the configured one, else `~/.config/warren`. */
function stateRoot(config: NativeHostConfig): string {
  return config.stateDir ?? join(homedir(), '.config', 'warren');
}

/**
 * Where the anti-rollback floor of the relay list the host reads for
 * `channel` is kept: one file per API base, since each API counts its own
 * generations (a beta API restarted after the prod one runs far ahead of it),
 * and one host serves the extensions of every channel.
 */
export function relayListFloorPath(
  config: NativeHostConfig,
  channel: ProductChannel | undefined,
): string {
  const api = createHash('sha256').update(hostApiBase(config, channel)).digest('hex').slice(0, 16);
  return join(stateRoot(config), 'relay-list-floors', `${api}.json`);
}

/**
 * Where the `/v3` routes that served the host a verified document for
 * `channel` are marked, beside the anchors: one file per API base, as the
 * floors, since one host serves the extensions of every channel and a route
 * the beta API signs says nothing of what another API serves.
 */
export function hostV3MarkPath(
  config: NativeHostConfig,
  channel: ProductChannel | undefined,
): string {
  return join(stateRoot(config), 'v3-marks', v3MarkFileName(hostApiBase(config, channel)));
}

/**
 * The relay list an extension of `channel` is shown. A configured pin names a
 * deployment whose anchor this build does not ship: its frozen list is read
 * under that pin. Otherwise the list is read from `/v3/exits` under the
 * channel's anchor, the anchor reached persisted beside the device files, and
 * from `/v1/exits` under the channel's pins only when `/v3` answers 404 and
 * never served this host a verified list from that API (the marks of
 * {@link hostV3MarkPath}).
 * Either way an expired list is refused, and so is one below the
 * anti-rollback floor kept beside the anchors, which an accepted list raises.
 * A marks file that cannot be used refuses the state directory with a
 * `config` error before anything is read, and is left as it is.
 * @throws {UnprovisionedAnchorError} for a channel with no key to pin.
 */
export function hostRelayList(
  config: NativeHostConfig,
  channel: ProductChannel | undefined,
  client: WarrenApiClient,
  now: () => number = () => Math.floor(Date.now() / 1000),
): Promise<VerifiedRelayList> {
  const serverPins = resolveServerPins(config, channel);
  const generationStore = fileGenerationStore(relayListFloorPath(config, channel));
  if (config.serverPubkeyPin) {
    return client
      .exits()
      .then((raw) => acceptSignedRelayList(raw, { pins: serverPins, generationStore, now: now() }));
  }
  let v3MarkStore: V3MarkStore;
  try {
    v3MarkStore = fileV3MarkStore(hostV3MarkPath(config, channel));
  } catch (error) {
    return Promise.reject(refusedState(error));
  }
  return new SignedDocumentReader({
    client,
    channel: channel ?? productChannel,
    anchorStore: fileAnchorStore(join(stateRoot(config), 'anchors.json')),
    v3MarkStore,
    generationStores: { relayList: generationStore },
    now,
    serverPins,
  }).relayList();
}

/**
 * The `config` refusal of a state directory whose `/v3` marks file cannot be
 * used, as the Rust helper words it: a marks file that does not parse is
 * named, by its base name, for its owner to repair or remove; one that
 * cannot be read makes the directory unusable.
 */
function refusedState(error: unknown): Error {
  const message =
    error instanceof WarrenV3MarkStoreError && error.reason === 'parse'
      ? `the helper state directory is refused: its /v3 marks file (${error.file}) does not parse`
      : 'the helper state directory is not usable';
  return Object.assign(new Error(message, { cause: error }), { code: 'config' });
}

/**
 * Keeps the extension's device identity where the engine reads it and returns
 * how the tunnel registers as it. One file per device id: every browser on
 * this account of the machine runs a host over the same state directory, and
 * each must register as its own install.
 */
function registerAs(
  config: NativeHostConfig,
  device: ExtensionDevice,
): NonNullable<ProxyTunnelOptions['device']> {
  const id = parseDeviceId(device.id);
  const identityPath = join(stateRoot(config), 'devices', `${id}.json`);
  fileDeviceIdentityPersistence(identityPath).save(
    encodeDeviceIdentity({ deviceId: id, name: device.name }),
  );
  return { identityPath, platform: 'browser', appVersion: device.appVersion };
}

/**
 * Builds the host's tunnels on the in-process engine (`ProxyTunnel`), whose
 * connect names the exit the tunnel lands on for the session to report.
 * `nativeFactory` replaces the addon at its boundary, for tests.
 */
export function hostTunnelFactory(
  config: NativeHostConfig,
  nativeFactory?: ProxyTunnelOptions['nativeFactory'],
): HostTunnelFactory {
  return async (mnemonic, onState, init) => {
    const apiBase = hostApiBase(config, init?.channel);
    // The directory's root is the channel's unless configured: ProxyTunnel
    // pins it by default.
    return ProxyTunnel.create({
      mnemonic,
      apiBase,
      serverPubkeyPin: resolveServerPins(config, init?.channel),
      ...(init?.channel ? { channel: init.channel } : {}),
      ...(init?.daita !== undefined ? { daita: init.daita } : {}),
      ...(config.multihopRootPinHex ? { multihopRootPinHex: config.multihopRootPinHex } : {}),
      ...(config.stateDir ? { stateDir: config.stateDir } : {}),
      ...(init?.device ? { device: registerAs(config, init.device) } : {}),
      ...(nativeFactory ? { nativeFactory } : {}),
      onState: (state) => onState(state),
    });
  };
}

/**
 * Verifies the browser-supplied caller identity. Chromium passes the calling
 * extension's origin as argv; Firefox passes the manifest path plus the gecko
 * extension id. The native-messaging manifest is per-browser, so this is the
 * only per-caller gate the host can apply.
 *
 * `allowed`: extension origins (`chrome-extension://<id>/`), bare Chromium
 * ids, or gecko ids (`name@domain`). Empty or unset means any caller the
 * browser manifest admitted.
 */
export function callerAllowed(argv: readonly string[], allowed: readonly string[]): boolean {
  if (allowed.length === 0) return true;
  return argv.some((arg) =>
    allowed.some((entry) => {
      if (arg === entry) return true;
      const origin = entry.startsWith('chrome-extension://')
        ? entry
        : `chrome-extension://${entry}/`;
      return arg === origin || arg === origin.replace(/\/$/, '');
    }),
  );
}

/**
 * Runs the native messaging host on this process's stdio until the browser
 * disconnects (stdin EOF). The tunnel dies with the process: fail-closed.
 *
 * Set `WARREN_ALLOWED_ORIGINS` (comma-separated extension ids or origins) to
 * additionally pin which extension may drive this host.
 */
export function runNativeHost(config: NativeHostConfig): Promise<void> {
  const allowed = (process.env.WARREN_ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (!callerAllowed(process.argv, allowed)) {
    return Promise.reject(new Error('caller extension is not in WARREN_ALLOWED_ORIGINS'));
  }
  const session = new HostSession({
    listExits: async (channel) => {
      const client = new WarrenApiClient({ baseUrl: hostApiBase(config, channel) });
      const verified = await hostRelayList(config, channel, client);
      return verified.relays.map((relay) => ({
        country: relay.country,
        city: relay.city,
        active: relay.active,
      }));
    },
    accountStatus: async (mnemonic, channel) => {
      const seed = seedFromMnemonic(mnemonic);
      const client = new WarrenApiClient({ baseUrl: hostApiBase(config, channel), seed });
      seed.fill(0);
      try {
        const { expires_at } = await client.subscription();
        return { expiresAt: expires_at };
      } finally {
        client.dispose();
      }
    },
    createTunnel: hostTunnelFactory(config),
    datapathStatus: proxyDatapathStatus,
    send: (message) => process.stdout.write(encodeNativeFrame(message)),
  });

  const decoder = new NativeFrameDecoder();
  return new Promise((resolve) => {
    const finish = async () => {
      await session.close();
      resolve();
    };
    process.stdin.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = decoder.push(chunk);
      } catch {
        // A corrupt frame is unrecoverable on this stream; die fail-closed.
        void finish();
        return;
      }
      for (const message of messages) void session.handle(message as HostRequest);
    });
    process.stdin.on('end', () => void finish());
    process.on('SIGINT', () => void finish());
    process.on('SIGTERM', () => void finish());
  });
}
