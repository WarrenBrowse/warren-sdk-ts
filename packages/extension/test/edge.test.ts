import {
  type SessionTokenLease,
  type VerifiedExit,
  WarrenEdgeError,
  WarrenPqClientSession,
  WarrenPqExitSession,
  XWING_MLKEM_CT_LEN,
  decodeMultihopFrameV2,
  encodeMultihopFrameV2,
  xwingRecipientFromXwingSeed,
} from '@warrenbrowse/sdk-core';
import { describe, expect, it } from 'vitest';

import {
  type EdgeBidiStream,
  type EdgeReadable,
  type EdgeWritable,
  WarrenEdgeConnection,
  type WebTransportLike,
  connectEdgeTunnel,
  connectEdgeTunnelToExit,
  selectSessionSeeds,
} from '../src/edge.js';

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const enc = (text: string): Uint8Array => new TextEncoder().encode(text);
const dec = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

// The exit's X-Wing key pair: its X25519 half is the published multi-hop key,
// its ML-KEM half the key the operational signature covers.
const RECIPIENT = xwingRecipientFromXwingSeed(new Uint8Array(32).fill(0x31));
const EXIT_PUB = RECIPIENT.publicKey.x25519Pubkey;
const EXIT_MLKEM = RECIPIENT.publicKey.mlkem768Ek;
const EXIT_ID = new Uint8Array(16).fill(0xa1);
const SEEDS = { mSeed: new Uint8Array(32).fill(0x41), ephXSeed: new Uint8Array(32).fill(0x22) };

// The exit's side of the session the connection opens under SEEDS, built the
// way an exit builds it: X-Wing decapsulation of the client's ciphertexts.
function exitSide(): WarrenPqExitSession {
  const client = WarrenPqClientSession.createDeterministic(
    RECIPIENT.publicKey,
    EXIT_ID,
    SEEDS.mSeed,
    SEEDS.ephXSeed,
  );
  return WarrenPqExitSession.create(
    RECIPIENT.secretKey,
    client.encapsulatedKey,
    client.pqCt,
    EXIT_ID,
  );
}

// A reverse frame the exit seals for that session (seq 99), the fake edge's reply.
const REVERSE_FRAME = encodeMultihopFrameV2(
  exitSide().sealResponse(enc('exit-reply-to-browser'), 0, 99n),
);

function readableOf(chunks: Uint8Array[]): EdgeReadable {
  let i = 0;
  return {
    getReader() {
      return {
        async read() {
          if (i < chunks.length) {
            return { value: chunks[i++], done: false };
          }
          return { value: undefined, done: true };
        },
        releaseLock() {},
      };
    },
  };
}

function capturingWritable(sink: Uint8Array[]): EdgeWritable {
  return {
    getWriter() {
      return {
        async write(chunk: Uint8Array) {
          sink.push(chunk);
        },
        async close() {},
        releaseLock() {},
      };
    },
  };
}

interface FakeCapture {
  setupWrites: Uint8Array[];
  datagramWrites: Uint8Array[];
}

function fakeWebTransport(capture: FakeCapture): WebTransportLike {
  return {
    ready: Promise.resolve(),
    closed: new Promise(() => {}),
    async createBidirectionalStream(): Promise<EdgeBidiStream> {
      return {
        writable: capturingWritable(capture.setupWrites),
        readable: readableOf([REVERSE_FRAME]), // the exit's setup reply
      };
    },
    datagrams: {
      writable: capturingWritable(capture.datagramWrites),
      readable: readableOf([REVERSE_FRAME]), // one inbound DATA datagram
    },
    close() {},
  };
}

async function openConn(capture: FakeCapture): Promise<WarrenEdgeConnection> {
  return WarrenEdgeConnection.open({
    url: 'https://edge.test:51443/warren',
    exitX25519Pubkey: EXIT_PUB,
    exitMlkem768Pubkey: EXIT_MLKEM,
    exitId: EXIT_ID,
    pqSeedsForTest: SEEDS,
    webTransportFactory: () => fakeWebTransport(capture),
  });
}

describe('selectSessionSeeds (hardening: fixed test seeds need an injected factory)', () => {
  it('honors the fixed seeds when a WebTransport factory is injected (test path)', () => {
    const factory = () => fakeWebTransport({ setupWrites: [], datagramWrites: [] });
    expect(selectSessionSeeds({ webTransportFactory: factory, pqSeedsForTest: SEEDS })).toBe(SEEDS);
  });

  it('ignores stray fixed seeds in production (no factory) so they cannot pin the session key', () => {
    // No factory = real global WebTransport = production: the seam must be dropped.
    expect(selectSessionSeeds({ pqSeedsForTest: SEEDS })).toBeUndefined();
  });
});

// A stream that delivers ONE frame then never closes (never yields done), like a
// real exit that keeps the setup stream open after admitting the session. A
// read-until-close would hang here; a single-frame read must not.
function readableFrameThenHang(frame: Uint8Array): EdgeReadable {
  let sent = false;
  return {
    getReader() {
      return {
        async read() {
          if (!sent) {
            sent = true;
            return { value: frame, done: false };
          }
          return new Promise<{ value?: Uint8Array; done: boolean }>(() => {}); // never resolves
        },
        releaseLock() {},
      };
    },
  };
}

describe('WarrenEdgeConnection', () => {
  it('setup() returns after one frame without waiting for the exit to close the stream', async () => {
    // Regression: on admission the exit sends its reply frame then keeps the
    // setup stream open; setup() must decode the single frame and return, not
    // hang waiting for a close that never comes.
    const conn = await WarrenEdgeConnection.open({
      url: 'https://edge.test:51443/warren',
      exitX25519Pubkey: EXIT_PUB,
      exitMlkem768Pubkey: EXIT_MLKEM,
      exitId: EXIT_ID,
      pqSeedsForTest: SEEDS,
      webTransportFactory: () => ({
        ready: Promise.resolve(),
        closed: new Promise(() => {}),
        async createBidirectionalStream(): Promise<EdgeBidiStream> {
          return {
            writable: capturingWritable([]),
            readable: readableFrameThenHang(REVERSE_FRAME),
          };
        },
        datagrams: { writable: capturingWritable([]), readable: readableOf([]) },
        close() {},
      }),
    });

    const reply = await conn.setup(enc('browser-setup'));
    expect(dec(reply)).toBe('exit-reply-to-browser');
  });

  it('seals the setup frame post-quantum, so the exit opens it, and opens the exit reply', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const conn = await openConn(capture);

    const reply = await conn.setup(enc('browser-setup'));

    // Exactly one /v2 setup frame, carrying the ML-KEM ciphertext.
    expect(capture.setupWrites).toHaveLength(1);
    const sent = decodeMultihopFrameV2(capture.setupWrites[0]!);
    expect(sent.version).toBe(2);
    expect(Array.from(sent.exitId)).toEqual(Array.from(EXIT_ID));
    expect(sent.epoch).toBe(0);
    expect(sent.seq).toBe(0n);
    expect(sent.pqCt.length).toBe(XWING_MLKEM_CT_LEN);
    expect(dec(exitSide().open(sent))).toBe('browser-setup');

    expect(dec(reply)).toBe('exit-reply-to-browser');
  });

  it('seals DATA datagrams post-quantum with a monotonic seq and no ML-KEM ciphertext', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const conn = await openConn(capture);

    await conn.sendData(enc('packet-one'));
    await conn.sendData(enc('packet-two'));

    expect(capture.datagramWrites).toHaveLength(2);
    const [first, second] = capture.datagramWrites.map((b) => decodeMultihopFrameV2(b));
    expect(first!.seq).toBe(0n);
    expect(second!.seq).toBe(1n);
    expect(first!.pqCt.length).toBe(0);
    expect(dec(exitSide().open(second!))).toBe('packet-two');
  });

  it('opens inbound DATA datagrams via the reverse post-quantum path', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const conn = await openConn(capture);

    const first = await conn.incoming().next();
    expect(first.done).toBe(false);
    expect(dec(first.value as Uint8Array)).toBe('exit-reply-to-browser');
  });

  // Locks the wiring: openTunnel seals an IpRequestV7 control message (what the
  // real exit expects) and routes the opened reply through the control-message
  // decoder. The REVERSE_FRAME opens to a non-control plaintext, so the decoder
  // rejects it. The IpRequestV7 layout + IpAssign decode are pinned in
  // `sdk-core` `edge.control.test.ts`.
  it('openTunnel sends an IpRequestV7 and decodes the reply as a control message', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const conn = await openConn(capture);
    const token = new Uint8Array(354).fill(0xcd);

    await expect(conn.openTunnel({ tokens: [token] })).rejects.toThrow(/not a control message/);

    // The IpRequestV7 (0xC0 0x03 0x05 | prefer None | wants_ipv6 | count |
    // token | wants_daita) was sealed and sent before the reply was decoded.
    expect(capture.setupWrites).toHaveLength(1);
    const sent = decodeMultihopFrameV2(capture.setupWrites[0]!);
    expect(Array.from(sent.exitId)).toEqual(Array.from(EXIT_ID));
    expect(sent.ciphertext.length).toBe(6 + 354 + 1); // header + 354-byte token + wants_daita
  });
});

describe('connectEdgeTunnel token walk', () => {
  // Every client of a wallet holds the same session tokens and an exit spends
  // the first token of a request that verifies, so a stack presented at once
  // would stop at a serial another session holds. Each setup leads with one.
  const stack = [new Uint8Array(354).fill(0xcd), new Uint8Array(354).fill(0xce)];

  function registry(heldAtStart: number[] = []) {
    const held = new Set(heldAtStart);
    const claim = (t: Uint8Array): SessionTokenLease | undefined => {
      const marker = t[0] ?? -1;
      if (held.has(marker)) return undefined;
      held.add(marker);
      return { release: () => held.delete(marker) };
    };
    return { claim, held };
  }

  function params(capture: FakeCapture, dials: { count: number }) {
    return {
      url: 'https://edge.test:51443/warren',
      exitX25519Pubkey: EXIT_PUB,
      exitMlkem768Pubkey: EXIT_MLKEM,
      exitId: EXIT_ID,
      pqSeedsForTest: SEEDS,
      webTransportFactory: () => {
        dials.count += 1;
        return fakeWebTransport(capture);
      },
    };
  }

  it('presents the lead token alone, with the independent-session placement hint', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const dials = { count: 0 };

    // The fake exit's reply is no control message, which ends the walk.
    await expect(connectEdgeTunnel({ ...params(capture, dials), tokens: stack })).rejects.toThrow(
      /not a control message/,
    );

    expect(dials.count).toBe(1);
    expect(capture.setupWrites).toHaveLength(1);
    // 0xC0 0x03 0x05 | Some(0.0.0.0) | wants_ipv6 | count=1 | token | wants_daita
    const sent = decodeMultihopFrameV2(capture.setupWrites[0]!);
    expect(sent.ciphertext.length).toBe(3 + 5 + 1 + 1 + 354 + 1);
  });

  it('releases the claimed token when the setup fails', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const { claim, held } = registry();

    await expect(
      connectEdgeTunnel({ ...params(capture, { count: 0 }), tokens: stack, claim }),
    ).rejects.toThrow(/not a control message/);

    expect(held.size).toBe(0);
  });

  it('dials nothing when every token is held by a live session', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    const dials = { count: 0 };
    const { claim } = registry([0xcd, 0xce]);

    const err = await connectEdgeTunnel({ ...params(capture, dials), tokens: stack, claim }).catch(
      (e: unknown) => e,
    );

    expect(err).toBeInstanceOf(WarrenEdgeError);
    expect((err as WarrenEdgeError).code).toBe('no_session_token');
    expect(dials.count).toBe(0);
  });

  it('holds the admitted token until the connection closes', async () => {
    const { claim, held } = registry();
    const lease = claim(stack[0]!);
    const conn = await WarrenEdgeConnection.open({
      url: 'https://edge.test:51443/warren',
      exitX25519Pubkey: EXIT_PUB,
      exitMlkem768Pubkey: EXIT_MLKEM,
      exitId: EXIT_ID,
      webTransportFactory: () => fakeWebTransport({ setupWrites: [], datagramWrites: [] }),
      ...(lease ? { lease } : {}),
    });

    expect(held.has(0xcd)).toBe(true);
    conn.close();
    expect(held.has(0xcd)).toBe(false);
  });
});

describe('connectEdgeTunnelToExit', () => {
  const exit = (mlkem: Uint8Array | undefined): VerifiedExit => ({
    exitIdHex: toHex(EXIT_ID),
    exitEd25519PubkeyHex: '33'.repeat(32),
    exitX25519PubkeyHex: toHex(EXIT_PUB),
    endpoint: '198.51.100.7:443',
    country: 'ro',
    city: 'Bucharest',
    weight: 1,
    dnsDisabled: false,
    edgeCertSha256: '44'.repeat(32),
    ...(mlkem ? { exitMlkem768PubkeyHex: toHex(mlkem) } : {}),
  });

  it('refuses an exit whose signed descriptor offers no post-quantum key, before any dial', async () => {
    const dials = { count: 0 };
    const err = await connectEdgeTunnelToExit(exit(undefined), {
      tokens: [new Uint8Array(354).fill(0xcd)],
      webTransportFactory: () => {
        dials.count += 1;
        return fakeWebTransport({ setupWrites: [], datagramWrites: [] });
      },
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(WarrenEdgeError);
    expect((err as WarrenEdgeError).code).toBe('pq_unavailable');
    expect(dials.count).toBe(0);
  });

  it('seals to the signed post-quantum key of the exit', async () => {
    const capture: FakeCapture = { setupWrites: [], datagramWrites: [] };
    await expect(
      connectEdgeTunnelToExit(exit(EXIT_MLKEM), {
        tokens: [new Uint8Array(354).fill(0xcd)],
        pqSeedsForTest: SEEDS,
        webTransportFactory: () => fakeWebTransport(capture),
      }),
    ).rejects.toThrow(/not a control message/);

    const sent = decodeMultihopFrameV2(capture.setupWrites[0]!);
    expect(sent.pqCt.length).toBe(XWING_MLKEM_CT_LEN);
    expect(exitSide().open(sent).length).toBe(3 + 5 + 1 + 1 + 354 + 1);
  });
});
