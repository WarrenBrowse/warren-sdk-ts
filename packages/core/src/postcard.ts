import { concatBytes } from '@noble/hashes/utils';

/**
 * The subset of postcard (the Rust engine's binary serde format) the signed
 * formats use: unsigned integers as LEB128 varints, `u8` and `bool` as one raw
 * byte, fixed arrays as their raw bytes, and byte vectors and strings as a
 * varint length then their bytes. A reader refuses what postcard refuses:
 * truncated input, a varint longer than its type takes or whose value leaves
 * the type, a `bool` other than 0 or 1, and, at `end`, trailing bytes. A
 * non-minimal varint is accepted, as postcard accepts it.
 */

/** Bytes postcard would refuse. */
export class PostcardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PostcardError';
  }
}

/** The varint of a non-negative safe integer. */
export function postcardVarint(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('varint out of range');
  const out: number[] = [];
  let rest = value;
  while (rest >= 0x80) {
    out.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  out.push(rest);
  return Uint8Array.from(out);
}

/** A byte vector or a string: its varint length, then its bytes. */
export function postcardBytes(bytes: Uint8Array): Uint8Array {
  return concatBytes(postcardVarint(bytes.length), bytes);
}

/** A cursor over postcard bytes. */
export class PostcardReader {
  private pos = 0;

  constructor(private readonly data: Uint8Array) {}

  /**
   * A varint of an unsigned type of `bits` bits. Values above 2^53 are
   * refused too: no Warren field reaches them, and a number would lose them.
   */
  varint(bits: 8 | 16 | 32 | 64): number {
    const maxBytes = Math.ceil(bits / 7);
    let value = 0;
    for (let index = 0; index < maxBytes; index++) {
      const byte = this.data[this.pos];
      if (byte === undefined) throw new PostcardError('truncated varint');
      this.pos += 1;
      value += (byte & 0x7f) * 2 ** (7 * index);
      if ((byte & 0x80) === 0) {
        if (value >= 2 ** Math.min(bits, 53)) throw new PostcardError('varint out of its type');
        return value;
      }
    }
    throw new PostcardError('varint longer than its type');
  }

  /** One raw byte. */
  byte(): number {
    const byte = this.data[this.pos];
    if (byte === undefined) throw new PostcardError('truncated');
    this.pos += 1;
    return byte;
  }

  /** A `bool`. */
  bool(): boolean {
    const byte = this.byte();
    if (byte > 1) throw new PostcardError('not a bool');
    return byte === 1;
  }

  /** `count` raw bytes (a fixed array). */
  take(count: number): Uint8Array {
    if (this.pos + count > this.data.length) throw new PostcardError('truncated');
    const out = this.data.slice(this.pos, this.pos + count);
    this.pos += count;
    return out;
  }

  /** A byte vector. */
  bytes(): Uint8Array {
    return this.take(this.varint(64));
  }

  /** The bytes not read yet. */
  rest(): Uint8Array {
    return this.data.slice(this.pos);
  }

  /** Refuses trailing bytes. */
  end(): void {
    if (this.pos !== this.data.length) throw new PostcardError('trailing bytes');
  }
}
