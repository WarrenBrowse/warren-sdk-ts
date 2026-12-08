import {
  mnemonicToSeedSync,
  generateMnemonic as scureGenerateMnemonic,
  validateMnemonic,
} from '@scure/bip39';
import { wordlist as czech } from '@scure/bip39/wordlists/czech';
import { wordlist } from '@scure/bip39/wordlists/english';
import { wordlist as french } from '@scure/bip39/wordlists/french';
import { wordlist as italian } from '@scure/bip39/wordlists/italian';
import { wordlist as japanese } from '@scure/bip39/wordlists/japanese';
import { wordlist as korean } from '@scure/bip39/wordlists/korean';
import { wordlist as portuguese } from '@scure/bip39/wordlists/portuguese';
import { wordlist as simplifiedChinese } from '@scure/bip39/wordlists/simplified-chinese';
import { wordlist as spanish } from '@scure/bip39/wordlists/spanish';
import { wordlist as traditionalChinese } from '@scure/bip39/wordlists/traditional-chinese';

/**
 * A BIP39 mnemonic that failed validation (unknown word, wrong word count, or
 * bad checksum). The message never contains the phrase itself.
 */
export class WarrenMnemonicError extends Error {
  constructor() {
    super('invalid BIP39 mnemonic (unknown word, word count, or checksum)');
    this.name = 'WarrenMnemonicError';
  }
}

/**
 * Entropy of the phrase a new wallet draws: 256 bits, 24 words, the length the
 * engine's `NEW_WALLET_PHRASE_WORDS` names on the Rust side. Every reader takes
 * any valid BIP39 length, so a wallet keeps the phrase it was created with.
 */
const NEW_WALLET_ENTROPY_BITS = 256;

/**
 * Draws the English BIP39 phrase of a new wallet. The returned phrase is the
 * sole secret of a non-custodial identity; the caller must store it securely
 * and never log it.
 */
export function generateMnemonic(): string {
  return scureGenerateMnemonic(wordlist, NEW_WALLET_ENTROPY_BITS);
}

/**
 * The order a reader tries the BIP-39 wordlists in, English first, as the
 * engine's `READ_ORDER` on the Rust side. Fixed rather than detected: an English
 * phrase can be made of words another list holds too.
 */
const READ_ORDER: readonly (readonly string[])[] = [
  wordlist,
  simplifiedChinese,
  traditionalChinese,
  czech,
  french,
  italian,
  japanese,
  korean,
  portuguese,
  spanish,
];

/**
 * The words of every list of `READ_ORDER`, NFKD-normalized as the reader
 * compares them. Built on first use, since most callers never check a word.
 */
let phraseWords: ReadonlySet<string> | undefined;

/**
 * Whether `word` is a word of any of the ten BIP-39 wordlists, after NFKD,
 * matched exactly as `seedFromMnemonic` matches it. A screen that takes a
 * phrase uses it to flag a misspelled word as soon as the word is typed; the
 * phrase as a whole still needs one list that holds every word and its
 * checksum. Not a secret, but callers must not log the word either.
 */
export function isPhraseWord(word: string): boolean {
  const normalized = word.normalize('NFKD');
  if (normalized.length === 0 || /\s/u.test(normalized)) {
    return false;
  }
  phraseWords ??= new Set(READ_ORDER.flatMap((list) => list.map((w) => w.normalize('NFKD'))));
  return phraseWords.has(normalized);
}

/**
 * Converts a BIP39 mnemonic to the Warren 32-byte seed.
 *
 * The phrase may be written in any of the ten BIP-39 wordlists: it is
 * NFKD-normalized and split on whitespace (U+3000 included), and the first list
 * of `READ_ORDER` that holds every word with a valid checksum reads it. Words
 * match exactly after NFKD, accents included. The seed is taken from the phrase
 * text, so it does not depend on which list matched and an English phrase keeps
 * the seed it always had. `vectors/bip39_wordlists_v1.json` pins the rule.
 *
 * A BIP39 seed is natively 64 bytes (PBKDF2-SHA512, empty passphrase). Warren
 * keeps only the first 32 and feeds them to the HKDF key derivation. The empty
 * passphrase is intentional: the mnemonic alone reproduces the identity.
 *
 * The returned bytes are secret material; the caller is responsible for not
 * logging or persisting them in clear.
 *
 * @throws WarrenMnemonicError if the phrase fails BIP39 validation. Full
 * validation (wordlist membership + checksum) is load-bearing: deriving from a
 * mistyped phrase would silently produce a different identity than the one the
 * user backed up, where the Rust SDK rejects it.
 */
export function seedFromMnemonic(mnemonic: string): Uint8Array {
  const normalized = mnemonic.normalize('NFKD').trim().split(/\s+/u).join(' ');
  if (!READ_ORDER.some((list) => validateMnemonic(normalized, list as string[]))) {
    throw new WarrenMnemonicError();
  }
  const seed64 = mnemonicToSeedSync(normalized, '');
  // Copy the 32 bytes out and zeroize the full 64-byte seed: a subarray would
  // keep the whole secret alive in the shared backing buffer.
  const seed32 = seed64.slice(0, 32);
  seed64.fill(0);
  return seed32;
}
