import type { SessionCredential } from './auth-v2.js';

/**
 * How one wallet's signed calls authenticate under authentication `/v2`: the
 * session its last login granted, or the verdict that the API has no `/v2`.
 * Pass one instance to every {@link WarrenApiClient} of a wallet (as the
 * `ServerClock`), so a session one client logged in for serves them all and
 * the composite key signs one login per session, not one per client.
 *
 * It belongs to one wallet at a time: a client of another wallet finds it
 * empty, never holding the first wallet's session.
 */
export class AccountSession {
  /** @internal The address the state below belongs to. */
  subject: string | undefined;
  /** @internal The session in force. */
  credential: SessionCredential | undefined;
  /** @internal The API has no `/v2` or refused the registration: `/v1` until cleared. */
  v1Only = false;
  /** @internal The login in flight, which every waiting call shares. */
  pending: Promise<SessionCredential | undefined> | undefined;

  /** @internal Hands the state to `subject`, forgetting another wallet's. */
  bind(subject: string): void {
    if (this.subject === subject) return;
    this.clear();
    this.subject = subject;
  }

  /**
   * @internal Forgets `credential` once the API refused it. Not wiped: a
   * call still in flight under it may need it to sign its clock retry.
   */
  drop(credential: SessionCredential): void {
    if (this.credential === credential) this.credential = undefined;
  }

  /**
   * Forgets the session and the `/v1` verdict: the next signed call logs in
   * again. Call it when the wallet is locked or erased.
   */
  clear(): void {
    this.credential?.dispose();
    this.credential = undefined;
    this.v1Only = false;
    this.pending = undefined;
    this.subject = undefined;
  }
}
