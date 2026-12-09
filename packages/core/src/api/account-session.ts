import type { SessionCredential } from './auth-v2.js';

/**
 * How long a client stays on `/v1` after the API failed to decide a key set
 * registration (a `5xx`) before it asks again. Each later failure doubles the
 * wait, up to {@link REGISTRATION_RETRY_MAX_SECS}.
 */
export const REGISTRATION_RETRY_FIRST_SECS = 60;

/** The longest wait between two registrations the API failed to decide. */
export const REGISTRATION_RETRY_MAX_SECS = 3600;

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
  /**
   * @internal The API failed to decide the registration: `/v1` until this
   * device second, then the next signed call registers again.
   */
  retryAt: number | undefined;
  /** @internal The wait the last undecided registration was given, in seconds. */
  retryWait: number | undefined;
  /** @internal The account moved to another phrase: every signed call is refused here. */
  closed = false;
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
   * @internal Records that `subject`'s account is closed and forgets its
   * session: nothing is signed for it again until {@link clear}. The session
   * is not wiped, as in {@link drop}, and expires on its own.
   */
  close(subject: string): void {
    if (this.subject !== subject) return;
    this.closed = true;
    this.credential = undefined;
  }

  /**
   * Forgets the session and every verdict (`/v1`, a registration to retry, a
   * closed account): the next signed call logs in again. Call it when the
   * wallet is locked or erased.
   */
  clear(): void {
    this.credential?.dispose();
    this.credential = undefined;
    this.v1Only = false;
    this.retryAt = undefined;
    this.retryWait = undefined;
    this.closed = false;
    this.pending = undefined;
    this.subject = undefined;
  }
}
