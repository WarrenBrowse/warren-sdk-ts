import {
  type HttpTransport,
  type RegisterAccountRequest,
  type RegisterAccountResponse,
  WarrenApiClient,
} from '@warrenbrowse/sdk-core';

/** Options for a {@link WarrenWebClient}. */
export interface WarrenWebClientOptions {
  /** API base URL, e.g. `https://api.warrenbrowse.com`. */
  baseUrl: string;
  /** Transport backend. Defaults to the global `fetch`. */
  transport?: HttpTransport;
  /** Anti-censorship fallback hostnames. */
  alternativeHosts?: string[];
}

/**
 * Browser-safe Warren account client: the UNSIGNED `/v1/*` endpoints only.
 *
 * It never holds an identity seed, so it cannot make signed calls (subscription,
 * session, payments, account deletion). Those carry the user's signing key and
 * belong on a backend using `@warrenbrowse/sdk-node` or `@warrenbrowse/sdk-core`.
 * This enforces the rule that a web page must not carry the identity seed.
 */
export class WarrenWebClient {
  private readonly api: WarrenApiClient;

  constructor(options: WarrenWebClientOptions) {
    this.api = new WarrenApiClient({
      baseUrl: options.baseUrl,
      ...(options.transport ? { transport: options.transport } : {}),
      ...(options.alternativeHosts ? { alternativeHosts: options.alternativeHosts } : {}),
    });
  }

  /**
   * `GET /v1/exits` (unsigned). The raw server-signed relay list JSON, as
   * served and NOT verified: whatever answers for the API chose it. Read a
   * list to act on through `@warrenbrowse/sdk-core`'s
   * `SignedDocumentReader.relayList`, which verifies
   * `/v3/exits` under the channel's anchor, falls back here on its `404`,
   * and holds both to their expiry and anti-rollback floor.
   */
  exits(): Promise<string> {
    return this.api.exits();
  }

  /** `POST /v1/register` (unsigned). Redeems a voucher to create or extend an account. */
  register(req: RegisterAccountRequest): Promise<RegisterAccountResponse> {
    return this.api.register(req);
  }

  /**
   * `POST /v1/checkout/{wpid}/voucher` (unsigned). Polls a checkout purchase with its pull
   * secret; `null` until ready.
   */
  pullPendingVoucher(wpid: string, pullSecret: string): Promise<string | null> {
    return this.api.pullPendingVoucher(wpid, pullSecret);
  }

  /**
   * The signed multi-hop directory JSON (unsigned): `GET /v2/multihop/directory`,
   * falling back to `/v1` on a `404`; `null` when neither route publishes one.
   * Raw and NOT verified, as {@link exits}: read a directory to act on
   * through `SignedDocumentReader.multihopDirectory`.
   */
  multihopDirectory(): Promise<string | null> {
    return this.api.multihopDirectory();
  }
}
