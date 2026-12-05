/**
 * Plain `http://` on a path that cannot carry it.
 *
 * The exit's `https` ingress tunnels CONNECT and nothing else: a browser sends
 * a plain-HTTP request to an HTTPS proxy as an absolute-form `GET`, and the
 * exit hands anything that is not a CONNECT to its active-probe decoy, which
 * answers `404 Not Found` as an nginx would. Nothing leaves outside the proxy,
 * the page just never loads. So while Chromium routes through that ingress,
 * every plain-HTTP request the ingress would carry is upgraded to HTTPS by a
 * `declarativeNetRequest` `upgradeScheme` rule before it is sent, and the
 * extension explains a site that has no HTTPS (warren-extension
 * `docs/ARCHITECTURE.md`).
 *
 * The rules follow the routing record: an ingress routing installs them with
 * the split it applies, anything else (no routing, the multi-hop tier, whose
 * helper forwards plain HTTP, a lockdown, which carries nothing) removes them.
 * They only ever change a scheme, never where a request goes, so the order in
 * which they and the proxy settings change can never open a direct route.
 *
 * A WebSocket is left alone: browsers open `ws://` through a proxy with a
 * CONNECT, which the ingress carries.
 */

import type { RoutingRecord, RoutingState, RoutingStore } from './browser-routing.js';
import {
  type FirefoxRequestDetails,
  type SplitTunnelConfig,
  pageHostOf,
  shouldTunnelRequest,
} from './split.js';

/** The part of a `chrome.declarativeNetRequest` rule these rules use. */
export interface DnrRule {
  id: number;
  priority: number;
  action: { type: 'upgradeScheme' | 'allow' };
  condition: {
    urlFilter?: string;
    regexFilter?: string;
    requestDomains?: string[];
    resourceTypes?: string[];
  };
}

/** The `chrome.declarativeNetRequest` subset (promise flavour, MV3). */
export interface DeclarativeNetRequestLike {
  getDynamicRules(): Promise<DnrRule[]>;
  updateDynamicRules(options: { removeRuleIds?: number[]; addRules?: DnrRule[] }): Promise<void>;
}

/** The dynamic rule ids this module owns; any other rule is left alone. */
export const PLAIN_HTTP_RULE_IDS = { first: 7100, last: 8099 } as const;

/** Every resource type a plain-HTTP URL can be fetched as. `websocket` is out:
 * a `ws://` URL is tunnelled with CONNECT. Without an explicit list a rule
 * would skip `main_frame`. */
const RESOURCE_TYPES = [
  'main_frame',
  'sub_frame',
  'stylesheet',
  'script',
  'image',
  'font',
  'object',
  'xmlhttprequest',
  'ping',
  'csp_report',
  'media',
  'webbundle',
  'other',
];

/** Allows win over the upgrade: a direct host, or loopback, keeps its scheme. */
const UPGRADE_PRIORITY = 1;
const ALLOW_PRIORITY = 2;

const PLAIN_HTTP = '|http://';

/** Loopback as Chromium bypasses it implicitly (`127.0.0.0/8`, `[::1]`);
 * `localhost` and its subdomains go through `requestDomains`. */
const LOOPBACK_ADDRESSES =
  '^http://([^/?#@]*@)?(127\\.[0-9]+\\.[0-9]+\\.[0-9]+|\\[::1\\])(:[0-9]+)?([/?#]|$)';

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** A rule's domain as Chromium compares it: lowercase, punycode. */
function canonicalDomain(domain: string): string {
  try {
    return new URL(`http://${domain}/`).hostname;
  } catch {
    return domain.toLowerCase();
  }
}

/** The split rules as conditions: bare domains (the domain and its
 * subdomains, `requestDomains` semantics) and subdomain-only rules
 * (`.example.com`, `*.example.com`), which need a regex. */
function hostConditions(rules: readonly string[]): DnrRule['condition'][] {
  const bare: string[] = [];
  const conditions: DnrRule['condition'][] = [];
  for (const rule of rules) {
    const r = rule.toLowerCase();
    if (r.startsWith('*.') || r.startsWith('.')) {
      const domain = canonicalDomain(r.slice(r.indexOf('.') + 1));
      conditions.push({
        regexFilter: `^http://([^/?#@]*@)?[^/?#@:]+\\.${escapeRegex(domain)}(:[0-9]+)?([/?#]|$)`,
        resourceTypes: RESOURCE_TYPES,
      });
    } else {
      bare.push(canonicalDomain(r));
    }
  }
  if (bare.length > 0) {
    conditions.unshift({
      urlFilter: PLAIN_HTTP,
      requestDomains: bare,
      resourceTypes: RESOURCE_TYPES,
    });
  }
  return conditions;
}

function upgradeConditions(split: SplitTunnelConfig): {
  upgrade: DnrRule['condition'][];
  allow: DnrRule['condition'][];
} {
  const all = { urlFilter: PLAIN_HTTP, resourceTypes: RESOURCE_TYPES };
  const wildcard = split.rules.includes('*');
  switch (split.mode) {
    case 'bypass':
      return wildcard
        ? { upgrade: [], allow: [] }
        : { upgrade: [all], allow: hostConditions(split.rules) };
    case 'only':
      return { upgrade: wildcard ? [all] : hostConditions(split.rules), allow: [] };
    default:
      return { upgrade: [all], allow: [] };
  }
}

/**
 * The dynamic rules that upgrade what `record` would send as plain HTTP
 * through an ingress that cannot carry it. Empty for every record whose path
 * carries plain HTTP or carries nothing.
 */
export function buildPlainHttpUpgradeRules(record: RoutingRecord | undefined): DnrRule[] {
  if (record?.tier !== 'ingress') return [];
  const { upgrade, allow } = upgradeConditions(record.split);
  if (upgrade.length === 0) return [];
  const loopback: DnrRule['condition'][] = [
    { urlFilter: PLAIN_HTTP, requestDomains: ['localhost'], resourceTypes: RESOURCE_TYPES },
    { regexFilter: LOOPBACK_ADDRESSES, resourceTypes: RESOURCE_TYPES },
  ];
  let id = PLAIN_HTTP_RULE_IDS.first;
  return [
    ...upgrade.map(
      (condition): DnrRule => ({
        id: id++,
        priority: UPGRADE_PRIORITY,
        action: { type: 'upgradeScheme' },
        condition,
      }),
    ),
    ...[...loopback, ...allow].map(
      (condition): DnrRule => ({
        id: id++,
        priority: ALLOW_PRIORITY,
        action: { type: 'allow' },
        condition,
      }),
    ),
  ];
}

/**
 * Makes the browser's dynamic rules in this module's id range exactly those
 * of `record`, in one update. Called after every change of the routing record
 * and on every worker start, since the rules, like the proxy settings, outlive
 * the worker.
 */
export async function syncPlainHttpUpgrade(
  dnr: DeclarativeNetRequestLike,
  record: RoutingRecord | undefined,
): Promise<void> {
  const current = (await dnr.getDynamicRules()).filter(
    (rule) => rule.id >= PLAIN_HTTP_RULE_IDS.first && rule.id <= PLAIN_HTTP_RULE_IDS.last,
  );
  const addRules = buildPlainHttpUpgradeRules(record);
  if (sameRules(current, addRules)) return;
  await dnr.updateDynamicRules({ removeRuleIds: current.map((rule) => rule.id), addRules });
}

/** Whether two rule lists are the same rules, whatever the order of their
 * keys (the browser reads them back in its own). */
function sameRules(a: readonly DnrRule[], b: readonly DnrRule[]): boolean {
  const canonical = (rules: readonly DnrRule[]) =>
    JSON.stringify(
      [...rules].sort((x, y) => x.id - y.id),
      (_key, value: unknown) =>
        value && typeof value === 'object' && !Array.isArray(value)
          ? Object.fromEntries(
              Object.entries(value as Record<string, unknown>).sort(([x], [y]) =>
                x.localeCompare(y),
              ),
            )
          : value,
    );
  return canonical(a) === canonical(b);
}

/** A {@link RoutingStore} that keeps the upgrade rules in step with the
 * record. */
export interface UpgradingRoutingStore extends RoutingStore {
  /** Puts the rules of the stored record in force: on every worker start,
   * since an extension update may find a routing installed by a build that
   * had no rules, or other ones. */
  reconcile(): Promise<void>;
}

/**
 * Wraps `store` so every routing change carries its upgrade rules with it
 * (Chromium): a save installs the rules of the record saved, a clear removes
 * them. The rules are best effort: a browser that refuses them leaves the
 * routing exactly as it was, only the plain-HTTP pages then fail.
 */
export function upgradingRoutingStore(
  store: RoutingStore,
  dnr: DeclarativeNetRequestLike,
): UpgradingRoutingStore {
  const sync = (record: RoutingRecord | undefined) =>
    syncPlainHttpUpgrade(dnr, record).catch(() => undefined);
  return {
    load: () => store.load(),
    async save(record) {
      await store.save(record);
      await sync(record);
    },
    async clear() {
      await store.clear();
      await sync(undefined);
    },
    async reconcile() {
      await sync(await store.load().catch(() => undefined));
    },
  };
}

/**
 * The query parameter that marks the canary read. It goes through the ingress
 * whatever the split says ({@link attachFirefoxRouting}), and is never
 * upgraded itself.
 */
export const PLAIN_HTTP_CANARY_PARAM = 'warren-plain-http-canary';

/** Whether `url` is the canary read. */
export function isPlainHttpCanary(url: string): boolean {
  try {
    return new URL(url).searchParams.has(PLAIN_HTTP_CANARY_PARAM);
  } catch {
    return false;
  }
}

/** How long a canary answer holds for one routing. */
export const CANARY_TTL_MS = 60_000;
/** How long the canary read may take before it counts as not carried. */
const CANARY_TIMEOUT_MS = 10_000;

/**
 * Whether Firefox's MASQUE leg carries plain HTTP right now.
 *
 * Over QUIC, Firefox opens a plain-HTTP request through a `masque` proxy with
 * a CONNECT, which the exit carries. When QUIC to the exit fails (a network
 * that drops UDP), Firefox reaches the same proxy over TLS on TCP and sends
 * the request there in origin form, which the exit's TCP ingress hands to its
 * decoy: a page that is not the site's ("It works!", or `404 Not Found`).
 * Nothing in a request's details says which of the two carried it.
 *
 * So one plain-HTTP read whose real answer is known is sent the same way: a
 * URL of the Warren API on plain HTTP, which really answers with a redirect
 * to HTTPS. The redirect means the path carries plain HTTP; any other answer
 * (the decoy), a failure or a timeout means it does not, and plain HTTP is
 * then upgraded. The answer holds {@link CANARY_TTL_MS} per routing.
 */
export class PlainHttpCanary {
  private readonly answers = new Map<string, { at: number; carries: Promise<boolean> }>();

  /**
   * @param fetchFn reads a URL without following redirects (`redirect:
   * 'manual'`), so the real answer is an `opaqueredirect`.
   * @param url the API's plain-HTTP URL that answers with a redirect.
   */
  constructor(
    private readonly fetchFn: (url: string) => Promise<{ type: string }>,
    private readonly url: string,
    private readonly now: () => number = Date.now,
  ) {}

  /** Whether the path of the routing named `key` carries plain HTTP. */
  carries(key: string): Promise<boolean> {
    const at = this.now();
    const known = this.answers.get(key);
    if (known && at - known.at < CANARY_TTL_MS) return known.carries;
    const carries = this.read();
    this.answers.clear();
    this.answers.set(key, { at, carries });
    return carries;
  }

  private async read(): Promise<boolean> {
    const separator = this.url.includes('?') ? '&' : '?';
    const marked = `${this.url}${separator}${PLAIN_HTTP_CANARY_PARAM}=${Math.random().toString(36).slice(2)}`;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const answer = await Promise.race([
        this.fetchFn(marked),
        new Promise<undefined>((resolve) => {
          timer = setTimeout(() => resolve(undefined), CANARY_TIMEOUT_MS);
        }),
      ]);
      return answer?.type === 'opaqueredirect';
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }
}

/** The Firefox `webRequest` subset the upgrade needs: a blocking
 * `onBeforeRequest` (Firefox keeps blocking listeners in Manifest V3). */
export interface FirefoxBlockingWebRequestLike {
  onBeforeRequest: {
    addListener(
      listener: (details: FirefoxRequestDetails) => unknown,
      filter: { urls: string[] },
      extra: string[],
    ): void;
  };
}

/**
 * Registers the Firefox half: a blocking `onBeforeRequest` on plain HTTP that
 * answers `upgradeToSecure` for every request the ingress would carry and
 * cannot, deciding per request from the persisted record like the routing
 * listener does (the same split, page resources included). On the `https`
 * ingress that is every such request; on MASQUE only while `canary` says that
 * path does not carry plain HTTP. `onUpgrade` hears of each request it
 * upgrades, so a navigation whose HTTPS then fails can be explained. MUST be
 * registered at background top level on every start, like the routing
 * listener.
 */
export function attachFirefoxPlainHttpUpgrade(
  webRequest: FirefoxBlockingWebRequestLike,
  store: RoutingStore,
  canary: { carries(key: string): Promise<boolean> },
  onUpgrade?: (request: FirefoxRequestDetails) => void,
): void {
  webRequest.onBeforeRequest.addListener(
    async (request) => {
      if (isPlainHttpCanary(request.url)) return {};
      const record = await store.load().catch(() => undefined);
      if (record?.tier !== 'ingress') return {};
      let host: string;
      try {
        host = new URL(request.url).hostname.toLowerCase();
      } catch {
        return {};
      }
      if (!shouldTunnelRequest({ host, pageHost: pageHostOf(request) }, record.split)) return {};
      if (record.endpoint.kind === 'masque' && (await canary.carries(routeKey(record)))) return {};
      onUpgrade?.(request);
      return { upgradeToSecure: true };
    },
    { urls: ['http://*/*'] },
    ['blocking'],
  );
}

/** One routing's identity for the canary: a new routing reads again. */
function routeKey(record: RoutingState): string {
  return `${record.endpoint.host}:${record.endpoint.port}@${record.installedAt}`;
}
