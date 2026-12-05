/**
 * Split tunneling: which hosts follow the tunnel and which go direct.
 *
 * `all` tunnels everything; `bypass` tunnels everything except `rules`; `only`
 * tunnels just `rules`. Loopback is always direct so the extension can reach
 * its own local host. The matcher is shared by the Chromium PAC script and the
 * Firefox `proxy.onRequest` path so both platforms decide identically.
 */

/** Split tunneling mode. */
export type SplitTunnelMode = 'all' | 'bypass' | 'only';

/** Split tunneling configuration. `rules` are host patterns (see {@link hostMatchesRule}). */
export interface SplitTunnelConfig {
  mode: SplitTunnelMode;
  rules: string[];
  /**
   * In `only` mode, every request a page of a listed site makes follows the
   * tunnel too, third-party hosts included (CDNs, embedded frames, APIs).
   * Firefox alone tells a request's page; Chromium routes through a PAC
   * script, which sees only the URL, and ignores it.
   */
  pageResources?: boolean;
}

/** The part of a Firefox `proxy.onRequest` details object routing reads. */
export interface FirefoxRequestDetails {
  url: string;
  type?: string;
  /** The document the resource loads into. */
  documentUrl?: string;
  /** The frames above that document, the immediate parent first and the
   * top-level page last; empty for a request of the top-level page. */
  frameAncestors?: { url: string }[];
  /** The tab the request belongs to, `-1` outside any tab. */
  tabId?: number;
  /** The resource that triggered the request (MDN `proxy.RequestDetails`):
   * a page's URL, or the extension's own for its background's calls. */
  originUrl?: string;
}

/** The default: tunnel all traffic. */
export const DEFAULT_SPLIT: SplitTunnelConfig = { mode: 'all', rules: [] };

const LOOPBACK_BYPASS = ['localhost', '127.0.0.1'];

/** The Firefox proxy answer for a request that must fail closed: a proxy on
 * loopback port 1, which nothing listens on, so the request stalls instead of
 * escaping to a direct route. A bare `{ type: 'direct' }` would leak. */
export const FAIL_CLOSED_PROXY: readonly { type: 'https'; host: string; port: number }[] = [
  { type: 'https', host: '127.0.0.1', port: 1 },
];

/** Where a Chromium lockdown points the browser: the same loopback port 1, so
 * a request fails at once instead of waiting on a timeout. */
export const LOCKDOWN_PROXY = { scheme: 'https', host: '127.0.0.1', port: 1 } as const;

/**
 * The `chrome.proxy.settings` value of a lockdown: every request goes to a
 * proxy that cannot answer, except loopback and the exempt hosts. A
 * `fixed_servers` list holds no `DIRECT` fallback, so a refused proxy stalls
 * the request rather than sending it around the proxy.
 */
export function buildChromiumLockdownValue(exempt: readonly string[]): unknown {
  return {
    mode: 'fixed_servers',
    rules: { singleProxy: { ...LOCKDOWN_PROXY }, bypassList: [...LOOPBACK_BYPASS, ...exempt] },
  };
}

/**
 * Whether `host` matches a rule. A bare domain (`example.com`) matches itself
 * and every subdomain; a `.example.com` or `*.example.com` rule matches
 * subdomains only; `*` matches everything. Case-insensitive.
 */
export function hostMatchesRule(host: string, rule: string): boolean {
  const h = host.toLowerCase();
  const r = rule.toLowerCase();
  if (r === '*') return true;
  if (r.startsWith('*.')) {
    const suffix = r.slice(1); // ".example.com"
    return h.endsWith(suffix);
  }
  if (r.startsWith('.')) {
    return h.endsWith(r);
  }
  return h === r || h.endsWith(`.${r}`);
}

function isLoopback(host: string): boolean {
  const h = host.toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '127.0.0.1' || h === '[::1]';
}

/** Whether traffic to `host` should follow the tunnel under `config`. */
export function shouldTunnelHost(host: string, config: SplitTunnelConfig): boolean {
  // Loopback is never tunneled: the host's own listeners live there.
  if (isLoopback(host)) return false;
  const matched = config.rules.some((rule) => hostMatchesRule(host, rule));
  switch (config.mode) {
    case 'bypass':
      return !matched;
    case 'only':
      return matched;
    default:
      return true;
  }
}

/** Whether a request to `host`, made by a page on `pageHost` when the browser
 * says, should follow the tunnel under `config`. */
export function shouldTunnelRequest(
  request: { host: string; pageHost?: string | undefined },
  config: SplitTunnelConfig,
): boolean {
  if (isLoopback(request.host)) return false;
  if (
    config.mode === 'only' &&
    config.pageResources === true &&
    request.pageHost !== undefined &&
    config.rules.some((rule) => hostMatchesRule(request.pageHost as string, rule))
  ) {
    return true;
  }
  return shouldTunnelHost(request.host, config);
}

/** The host of the top-level page a Firefox request belongs to, if any. A
 * top-level navigation belongs to the page it opens, not the one it leaves. */
export function pageHostOf(request: FirefoxRequestDetails): string | undefined {
  if (request.type === 'main_frame') return undefined;
  const page = request.frameAncestors?.at(-1)?.url ?? request.documentUrl;
  if (page === undefined) return undefined;
  try {
    return new URL(page).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

function parseAddress(address: string): { host: string; port: number } {
  const sep = address.lastIndexOf(':');
  return { host: address.slice(0, sep), port: Number(address.slice(sep + 1)) };
}

/** Builds a PAC script routing tunneled hosts to the HTTP listener, others direct. */
function buildPacScript(http: string, config: SplitTunnelConfig): string {
  // The rule list and mode are embedded as data; loopback is always DIRECT.
  const rules = JSON.stringify(config.rules.map((r) => r.toLowerCase()));
  const onlyMode = config.mode === 'only';
  return `function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (host === 'localhost' || dnsDomainIs(host, '.localhost') || host === '127.0.0.1' || host === '::1') return 'DIRECT';
  var rules = ${rules};
  var matched = false;
  for (var i = 0; i < rules.length; i++) {
    var r = rules[i];
    if (r === '*') { matched = true; break; }
    if (r.charAt(0) === '*') r = r.slice(1);
    if (r.charAt(0) === '.') { if (host.slice(-r.length) === r) { matched = true; break; } continue; }
    if (host === r || host.slice(-(r.length + 1)) === '.' + r) { matched = true; break; }
  }
  var tunnel = ${onlyMode ? 'matched' : '!matched'};
  return tunnel ? 'PROXY ${http}' : 'DIRECT';
}`;
}

/**
 * Builds the `chrome.proxy.settings` value for a Chromium browser, pointed at
 * the host's HTTP listener: Chromium cannot authenticate to a SOCKS5 proxy,
 * and answers the HTTP listener's `407` through `webRequest.onAuthRequired`.
 */
export function buildChromiumProxyValue(http: string, config: SplitTunnelConfig): unknown {
  // `only` needs per-host logic the native bypassList cannot express, so it
  // falls to a PAC script; `all`/`bypass` use the more robust fixed_servers.
  if (config.mode === 'only') {
    return {
      mode: 'pac_script',
      pacScript: { data: buildPacScript(http, config), mandatory: true },
    };
  }
  const { host, port } = parseAddress(http);
  const bypassList =
    config.mode === 'bypass' ? [...LOOPBACK_BYPASS, ...config.rules] : LOOPBACK_BYPASS;
  return {
    mode: 'fixed_servers',
    rules: { singleProxy: { scheme: 'http', host, port }, bypassList },
  };
}

/**
 * Builds the `browser.proxy.settings` value for Firefox. Only `all`/`bypass`
 * are expressible here (via `passthrough`). It cannot carry the listener's
 * credentials, so it only holds the browser on the tunnel when no
 * `proxy.onRequest` handler answers: a request reaching it is refused, never
 * sent direct.
 */
export function buildFirefoxProxyValue(socks5: string, config: SplitTunnelConfig): unknown {
  const passthrough =
    config.mode === 'bypass'
      ? [...LOOPBACK_BYPASS, ...config.rules].join(', ')
      : LOOPBACK_BYPASS.join(', ');
  return {
    proxyType: 'manual',
    socks: socks5,
    socksVersion: 5,
    // Default only since Firefox 128; explicit so older ESRs keep DNS on the tunnel.
    proxyDNS: true,
    passthrough,
  };
}
