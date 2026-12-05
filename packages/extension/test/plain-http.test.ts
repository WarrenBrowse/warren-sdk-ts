import { describe, expect, it } from 'vitest';
import {
  type DeclarativeNetRequestLike,
  type DnrRule,
  type FirefoxRequestDetails,
  type LockdownState,
  type MultihopRoutingState,
  PLAIN_HTTP_CANARY_PARAM,
  PLAIN_HTTP_RULE_IDS,
  PlainHttpCanary,
  type RoutingState,
  type SplitTunnelConfig,
  attachFirefoxPlainHttpUpgrade,
  attachFirefoxRouting,
  buildPlainHttpUpgradeRules,
  memoryRoutingStore,
  shouldTunnelHost,
  syncPlainHttpUpgrade,
  upgradingRoutingStore,
} from '../src/index.js';

const INGRESS: RoutingState = {
  tier: 'ingress',
  endpoint: { kind: 'https', host: 'de2.edge.example.net', port: 443 },
  split: { mode: 'all', rules: [] },
  exit: { country: 'DE', city: 'Falkenstein' },
  hops: 1,
  installedAt: 1000,
};
const LOCKDOWN: LockdownState = { tier: 'lockdown', exempt: ['api.example.com'], installedAt: 2 };
const MULTIHOP: MultihopRoutingState = {
  tier: 'multihop',
  socks5: '127.0.0.1:1080',
  split: { mode: 'all', rules: [] },
  installedAt: 3,
};

/**
 * What Chromium does with a request under a set of declarativeNetRequest
 * rules, for the subset of the rule language these rules use: the matching
 * rule of highest priority wins, `allow` over `upgradeScheme` on a tie
 * (Chromium's documented action precedence).
 */
function verdict(rules: DnrRule[], url: string, type = 'main_frame'): 'upgrade' | 'none' {
  const parsed = new URL(url);
  const host = parsed.hostname.toLowerCase();
  const domainMatch = (domain: string) => host === domain || host.endsWith(`.${domain}`);
  const matching = rules.filter((rule) => {
    const c = rule.condition;
    if (c.resourceTypes && !c.resourceTypes.includes(type)) return false;
    if (c.urlFilter !== undefined) {
      if (!c.urlFilter.startsWith('|')) throw new Error(`unmodelled urlFilter ${c.urlFilter}`);
      if (!url.startsWith(c.urlFilter.slice(1))) return false;
    }
    if (c.regexFilter !== undefined && !new RegExp(c.regexFilter).test(url)) return false;
    if (c.requestDomains && !c.requestDomains.some(domainMatch)) return false;
    return true;
  });
  if (matching.length === 0) return 'none';
  const top = Math.max(...matching.map((r) => r.priority));
  const winners = matching.filter((r) => r.priority === top);
  return winners.some((r) => r.action.type === 'allow') ? 'none' : 'upgrade';
}

function rulesFor(split: SplitTunnelConfig): DnrRule[] {
  return buildPlainHttpUpgradeRules({ ...INGRESS, split });
}

describe('buildPlainHttpUpgradeRules', () => {
  it('upgrades every plain http request the ingress would carry, of every resource type', () => {
    const rules = rulesFor({ mode: 'all', rules: [] });
    expect(verdict(rules, 'http://neverssl.com/')).toBe('upgrade');
    expect(verdict(rules, 'http://example.com/a?b=c', 'image')).toBe('upgrade');
    expect(verdict(rules, 'http://93.184.215.14/', 'xmlhttprequest')).toBe('upgrade');
    expect(verdict(rules, 'http://example.com/', 'sub_frame')).toBe('upgrade');
  });

  it('leaves https and loopback alone', () => {
    const rules = rulesFor({ mode: 'all', rules: [] });
    expect(verdict(rules, 'https://example.com/')).toBe('none');
    expect(verdict(rules, 'http://localhost:8080/')).toBe('none');
    expect(verdict(rules, 'http://app.localhost/')).toBe('none');
    expect(verdict(rules, 'http://127.0.0.1:3000/')).toBe('none');
    expect(verdict(rules, 'http://[::1]:3000/')).toBe('none');
  });

  it('never touches a WebSocket, which the ingress tunnels with CONNECT', () => {
    const rules = rulesFor({ mode: 'all', rules: [] });
    for (const rule of rules) expect(rule.condition.resourceTypes).not.toContain('websocket');
  });

  it('upgrades exactly the hosts the split sends through the ingress', () => {
    const splits: SplitTunnelConfig[] = [
      { mode: 'bypass', rules: ['bank.example', '.intra.example', '*.lan.example'] },
      { mode: 'only', rules: ['news.example', '.cdn.example', '*.media.example'] },
      { mode: 'only', rules: ['*'] },
      { mode: 'bypass', rules: ['*'] },
    ];
    const hosts = [
      'bank.example',
      'www.bank.example',
      'notbank.example',
      'intra.example',
      'a.intra.example',
      'lan.example',
      'b.lan.example',
      'news.example',
      'm.news.example',
      'cdn.example',
      'x.cdn.example',
      'media.example',
      'v.media.example',
      'other.example',
    ];
    for (const split of splits) {
      const rules = rulesFor(split);
      for (const host of hosts) {
        const expected = shouldTunnelHost(host, split) ? 'upgrade' : 'none';
        expect(verdict(rules, `http://${host}/p`), `${split.mode} ${split.rules} ${host}`).toBe(
          expected,
        );
      }
    }
  });

  it('upgrades nothing where the path carries plain http or carries nothing', () => {
    expect(buildPlainHttpUpgradeRules(undefined)).toEqual([]);
    expect(buildPlainHttpUpgradeRules(MULTIHOP)).toEqual([]);
    expect(buildPlainHttpUpgradeRules(LOCKDOWN)).toEqual([]);
  });

  it('numbers its rules inside its own id range', () => {
    const rules = rulesFor({ mode: 'bypass', rules: ['a.example', '.b.example', '*.c.example'] });
    for (const rule of rules) {
      expect(rule.id).toBeGreaterThanOrEqual(PLAIN_HTTP_RULE_IDS.first);
      expect(rule.id).toBeLessThanOrEqual(PLAIN_HTTP_RULE_IDS.last);
    }
    expect(new Set(rules.map((r) => r.id)).size).toBe(rules.length);
  });
});

/** A fake `chrome.declarativeNetRequest` holding dynamic rules. */
function fakeDnr(initial: DnrRule[] = []) {
  let rules = [...initial];
  const dnr: DeclarativeNetRequestLike = {
    getDynamicRules: async () => [...rules],
    updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
      rules = rules.filter((r) => !removeRuleIds.includes(r.id));
      for (const rule of addRules) {
        if (rules.some((r) => r.id === rule.id)) throw new Error(`duplicate rule id ${rule.id}`);
      }
      rules.push(...addRules);
    },
  };
  return { dnr, rules: () => rules };
}

const FOREIGN: DnrRule = {
  id: 1,
  priority: 1,
  action: { type: 'allow' },
  condition: { urlFilter: '|https://kept.example' },
};

describe('syncPlainHttpUpgrade', () => {
  it('installs the rules of an ingress routing', async () => {
    const { dnr, rules } = fakeDnr();
    await syncPlainHttpUpgrade(dnr, INGRESS);
    expect(verdict(rules(), 'http://neverssl.com/')).toBe('upgrade');
  });

  it('replaces the rules of a previous routing rather than adding to them', async () => {
    const { dnr, rules } = fakeDnr();
    await syncPlainHttpUpgrade(dnr, INGRESS);
    await syncPlainHttpUpgrade(dnr, {
      ...INGRESS,
      split: { mode: 'bypass', rules: ['a.example'] },
    });
    expect(verdict(rules(), 'http://a.example/')).toBe('none');
    expect(verdict(rules(), 'http://b.example/')).toBe('upgrade');
  });

  it('removes them when the routing is gone, handed to multi-hop or held', async () => {
    for (const next of [undefined, MULTIHOP, LOCKDOWN]) {
      const { dnr, rules } = fakeDnr();
      await syncPlainHttpUpgrade(dnr, INGRESS);
      await syncPlainHttpUpgrade(dnr, next);
      expect(rules()).toEqual([]);
    }
  });

  it('leaves rules outside its own id range alone', async () => {
    const { dnr, rules } = fakeDnr([FOREIGN]);
    await syncPlainHttpUpgrade(dnr, INGRESS);
    await syncPlainHttpUpgrade(dnr, undefined);
    expect(rules()).toEqual([FOREIGN]);
  });
});

describe('syncPlainHttpUpgrade, unchanged', () => {
  it('writes nothing when the browser already holds exactly these rules', async () => {
    const { dnr } = fakeDnr();
    await syncPlainHttpUpgrade(dnr, INGRESS);
    let updates = 0;
    const counting: DeclarativeNetRequestLike = {
      getDynamicRules: dnr.getDynamicRules,
      updateDynamicRules: async (o) => {
        updates++;
        await dnr.updateDynamicRules(o);
      },
    };
    await syncPlainHttpUpgrade(counting, { ...INGRESS, installedAt: 99 });
    expect(updates).toBe(0);
  });
});

describe('upgradingRoutingStore', () => {
  it('installs the rules of every record it saves and removes them on clear', async () => {
    const { dnr, rules } = fakeDnr();
    const store = upgradingRoutingStore(memoryRoutingStore(), dnr);
    await store.save(INGRESS);
    expect(await store.load()).toEqual(INGRESS);
    expect(verdict(rules(), 'http://neverssl.com/')).toBe('upgrade');
    await store.save(MULTIHOP);
    expect(rules()).toEqual([]);
    await store.save(INGRESS);
    await store.clear();
    expect(rules()).toEqual([]);
  });

  it('puts the rules of the stored record in force on reconcile, as after an update', async () => {
    const inner = memoryRoutingStore();
    await inner.save(INGRESS);
    const { dnr, rules } = fakeDnr();
    await upgradingRoutingStore(inner, dnr).reconcile();
    expect(verdict(rules(), 'http://neverssl.com/')).toBe('upgrade');
  });

  it('never lets a refused rule update fail the routing change', async () => {
    const broken: DeclarativeNetRequestLike = {
      getDynamicRules: async () => {
        throw new Error('no declarativeNetRequest');
      },
      updateDynamicRules: async () => undefined,
    };
    const store = upgradingRoutingStore(memoryRoutingStore(), broken);
    await store.save(INGRESS);
    await store.clear();
    await store.reconcile();
    expect(await store.load()).toBeUndefined();
  });
});

const MASQUE_INGRESS: RoutingState = {
  ...INGRESS,
  endpoint: {
    kind: 'masque',
    host: 'de2.edge.example.net',
    port: 443,
    masqueTemplate: '/.well-known/masque/udp/{target_host}/{target_port}/',
  },
};
const CANARY = `http://api.example.com/v1/exits?${PLAIN_HTTP_CANARY_PARAM}=1`;

type BlockingListener = (details: FirefoxRequestDetails) => unknown;

function fakeBlockingWebRequest() {
  const rec: { listener?: BlockingListener; filter?: { urls: string[] }; extra?: string[] } = {};
  return {
    rec,
    webRequest: {
      onBeforeRequest: {
        addListener: (listener: BlockingListener, filter: { urls: string[] }, extra: string[]) => {
          rec.listener = listener;
          rec.filter = filter;
          rec.extra = extra;
        },
      },
    },
  };
}

describe('attachFirefoxPlainHttpUpgrade', () => {
  const carries = (answer: boolean) => ({ carries: async () => answer });

  it('listens, blocking, to plain http only', () => {
    const { webRequest, rec } = fakeBlockingWebRequest();
    attachFirefoxPlainHttpUpgrade(webRequest, memoryRoutingStore(), carries(true));
    expect(rec.filter).toEqual({ urls: ['http://*/*'] });
    expect(rec.extra).toEqual(['blocking']);
  });

  it('upgrades what the https ingress would carry, and says so', async () => {
    const { webRequest, rec } = fakeBlockingWebRequest();
    const store = memoryRoutingStore();
    await store.save(INGRESS);
    const upgraded: FirefoxRequestDetails[] = [];
    attachFirefoxPlainHttpUpgrade(webRequest, store, carries(true), (r) => upgraded.push(r));
    const request = { url: 'http://neverssl.com/', type: 'main_frame', tabId: 4 };
    expect(await rec.listener?.(request)).toEqual({ upgradeToSecure: true });
    expect(await rec.listener?.({ url: 'http://localhost/', type: 'main_frame' })).toEqual({});
    expect(upgraded).toEqual([request]);
  });

  it('leaves plain http on MASQUE while the canary says that path carries it', async () => {
    const { webRequest, rec } = fakeBlockingWebRequest();
    const store = memoryRoutingStore();
    await store.save(MASQUE_INGRESS);
    attachFirefoxPlainHttpUpgrade(webRequest, store, carries(true));
    expect(await rec.listener?.({ url: 'http://neverssl.com/', type: 'main_frame' })).toEqual({});
  });

  it('upgrades on MASQUE once the canary says the path does not carry it', async () => {
    const { webRequest, rec } = fakeBlockingWebRequest();
    const store = memoryRoutingStore();
    await store.save(MASQUE_INGRESS);
    attachFirefoxPlainHttpUpgrade(webRequest, store, carries(false));
    expect(await rec.listener?.({ url: 'http://neverssl.com/', type: 'image' })).toEqual({
      upgradeToSecure: true,
    });
  });

  it('leaves loopback, direct sites, other tiers and the canary itself alone', async () => {
    const { webRequest, rec } = fakeBlockingWebRequest();
    const store = memoryRoutingStore();
    attachFirefoxPlainHttpUpgrade(webRequest, store, carries(false));
    expect(await rec.listener?.({ url: 'http://neverssl.com/' })).toEqual({});
    await store.save({ ...INGRESS, split: { mode: 'bypass', rules: ['bank.example'] } });
    expect(await rec.listener?.({ url: 'http://localhost:8080/' })).toEqual({});
    expect(await rec.listener?.({ url: 'http://www.bank.example/' })).toEqual({});
    expect(await rec.listener?.({ url: CANARY })).toEqual({});
    for (const other of [MULTIHOP, LOCKDOWN]) {
      await store.save(other);
      expect(await rec.listener?.({ url: 'http://neverssl.com/' })).toEqual({});
    }
  });

  it("follows a listed page's resources like the routing does", async () => {
    const { webRequest, rec } = fakeBlockingWebRequest();
    const store = memoryRoutingStore();
    await store.save({
      ...INGRESS,
      split: { mode: 'only', rules: ['news.example'], pageResources: true },
    });
    attachFirefoxPlainHttpUpgrade(webRequest, store, carries(false));
    const resource = {
      url: 'http://cdn.other.example/a.js',
      type: 'script',
      documentUrl: 'https://news.example/',
    };
    expect(await rec.listener?.(resource)).toEqual({ upgradeToSecure: true });
    expect(
      await rec.listener?.({ ...resource, documentUrl: 'https://elsewhere.example/' }),
    ).toEqual({});
  });
});

describe('PlainHttpCanary', () => {
  function canaryWith(answers: (() => Promise<{ type: string }>)[]) {
    let now = 0;
    const urls: string[] = [];
    const canary = new PlainHttpCanary(
      (url) => {
        urls.push(url);
        const next = answers.shift();
        if (!next) throw new Error('unexpected read');
        return next();
      },
      'http://api.example.com/v1/exits',
      () => now,
    );
    const advance = (ms: number) => {
      now += ms;
    };
    return { canary, urls, advance };
  }

  it('says the path carries plain http when the read meets the real redirect to https', async () => {
    const { canary, urls } = canaryWith([async () => ({ type: 'opaqueredirect' })]);
    expect(await canary.carries('route-a')).toBe(true);
    expect(new URL(urls[0] ?? '').searchParams.has(PLAIN_HTTP_CANARY_PARAM)).toBe(true);
  });

  it('says it does not when an answer comes back that is not the redirect (the decoy)', async () => {
    const { canary } = canaryWith([async () => ({ type: 'basic' })]);
    expect(await canary.carries('route-a')).toBe(false);
  });

  it('says it does not when the read fails', async () => {
    const { canary } = canaryWith([
      async () => {
        throw new TypeError('NetworkError');
      },
    ]);
    expect(await canary.carries('route-a')).toBe(false);
  });

  it('keeps its answer for a minute per routing, and reads again after it or for another', async () => {
    const { canary, urls, advance } = canaryWith([
      async () => ({ type: 'opaqueredirect' }),
      async () => ({ type: 'basic' }),
      async () => ({ type: 'opaqueredirect' }),
    ]);
    expect(await canary.carries('route-a')).toBe(true);
    advance(30_000);
    expect(await canary.carries('route-a')).toBe(true);
    expect(urls).toHaveLength(1);
    advance(31_000);
    expect(await canary.carries('route-a')).toBe(false);
    expect(await canary.carries('route-b')).toBe(true);
    expect(urls).toHaveLength(3);
  });

  it('shares one read between requests that ask at once', async () => {
    const { canary, urls } = canaryWith([async () => ({ type: 'opaqueredirect' })]);
    const both = await Promise.all([canary.carries('route-a'), canary.carries('route-a')]);
    expect(both).toEqual([true, true]);
    expect(urls).toHaveLength(1);
  });
});

describe('attachFirefoxRouting and the canary', () => {
  it('sends the canary through the ingress even where the split sends its host direct', async () => {
    let listener: ((r: FirefoxRequestDetails) => unknown) | undefined;
    const proxy = {
      onRequest: {
        addListener: (l: typeof listener) => {
          listener = l;
        },
      },
    };
    const store = memoryRoutingStore();
    await store.save({ ...MASQUE_INGRESS, split: { mode: 'only', rules: ['news.example'] } });
    attachFirefoxRouting(proxy, store, { current: async () => 'cred' });
    const routed = (await listener?.({ url: CANARY })) as { type: string }[];
    expect(routed[0]?.type).toBe('masque');
    expect(await listener?.({ url: 'http://api.example.com/v1/exits' })).toEqual({
      type: 'direct',
    });
  });
});
