import { describe, it, expect } from 'vitest';
import {
  normalizeDnsName,
  extractServeOrigins,
  parseTailscaleStatus,
  parseTailscalePathHealth,
  getTailscaleState,
} from './tailscale.js';

const EXAMPLE_TS_DNS = 'example-node.tail0000.ts.net';
const EXAMPLE_TS_IPV4 = '100.64.0.42';
const EXAMPLE_TS_IPV6 = 'fd7a:115c:a1e0::42';

describe('normalizeDnsName', () => {
  it('strips the trailing dot from Self.DNSName', () => {
    expect(normalizeDnsName(`${EXAMPLE_TS_DNS}.`)).toBe(EXAMPLE_TS_DNS);
  });

  it('returns null for blank input', () => {
    expect(normalizeDnsName('')).toBeNull();
    expect(normalizeDnsName('   ')).toBeNull();
    expect(normalizeDnsName(undefined)).toBeNull();
  });
});

describe('extractServeOrigins', () => {
  it('returns https origins for default HTTPS listeners', () => {
    expect(extractServeOrigins({
      Web: {
        [`${EXAMPLE_TS_DNS}:443`]: {
          Handlers: {
            '/': { Proxy: 'http://127.0.0.1:3080' },
          },
        },
      },
    })).toEqual([`https://${EXAMPLE_TS_DNS}`]);
  });

  it('maps port 80 listeners to http origins', () => {
    expect(extractServeOrigins({
      Web: {
        [`${EXAMPLE_TS_DNS}:80`]: { Handlers: {} },
      },
    })).toEqual([`http://${EXAMPLE_TS_DNS}`]);
  });

  it('preserves non-standard HTTPS ports in the origin', () => {
    expect(extractServeOrigins({
      Web: {
        [`${EXAMPLE_TS_DNS}:8443`]: { Handlers: {} },
      },
    })).toEqual([`https://${EXAMPLE_TS_DNS}:8443`]);
  });

  it('dedupes duplicate hosts and ignores invalid entries', () => {
    expect(extractServeOrigins({
      Web: {
        [`${EXAMPLE_TS_DNS}:443`]: { Handlers: {} },
        [EXAMPLE_TS_DNS]: { Handlers: {} },
        ':443': { Handlers: {} },
      },
    })).toEqual([`https://${EXAMPLE_TS_DNS}`]);
  });
});

describe('parseTailscaleStatus', () => {
  it('marks authenticated false when tailscale is installed but Self is missing a usable address', () => {
    expect(parseTailscaleStatus({})).toMatchObject({
      authenticated: false,
      ipv4: null,
      dnsName: null,
    });
  });

  it('extracts the first IPv4 and normalized dns name from status json', () => {
    expect(parseTailscaleStatus({
      Self: {
        DNSName: `${EXAMPLE_TS_DNS}.`,
        TailscaleIPs: [EXAMPLE_TS_IPV6, EXAMPLE_TS_IPV4],
      },
    })).toEqual({
      authenticated: true,
      ipv4: EXAMPLE_TS_IPV4,
      dnsName: EXAMPLE_TS_DNS,
    });
  });
});

describe('parseTailscalePathHealth', () => {
  it('reports healthy with no warnings and home DERP when Health is empty', () => {
    expect(parseTailscalePathHealth({
      Health: [],
      Self: { Relay: 'tor' },
      Peer: {},
    })).toEqual({
      healthy: true,
      warnings: [],
      homeDerp: 'tor',
      peers: { total: 0, online: 0, direct: 0, relayed: 0 },
    });
  });

  it('surfaces Tailscale Health warnings and marks unhealthy', () => {
    const result = parseTailscalePathHealth({
      Health: ['DERP region tor is unreachable', '  '],
      Self: { Relay: '' },
    });
    expect(result.healthy).toBe(false);
    expect(result.warnings).toEqual(['DERP region tor is unreachable']);
    expect(result.homeDerp).toBeNull();
  });

  it('classifies online peers as direct or relayed by CurAddr', () => {
    expect(parseTailscalePathHealth({
      Health: [],
      Self: { Relay: 'tor' },
      Peer: {
        keyDirect: { Online: true, CurAddr: '100.64.0.9:41641', Relay: '' },
        keyRelayed: { Online: true, CurAddr: '', Relay: 'sea' },
        keyOffline: { Online: false, CurAddr: '', Relay: 'sea' },
      },
    }).peers).toEqual({ total: 3, online: 2, direct: 1, relayed: 1 });
  });

  it('is defensive against missing or malformed fields', () => {
    expect(parseTailscalePathHealth({})).toEqual({
      healthy: true,
      warnings: [],
      homeDerp: null,
      peers: { total: 0, online: 0, direct: 0, relayed: 0 },
    });
    expect(parseTailscalePathHealth(null).healthy).toBe(true);
  });
});

describe('getTailscaleState', () => {
  it('returns installed false when tailscale is unavailable', () => {
    const exec = () => {
      throw new Error('not found');
    };

    expect(getTailscaleState(exec as never)).toEqual({
      installed: false,
      authenticated: false,
      ipv4: null,
      dnsName: null,
      serveOrigins: [],
      pathHealth: null,
    });
  });

  it('populates pathHealth from the same status json without extra processes', () => {
    const statusJson = JSON.stringify({
      Health: [],
      Self: { DNSName: `${EXAMPLE_TS_DNS}.`, TailscaleIPs: [EXAMPLE_TS_IPV4], Relay: 'tor' },
      Peer: { k: { Online: true, CurAddr: '100.64.0.9:41641' } },
    });
    const exec = ((command: string) => {
      if (command.includes('command -v tailscale')) return '';
      if (command.includes('tailscale status --json')) return statusJson;
      throw new Error('serve inactive');
    }) as never;

    const state = getTailscaleState(exec);
    expect(state.pathHealth).toEqual({
      healthy: true,
      warnings: [],
      homeDerp: 'tor',
      peers: { total: 1, online: 1, direct: 1, relayed: 0 },
    });
  });
});
