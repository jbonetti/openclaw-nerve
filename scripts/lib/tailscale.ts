import { execSync } from 'node:child_process';

export interface TailscalePathHealth {
  /** True when Tailscale reports no Health warnings of its own. */
  healthy: boolean;
  /** Raw warning strings from the status `Health` array. */
  warnings: string[];
  /** Home DERP region code (Self.Relay), or null if unset. */
  homeDerp: string | null;
  peers: {
    total: number;
    /** Peers currently reachable (Online === true). */
    online: number;
    /** Online peers with a direct path (CurAddr set). */
    direct: number;
    /** Online peers routed through DERP (no direct path). */
    relayed: number;
  };
}

export interface TailscaleState {
  installed: boolean;
  authenticated: boolean;
  ipv4: string | null;
  dnsName: string | null;
  serveOrigins: string[];
  /** Path health parsed from the same `tailscale status --json`, or null if unavailable. */
  pathHealth: TailscalePathHealth | null;
}

type ExecLike = (command: string, options?: Record<string, unknown>) => string | Buffer;

function toText(value: string | Buffer): string {
  return typeof value === 'string' ? value : value.toString('utf8');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function findFirstIpv4(values: unknown): string | null {
  if (!Array.isArray(values)) return null;
  for (const value of values) {
    if (typeof value === 'string' && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value.trim())) {
      return value.trim();
    }
  }
  return null;
}

function parseJson(text: string): unknown {
  return JSON.parse(text) as unknown;
}

function toTrimmedStrings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (trimmed) out.push(trimmed);
  }
  return out;
}

export function normalizeDnsName(value: string | null | undefined): string | null {
  const trimmed = (value || '').trim();
  if (!trimmed) return null;
  return trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
}

export function extractServeOrigins(json: unknown): string[] {
  if (!isRecord(json) || !isRecord(json.Web)) return [];

  const origins = new Set<string>();
  for (const rawKey of Object.keys(json.Web)) {
    const key = rawKey.trim();
    if (!key) continue;

    const portMatch = key.match(/:(\d+)$/);
    const port = portMatch?.[1] || null;
    const hostPart = portMatch ? key.slice(0, -portMatch[0].length) : key;
    const host = normalizeDnsName(hostPart);
    if (!host) continue;

    if (port === '80') {
      origins.add(`http://${host}`);
    } else if (!port || port === '443') {
      origins.add(`https://${host}`);
    } else {
      origins.add(`https://${host}:${port}`);
    }
  }

  return [...origins];
}

export function parseTailscaleStatus(json: unknown): Pick<TailscaleState, 'authenticated' | 'ipv4' | 'dnsName'> {
  if (!isRecord(json) || !isRecord(json.Self)) {
    return {
      authenticated: false,
      ipv4: null,
      dnsName: null,
    };
  }

  const self = json.Self;
  const dnsName = normalizeDnsName(typeof self.DNSName === 'string' ? self.DNSName : null);
  const ipv4 = findFirstIpv4(self.TailscaleIPs);

  return {
    authenticated: Boolean(ipv4 || dnsName),
    ipv4,
    dnsName,
  };
}

export function parseTailscalePathHealth(json: unknown): TailscalePathHealth {
  const warnings = isRecord(json) ? toTrimmedStrings(json.Health) : [];

  let homeDerp: string | null = null;
  if (isRecord(json) && isRecord(json.Self) && typeof json.Self.Relay === 'string') {
    const relay = json.Self.Relay.trim();
    if (relay) homeDerp = relay;
  }

  let total = 0;
  let online = 0;
  let direct = 0;
  let relayed = 0;

  if (isRecord(json) && isRecord(json.Peer)) {
    for (const key of Object.keys(json.Peer)) {
      const peer = json.Peer[key];
      if (!isRecord(peer)) continue;
      total += 1;
      if (peer.Online !== true) continue;
      online += 1;
      const hasDirect = typeof peer.CurAddr === 'string' && peer.CurAddr.trim().length > 0;
      if (hasDirect) direct += 1;
      else relayed += 1;
    }
  }

  return {
    healthy: warnings.length === 0,
    warnings,
    homeDerp,
    peers: { total, online, direct, relayed },
  };
}

export function getTailscaleState(exec: ExecLike = execSync): TailscaleState {
  try {
    exec('command -v tailscale', { stdio: 'pipe', timeout: 3000 });
  } catch {
    return {
      installed: false,
      authenticated: false,
      ipv4: null,
      dnsName: null,
      serveOrigins: [],
      pathHealth: null,
    };
  }

  let status: Pick<TailscaleState, 'authenticated' | 'ipv4' | 'dnsName'> = {
    authenticated: false,
    ipv4: null,
    dnsName: null,
  };
  let serveOrigins: string[] = [];
  let pathHealth: TailscalePathHealth | null = null;

  try {
    const statusJson = parseJson(toText(exec('tailscale status --json 2>/dev/null', { stdio: 'pipe', timeout: 3000 })));
    status = parseTailscaleStatus(statusJson);
    pathHealth = parseTailscalePathHealth(statusJson);
  } catch {
    // leave default unauthenticated state
  }

  try {
    const serveJson = parseJson(toText(exec('tailscale serve status --json 2>/dev/null', { stdio: 'pipe', timeout: 3000 })));
    serveOrigins = extractServeOrigins(serveJson);
  } catch {
    // serve may be inactive or unsupported
  }

  return {
    installed: true,
    authenticated: status.authenticated,
    ipv4: status.ipv4,
    dnsName: status.dnsName,
    serveOrigins,
    pathHealth,
  };
}
