export interface Env {
  CF_ZONE_ID: string;
  CF_API_TOKEN: string;
  LAN_ZONE_SUFFIX: string; // e.g. ".lan.diyunc.cc"
}

export interface LanDnsUpdatePayload {
  hostname: string;
  lan_ipv4: string;
  timestamp_sec: number;
  nonce: string;
  pubkey_hex: string;
  signature_hex: string;
}

export interface AcmeTxtPayload {
  hostname: string;
  txt_value: string;
  timestamp_sec: number;
  nonce: string;
  pubkey_hex: string;
  signature_hex: string;
}

const MAX_SKEW_SEC = 60;

export function hexToBytes(hex: string): Uint8Array | null {
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Strict RFC 1918 + CGNAT (100.64.0.0/10) private IPv4 validator. */
export function isPrivateLanIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  if (octets.some((o) => o < 0 || o > 255)) return false;
  const [a, b] = octets;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

/** Derive stable 6-hex-char device short ID from Ed25519 public key bytes. */
export async function deriveShortId(pubKeyBytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', pubKeyBytes as BufferSource);
  return bytesToHex(new Uint8Array(digest)).slice(0, 6);
}

/** Verify `<slug>-<shortId><suffix>` format and ownership against `shortId`. */
export function verifyHostnameOwnership(
  hostname: string,
  shortId: string,
  suffix: string,
): boolean {
  const lower = hostname.toLowerCase();
  const sfx = suffix.toLowerCase();
  if (!lower.endsWith(sfx)) return false;
  const label = lower.slice(0, lower.length - sfx.length);
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(label)) return false;
  return label.endsWith(`-${shortId}`);
}

export async function verifyEd25519Signature(
  pubKeyHex: string,
  signatureHex: string,
  message: string,
): Promise<boolean> {
  const pub = hexToBytes(pubKeyHex);
  const sig = hexToBytes(signatureHex);
  if (!pub || pub.length !== 32 || !sig || sig.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey('raw', pub as BufferSource, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify(
      { name: 'Ed25519' },
      key,
      sig as BufferSource,
      new TextEncoder().encode(message) as BufferSource,
    );
  } catch {
    return false;
  }
}

async function upsertDnsRecord(
  env: Env,
  type: 'A' | 'TXT',
  name: string,
  content: string,
): Promise<Response> {
  const base = `https://api.cloudflare.com/client/v4/zones/${env.CF_ZONE_ID}/dns_records`;
  const headers = {
    Authorization: `Bearer ${env.CF_API_TOKEN}`,
    'Content-Type': 'application/json',
  };
  const listRes = await fetch(`${base}?type=${type}&name=${encodeURIComponent(name)}`, { headers });
  const listJson = (await listRes.json()) as { result?: Array<{ id: string }> };
  const existingId = listJson.result?.[0]?.id;

  const wireContent = type === 'TXT' ? `"${content}"` : content;
  const payload = JSON.stringify({ type, name, content: wireContent, ttl: 60, proxied: false });
  const target = existingId ? `${base}/${existingId}` : base;
  const method = existingId ? 'PUT' : 'POST';
  const res = await fetch(target, { method, headers, body: payload });
  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    return new Response(
      JSON.stringify({ error: 'cloudflare_dns_api_failed', status: res.status, detail }),
      { status: 502, headers: { 'Content-Type': 'application/json' } },
    );
  }
  return new Response(JSON.stringify({ ok: true, name, type, ttl: 60 }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    if (request.method === 'GET' && url.pathname === '/health') {
      return new Response(
        JSON.stringify({ ok: true, zone: env.LAN_ZONE_SUFFIX }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (request.method === 'PUT' && url.pathname === '/v1/lan-dns') {
      const body = (await request.json().catch(() => null)) as LanDnsUpdatePayload | null;
      if (!body || Math.abs(nowSec - body.timestamp_sec) > MAX_SKEW_SEC) {
        return new Response(JSON.stringify({ error: 'invalid_or_expired_request' }), { status: 400 });
      }
      if (!isPrivateLanIpv4(body.lan_ipv4)) {
        return new Response(JSON.stringify({ error: 'non_private_ip_rejected' }), { status: 403 });
      }
      const pubBytes = hexToBytes(body.pubkey_hex);
      if (!pubBytes || pubBytes.length !== 32) {
        return new Response(JSON.stringify({ error: 'invalid_pubkey' }), { status: 400 });
      }
      const shortId = await deriveShortId(pubBytes);
      if (!verifyHostnameOwnership(body.hostname, shortId, env.LAN_ZONE_SUFFIX)) {
        return new Response(JSON.stringify({ error: 'hostname_ownership_mismatch' }), { status: 403 });
      }
      const canonical = `lan-dns|${body.hostname.toLowerCase()}|${body.lan_ipv4}|${body.timestamp_sec}|${body.nonce}`;
      if (!(await verifyEd25519Signature(body.pubkey_hex, body.signature_hex, canonical))) {
        return new Response(JSON.stringify({ error: 'invalid_signature' }), { status: 401 });
      }
      return upsertDnsRecord(env, 'A', body.hostname.toLowerCase(), body.lan_ipv4);
    }

    if (request.method === 'POST' && url.pathname === '/v1/acme-txt') {
      const body = (await request.json().catch(() => null)) as AcmeTxtPayload | null;
      if (!body || Math.abs(nowSec - body.timestamp_sec) > MAX_SKEW_SEC || !body.txt_value) {
        return new Response(JSON.stringify({ error: 'invalid_or_expired_request' }), { status: 400 });
      }
      const pubBytes = hexToBytes(body.pubkey_hex);
      if (!pubBytes || pubBytes.length !== 32) {
        return new Response(JSON.stringify({ error: 'invalid_pubkey' }), { status: 400 });
      }
      const shortId = await deriveShortId(pubBytes);
      if (!verifyHostnameOwnership(body.hostname, shortId, env.LAN_ZONE_SUFFIX)) {
        return new Response(JSON.stringify({ error: 'hostname_ownership_mismatch' }), { status: 403 });
      }
      const canonical = `acme-txt|${body.hostname.toLowerCase()}|${body.txt_value}|${body.timestamp_sec}|${body.nonce}`;
      if (!(await verifyEd25519Signature(body.pubkey_hex, body.signature_hex, canonical))) {
        return new Response(JSON.stringify({ error: 'invalid_signature' }), { status: 401 });
      }
      return upsertDnsRecord(env, 'TXT', `_acme-challenge.${body.hostname.toLowerCase()}`, body.txt_value);
    }

    return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 });
  },
};
