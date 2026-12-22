import net from 'node:net';
import { isPrivateOrReservedIP } from '../security/ssrf.js';
import { getSetting } from '../db.js';

async function fetchWithTimeout(url, options = {}, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    return response;
  } finally {
    clearTimeout(timer);
  }
}

async function lookupSingleIp(ip, timeoutMs) {
  if (isPrivateOrReservedIP(ip)) {
    return {
      ip,
      version: net.isIP(ip) === 6 ? 'IPv6' : 'IPv4',
      blocked: true,
      dataAvailable: false,
      reason: 'Private or reserved IP blocked by SSRF policy',
    };
  }

  const version = net.isIP(ip) === 6 ? 'IPv6' : 'IPv4';
  const ipinfoToken = getSetting('ipinfo_token') || process.env.IPINFO_TOKEN || '';

  // Try IPinfo first if token is configured
  if (ipinfoToken) {
    try {
      const res = await fetchWithTimeout(
        `https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(ipinfoToken)}`,
        { headers: { Accept: 'application/json' } },
        timeoutMs
      );
      if (res.ok) {
        const data = await res.json();
        const orgParts = (data.org || '').split(' ');
        const asn = orgParts[0]?.startsWith('AS') ? orgParts[0] : null;
        const orgName = asn ? orgParts.slice(1).join(' ') : data.org || null;
        return {
          ip,
          version,
          asn,
          asnOrg: orgName,
          isp: orgName,
          hostingProvider: orgName,
          country: data.country || null,
          countryCode: data.country || null,
          region: data.region || null,
          city: data.city || null,
          isHosting: Boolean(data.privacy?.hosting),
          isProxy: Boolean(data.privacy?.proxy),
          isVpn: Boolean(data.privacy?.vpn),
          source: 'ipinfo.io',
          dataAvailable: true,
        };
      }
    } catch {
      // Fall through to ipwho.is
    }
  }

  // Fallback to ipwho.is (no key required, HTTPS)
  try {
    const res = await fetchWithTimeout(
      `https://ipwho.is/${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/json' } },
      timeoutMs
    );
    if (res.ok) {
      const data = await res.json();
      if (data.success !== false) {
        const conn = data.connection || {};
        return {
          ip,
          version,
          asn: conn.asn ? `AS${conn.asn}` : null,
          asnOrg: conn.org || null,
          isp: conn.isp || null,
          hostingProvider: conn.org || conn.isp || null,
          country: data.country || null,
          countryCode: data.country_code || null,
          region: data.region || null,
          city: data.city || null,
          isHosting: false,
          isProxy: false,
          isVpn: false,
          source: 'ipwho.is',
          dataAvailable: true,
        };
      }
    }
  } catch {
    // Graceful unavailable state
  }

  return {
    ip,
    version,
    asn: null,
    asnOrg: null,
    isp: null,
    hostingProvider: null,
    country: null,
    countryCode: null,
    region: null,
    city: null,
    isHosting: false,
    isProxy: false,
    isVpn: false,
    source: 'unavailable',
    dataAvailable: false,
  };
}

export async function retrieveIpIntelligence(ips = [], timeoutMs = 4500) {
  const uniqueIps = [...new Set(ips)].slice(0, 6);
  if (uniqueIps.length === 0) return [];
  return Promise.all(uniqueIps.map((ip) => lookupSingleIp(ip, timeoutMs)));
}
