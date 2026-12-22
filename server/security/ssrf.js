import net from 'node:net';

const LOCAL_HOSTNAMES = new Set(['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback']);
const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.arpa', '.home', '.lan'];

/**
 * Checks whether an IPv4 address falls into private, loopback, link-local,
 * carrier-grade NAT, documentation, or multicast ranges.
 */
function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast & reserved
  return false;
}

/**
 * Checks whether an IPv6 address is loopback, unspecified, link-local,
 * unique-local (fc00::/7), multicast, or IPv4-mapped private IP.
 */
function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIPv4(mapped);
  }
  if (lower.startsWith('fe80:') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
    return true; // link-local fe80::/10
  }
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
  if (lower.startsWith('ff')) return true; // multicast ff00::/8
  if (lower.startsWith('2001:db8:')) return true; // documentation
  return false;
}

export function isPrivateOrReservedIP(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const clean = ip.replace(/^\[|\]$/g, '').split('%')[0];
  const version = net.isIP(clean);
  if (version === 4) return isPrivateIPv4(clean);
  if (version === 6) return isPrivateIPv6(clean);
  return true;
}

export function validateSubmittedUrl(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') {
    return { valid: false, error: 'URL is required.' };
  }
  const trimmed = rawInput.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    return { valid: false, error: 'URL must be between 1 and 2048 characters.' };
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: `Unsupported protocol "${parsed.protocol}". Only http: and https: are permitted.`,
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { valid: false, error: 'URL does not contain a valid hostname.' };
  }

  if (LOCAL_HOSTNAMES.has(hostname) || BLOCKED_SUFFIXES.some((s) => hostname.endsWith(s))) {
    return {
      valid: false,
      error: `SSRF Protection: Local or internal hostname "${hostname}" is blocked.`,
    };
  }

  if (net.isIP(hostname) && isPrivateOrReservedIP(hostname)) {
    return {
      valid: false,
      error: `SSRF Protection: Private or reserved IP "${hostname}" is blocked.`,
    };
  }

  return {
    valid: true,
    parsed,
    normalizedUrl: parsed.toString(),
    hostname,
    protocol: parsed.protocol.replace(':', ''),
  };
}

export function validateRedirectDestination(targetUrl) {
  const check = validateSubmittedUrl(targetUrl);
  if (!check.valid) {
    return { safe: false, reason: check.error };
  }
  return { safe: true, normalizedUrl: check.normalizedUrl, hostname: check.hostname };
}
