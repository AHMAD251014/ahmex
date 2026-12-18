import net from 'node:net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  if (!net.isIP(normalized)) {
    return true;
  }

  // Handle IPv4-mapped IPv6 like ::ffff:127.0.0.1
  if (normalized.startsWith('::ffff:')) {
    const v4Part = normalized.slice(7);
    if (net.isIPv4(v4Part)) {
      return isPrivateOrReservedIp(v4Part);
    }
  }

  if (net.isIPv4(normalized)) {
    const octets = normalized.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = octets;
    // 0.0.0.0/8 (this network)
    if (a === 0) return true;
    // 10.0.0.0/8 (RFC1918)
    if (a === 10) return true;
    // 100.64.0.0/10 (CGNAT)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 127.0.0.0/8 (loopback)
    if (a === 127) return true;
    // 169.254.0.0/16 (link-local & cloud metadata)
    if (a === 169 && b === 254) return true;
    // 172.16.0.0/12 (RFC1918)
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (octets[2] === 0 || octets[2] === 2)) return true;
    // 198.18.0.0/15 (benchmarking), 198.51.100.0/24, 203.0.113.0/24
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && octets[2] === 100) return true;
    if (a === 203 && b === 0 && octets[2] === 113) return true;
    // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
    if (a >= 224) return true;
    return false;
  }

  // IPv6 checks
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fe80:') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true; // link-local fe80::/10
  }
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) {
    return true; // unique local fc00::/7
  }
  if (normalized.startsWith('ff')) {
    return true; // multicast
  }
  return false;
}

export function validateAuthorizedDomain(rawInput: string): { valid: true; domain: string } | { valid: false; error: string } {
  let cleaned = rawInput.trim().toLowerCase();
  if (!cleaned) {
    return { valid: false, error: 'Please enter a domain name (for example, example.com).' };
  }

  // Strip protocol & path if user pasted URL
  cleaned = cleaned.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();

  if (!cleaned || cleaned.length > 253) {
    return { valid: false, error: 'Domain length must be between 1 and 253 characters.' };
  }

  if (net.isIP(cleaned)) {
    return { valid: false, error: 'Direct IP addresses are not permitted; enter a public hostname you own or are authorized to assess.' };
  }

  if (
    BLOCKED_HOSTNAMES.has(cleaned) ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal') ||
    cleaned.endsWith('.localhost') ||
    cleaned.endsWith('.arpa')
  ) {
    return { valid: false, error: 'Internal, loopback, and reserved hostnames cannot be analyzed.' };
  }

  const domainRegex = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
  if (!domainRegex.test(cleaned)) {
    return { valid: false, error: 'Invalid domain format. Provide a public domain such as example.com.' };
  }

  return { valid: true, domain: cleaned };
}
