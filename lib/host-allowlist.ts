// Host-header allowlist used by middleware.ts to stop DNS-rebinding attacks.
//
// cc-lens binds to loopback, but loopback binding alone does NOT stop a website
// the user visits: with DNS rebinding, an attacker's domain can be pointed at
// 127.0.0.1:<port> so the browser treats fetches to it as same-origin and reads
// the user's private ~/.claude data. Rebinding requires a DNS *name*, so we
// accept only loopback names, raw IP literals (keeps LAN-IP access working),
// and any host the user explicitly configured — and reject everything else.

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1'])

/** Extract the host portion of a Host header, dropping the :port.
 *  Handles bracketed IPv6 (`[::1]:3000`) and bare IPv6 (`::1`, no port). */
function parseHost(hostHeader: string): string | null {
  const h = hostHeader.trim().toLowerCase()
  if (!h) return null
  if (h.startsWith('[')) {
    const end = h.indexOf(']')
    return end === -1 ? null : h.slice(1, end)
  }
  const colons = (h.match(/:/g) ?? []).length
  // Exactly one colon → host:port. More than one → bare IPv6 without a port.
  return colons === 1 ? h.slice(0, h.indexOf(':')) : h
}

function isIpLiteral(host: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true // IPv4
  if (host.includes(':') && /^[0-9a-f:]+$/.test(host)) return true // IPv6
  return false
}

export function isAllowedHost(
  hostHeader: string | null,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const host = hostHeader ? parseHost(hostHeader) : null
  if (!host) return false
  if (LOOPBACK.has(host)) return true
  if (isIpLiteral(host)) return true

  // A host the user explicitly bound to (custom --host / CC_LENS_HOST). The
  // wildcard bind addresses are not real hostnames, so they whitelist nothing.
  const configured = [env.CC_LENS_HOST, env.HOSTNAME]
    .filter((v): v is string => typeof v === 'string')
    .map(v => v.trim().toLowerCase())
    .filter(v => v && v !== '0.0.0.0' && v !== '::')
  if (configured.includes(host)) return true

  // Explicit escape hatch for advanced setups (reverse proxies, custom DNS).
  const allowed = (env.CC_LENS_ALLOWED_HOSTS ?? '')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
  return allowed.includes(host)
}
