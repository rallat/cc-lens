// /api/settings serves ~/.claude/settings.json to the browser. That file
// routinely holds secrets — API keys under `env`, `apiKeyHelper`, and MCP
// server tokens/headers — so mask secret VALUES before they leave the server.
// Keys are preserved so the user still sees what's configured.

const MASK = '••••••• hidden'

// Key names whose value is a secret, anywhere in the tree. Matches as a
// substring so camelCase (githubToken), snake_case (api_key), and kebab-case
// all hit. `authoriz` (not bare `auth`) avoids masking fields like `author`.
const SENSITIVE_KEY = /(api[_-]?key|access[_-]?key|secret|pass(word|wd)|credential|bearer|token|authoriz)/i
// Top-level keys whose value is a secret (or runs a command that prints one).
const TOP_LEVEL_MASK = new Set(['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport'])
// Objects whose every value is masked regardless of the child key.
const MASK_ALL_VALUES_UNDER = new Set(['env', 'headers'])
// CLI flags (e.g. in mcpServers.*.args) whose following value is a secret.
const SECRET_ARG_FLAGS = new Set(['--token', '--api-key', '--apikey', '--password', '--secret', '-t'])

/** A long, opaque token-like string (base64/hex/jwt-ish). */
function looksLikeSecretValue(s: string): boolean {
  if (/^--?(token|api[-_]?key|password|secret)=/i.test(s)) return true
  return /^[A-Za-z0-9+/=._-]{20,}$/.test(s)
}

function isSecretArg(arr: unknown[], i: number): boolean {
  const el = arr[i]
  if (typeof el !== 'string') return false
  const prev = arr[i - 1]
  if (typeof prev === 'string' && SECRET_ARG_FLAGS.has(prev.toLowerCase())) return true
  return looksLikeSecretValue(el)
}

interface Ctx {
  maskAll: boolean
  parentKey?: string
}

function redactNode(node: unknown, ctx: Ctx): unknown {
  if (Array.isArray(node)) {
    return node.map((item, i) => {
      if (ctx.maskAll) return MASK
      if (ctx.parentKey === 'args' && isSecretArg(node, i)) return MASK
      return redactNode(item, { maskAll: false })
    })
  }
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (ctx.maskAll) {
        out[k] = MASK
      } else if (SENSITIVE_KEY.test(k) || TOP_LEVEL_MASK.has(k)) {
        out[k] = MASK
      } else {
        out[k] = redactNode(v, { maskAll: MASK_ALL_VALUES_UNDER.has(k.toLowerCase()), parentKey: k })
      }
    }
    return out
  }
  return node
}

/** Return a deep copy of settings with secret values masked. Input is never mutated. */
export function redactSettings(raw: Record<string, unknown>): Record<string, unknown> {
  return redactNode(raw, { maskAll: false }) as Record<string, unknown>
}
