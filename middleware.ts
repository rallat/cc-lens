import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'
import { isAllowedHost } from '@/lib/host-allowlist'

// Reject requests whose Host header isn't loopback / an IP literal / a host the
// user explicitly configured. Without this, DNS rebinding lets any website the
// user visits reach this loopback server and read their private ~/.claude data.
// Runs on the Node.js runtime so it can read runtime env vars (CC_LENS_HOST etc.).
export const runtime = 'nodejs'

export function middleware(req: NextRequest) {
  if (!isAllowedHost(req.headers.get('host'))) {
    return new NextResponse('Forbidden: host not allowed', { status: 403 })
  }
  return NextResponse.next()
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
}
