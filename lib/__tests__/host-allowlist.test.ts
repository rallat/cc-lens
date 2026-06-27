import { describe, it, expect } from 'vitest'
import { isAllowedHost } from '@/lib/host-allowlist'

describe('isAllowedHost', () => {
  const noEnv = {} as NodeJS.ProcessEnv

  it('allows loopback names and addresses', () => {
    expect(isAllowedHost('localhost:3000', noEnv)).toBe(true)
    expect(isAllowedHost('127.0.0.1:49500', noEnv)).toBe(true)
    expect(isAllowedHost('[::1]:3000', noEnv)).toBe(true)
    expect(isAllowedHost('localhost', noEnv)).toBe(true)
  })

  it('allows raw IP literals (keeps LAN-IP access working)', () => {
    expect(isAllowedHost('192.168.1.5:3000', noEnv)).toBe(true)
    expect(isAllowedHost('10.0.0.2', noEnv)).toBe(true)
    expect(isAllowedHost('[fe80::1]:3000', noEnv)).toBe(true)
  })

  it('rejects arbitrary DNS hostnames (the DNS-rebinding vector)', () => {
    expect(isAllowedHost('evil.com', noEnv)).toBe(false)
    expect(isAllowedHost('attacker.example:3000', noEnv)).toBe(false)
    expect(isAllowedHost('localhost.evil.com', noEnv)).toBe(false)
  })

  it('rejects empty / missing host', () => {
    expect(isAllowedHost(null, noEnv)).toBe(false)
    expect(isAllowedHost('', noEnv)).toBe(false)
    expect(isAllowedHost('   ', noEnv)).toBe(false)
  })

  it('allows a host the user explicitly configured', () => {
    expect(isAllowedHost('my-box.local:3000', { CC_LENS_HOST: 'my-box.local' } as NodeJS.ProcessEnv)).toBe(true)
    expect(isAllowedHost('devhost', { HOSTNAME: 'devhost' } as NodeJS.ProcessEnv)).toBe(true)
  })

  it('allows hosts from the CC_LENS_ALLOWED_HOSTS escape hatch', () => {
    const env = { CC_LENS_ALLOWED_HOSTS: 'proxy.internal, dash.lan' } as NodeJS.ProcessEnv
    expect(isAllowedHost('proxy.internal', env)).toBe(true)
    expect(isAllowedHost('dash.lan:8080', env)).toBe(true)
    expect(isAllowedHost('other.internal', env)).toBe(false)
  })

  it('wildcard bind addresses do not whitelist any DNS name', () => {
    expect(isAllowedHost('evil.com', { HOSTNAME: '0.0.0.0' } as NodeJS.ProcessEnv)).toBe(false)
    expect(isAllowedHost('evil.com', { CC_LENS_HOST: '::' } as NodeJS.ProcessEnv)).toBe(false)
  })
})
