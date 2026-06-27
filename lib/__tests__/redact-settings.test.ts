import { describe, it, expect } from 'vitest'
import { redactSettings } from '@/lib/redact-settings'

const MASK = '••••••• hidden'

describe('redactSettings', () => {
  it('masks env values but keeps the keys', () => {
    const out = redactSettings({ env: { ANTHROPIC_API_KEY: 'sk-ant-123', FOO: 'bar' } })
    expect(out.env).toEqual({ ANTHROPIC_API_KEY: MASK, FOO: MASK })
  })

  it('masks apiKeyHelper and aws credential commands', () => {
    const out = redactSettings({
      apiKeyHelper: '/bin/echo sk-secret',
      awsAuthRefresh: 'aws sso login',
      awsCredentialExport: 'aws creds',
    })
    expect(out.apiKeyHelper).toBe(MASK)
    expect(out.awsAuthRefresh).toBe(MASK)
    expect(out.awsCredentialExport).toBe(MASK)
  })

  it('masks nested mcpServers env and headers', () => {
    const out = redactSettings({
      mcpServers: {
        linear: {
          command: 'npx',
          env: { LINEAR_API_KEY: 'lin_abc' },
          headers: { Authorization: 'Bearer xyz' },
        },
      },
    })
    const linear = (out.mcpServers as Record<string, Record<string, unknown>>).linear
    expect(linear.command).toBe('npx')
    expect(linear.env).toEqual({ LINEAR_API_KEY: MASK })
    expect(linear.headers).toEqual({ Authorization: MASK })
  })

  it('masks values of secret-named keys anywhere', () => {
    const out = redactSettings({ githubToken: 'ghp_123', nested: { myPassword: 'hunter2' } })
    expect(out.githubToken).toBe(MASK)
    expect((out.nested as Record<string, unknown>).myPassword).toBe(MASK)
  })

  it('masks secret-looking args but keeps ordinary ones', () => {
    const out = redactSettings({
      mcpServers: { srv: { args: ['--port', '3000', '--token', 'abcdef0123456789abcd', 'run'] } },
    })
    const args = (out.mcpServers as Record<string, Record<string, unknown>>).srv.args
    expect(args).toEqual(['--port', '3000', '--token', MASK, 'run'])
  })

  it('leaves non-sensitive scalars untouched', () => {
    const input = { model: 'claude-opus-4-8', theme: 'dark', autoUpdates: true, count: 5 }
    expect(redactSettings(input)).toEqual(input)
  })

  it('does not mutate the input', () => {
    const input = { env: { KEY: 'secret' } }
    redactSettings(input)
    expect(input.env.KEY).toBe('secret')
  })
})
