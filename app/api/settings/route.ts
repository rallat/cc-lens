import { NextResponse } from 'next/server'
import { readSettings, getClaudeStorageBytes } from '@/lib/claude-reader'
import { redactSettings } from '@/lib/redact-settings'

export const dynamic = 'force-dynamic'

export async function GET() {
  const [settings, storageBytes] = await Promise.all([
    readSettings(),
    getClaudeStorageBytes(),
  ])
  // settings.json holds secrets (env API keys, apiKeyHelper, MCP tokens); mask
  // their values before sending to the browser.
  return NextResponse.json({ settings: redactSettings(settings), storageBytes })
}
