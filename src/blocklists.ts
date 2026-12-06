import { normalizeHostname } from './shared/hosts.ts'

export let blocklist: Set<string> | undefined

export type LoadBlocklistsOptions = {
  coldBaseMs?: number
  coldMaxMs?: number
  refreshBaseMs?: number
  refreshMaxMs?: number
  jitter?: () => number
}

const DEFAULT_COLD_BASE_MS = 2_000
const DEFAULT_COLD_MAX_MS = 60_000
const DEFAULT_REFRESH_BASE_MS = 30_000
const DEFAULT_REFRESH_MAX_MS = 60 * 60_000

let inFlight: Promise<void> | undefined
let retryTimer: ReturnType<typeof setTimeout> | undefined
let consecutiveFailures = 0

export function clearBlocklistRetry() {
  if (retryTimer) {
    clearTimeout(retryTimer)
    retryTimer = undefined
  }
}

export function nextBlocklistRetryDelayMs(
  failures: number,
  hasLoaded: boolean,
  opts?: LoadBlocklistsOptions,
): number {
  const base = hasLoaded ? (opts?.refreshBaseMs ?? DEFAULT_REFRESH_BASE_MS) : (opts?.coldBaseMs ?? DEFAULT_COLD_BASE_MS)
  const max = hasLoaded ? (opts?.refreshMaxMs ?? DEFAULT_REFRESH_MAX_MS) : (opts?.coldMaxMs ?? DEFAULT_COLD_MAX_MS)
  const exp = Math.min(max, base * 2 ** Math.min(Math.max(0, failures - 1), 20))
  const r = Math.min(1, Math.max(0, opts?.jitter ? opts.jitter() : Math.random()))
  return Math.max(1, Math.round(exp * (0.75 + 0.25 * r)))
}

export function loadBlocklists(opts?: LoadBlocklistsOptions): Promise<void> {
  if (inFlight) return inFlight
  const effectiveOpts = opts && typeof opts === 'object' ? opts : undefined
  clearBlocklistRetry()
  const run = (async () => {
    try {
      const urls = (process.env.BROWSER_BLOCKLISTS ?? 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt').split(/\s+/).filter(Boolean)
      const lists = await Promise.all(urls.map(async url => {
        const res = await fetch(url, { signal: AbortSignal.timeout(60_000) })
        if (!res.ok) throw new Error(`${url}: ${res.status}`)
        return await res.text()
      }))
      const next = new Set<string>()
      for (const [i, list] of lists.entries()) {
        const domains = list.split('\n').map(line => line.split('#')[0].trim().toLowerCase().replace(/\.$/, '')).filter(Boolean)
        // An empty file, or a page of HTML where a list was, as from a captive portal or an outage, is a failed fetch.
        if (!domains.length || !domains.every(d => /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(d))) throw new Error(`${urls[i]}: not a list of domains`)
        for (const domain of domains) next.add(domain)
      }
      if (blocklist && next.size < blocklist.size / 2) throw new Error(`${next.size} domains, fewer than half the ${blocklist.size} in use`)
      blocklist = next
      consecutiveFailures = 0
      clearBlocklistRetry()
    } catch (e) {
      console.error('loading blocklists:', e)
      consecutiveFailures++
      clearBlocklistRetry()
      const delay = nextBlocklistRetryDelayMs(consecutiveFailures, Boolean(blocklist), effectiveOpts)
      retryTimer = setTimeout(() => {
        retryTimer = undefined
        void loadBlocklists(effectiveOpts)
      }, delay)
      retryTimer.unref()
    } finally {
      inFlight = undefined
    }
  })()
  inFlight = run
  return run
}

export const isBlocked = (host: string, opts?: { strict?: boolean }) => {
  if (!blocklist) return true
  const norm = normalizeHostname(host)
  const effective = norm ?? (opts?.strict === false ? host.toLowerCase().replace(/\.$/, '') : null)
  if (!effective) return true
  const parts = effective.split('.')
  return parts.some((_, i) => blocklist!.has(parts.slice(i).join('.')))
}
