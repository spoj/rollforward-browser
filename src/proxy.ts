import http from 'node:http'
import https from 'node:https'
import tls from 'node:tls'
import net from 'node:net'
import dns from 'node:dns'
import { Duplex } from 'node:stream'
import { isBlocked } from './blocklists.ts'
import {
  compileDisallowRules,
  hostMatchesHardExcept,
  isHostDisallowedCompiled,
  normalizeHostname,
} from './shared/hosts.ts'
import { page } from './page.ts'
import { Guard, HOLD_MS, type GuardLog } from './guard.ts'
import { exactPreview, guardedTarget } from './guard-evidence.ts'
import {
  DESC_V,
  EXTRACTOR_V,
  MAX_PREFIX_BYTES,
  SAFE_METHODS,
  decompressPrefix,
  extractSemantic,
  normalizeContentType,
  parseSemanticMethods,
  type BodyOmittedReason,
  type SharedSafeRequestProjection,
} from './extract.ts'
import { isLogoutUrl } from './shared/redact.ts'
import {
  REDACT_V,
  SecretVault,
  isAuthUrl,
  sanitizeUrl,
  scrubDeep,
  scrubText,
  truncateUtf8HeadTail,
} from './redact.ts'

export { DESC_V }

export type AuditV2Config = {
  v: 2
  cdp?: boolean
  hud?: boolean
  shots?: boolean
  intent?: { run: number; series?: string; taskSummary?: string }
}

export type SafeRequestProjection = SharedSafeRequestProjection & {
  cdpCursor?: number
  httpCursor?: number
  bodyPreview?: string
  reqTrunc?: true
  reqOmitted?: BodyOmittedReason
  logoutNav?: true
}

export type V2Entry = SafeRequestProjection & {
  guard?: GuardLog
  n: number
  rec?: 'http'
  status: number
  blocked?: string
  error?: string
  resType?: string
  reqBytes?: number
  resBytes?: number
  headerMs?: number
  ms?: number
  dispatch: 'not_dispatched' | 'dispatched' | 'unknown'
  liveAtEnd?: true
  incomplete?: true
}

export type LateOutcomeEntry = {
  n: number
  rec: 'http_end'
  ref: number
  t: string
  dispatch?: 'dispatched' | 'unknown'
  status?: number
  reqBytes?: number
  resBytes?: number
  ms: number
  error?: string
  incomplete?: true
}

export type SummaryEntry = {
  n: number
  rec: '_summary'
  t: string
  droppedGets: number
  refusedFullCount: number
  incompleteAtSeal: number
  droppedLateOutcomes?: number
}

export type LogRecord = V2Entry | LateOutcomeEntry | SummaryEntry
export type Entry = V2Entry

export class ByteBudget {
  private used = 0
  readonly maxBytes: number

  constructor(maxBytes = 32 * 1024 * 1024) {
    this.maxBytes = maxBytes
  }

  tryAcquire(bytes: number): boolean {
    if (bytes <= 0) return true
    if (this.used + bytes > this.maxBytes) return false
    this.used += bytes
    return true
  }

  release(bytes: number): void {
    if (bytes > 0) this.used = Math.max(0, this.used - bytes)
  }

  getUsedBytes(): number {
    return this.used
  }
}

function createPrefixTee(
  req: http.IncomingMessage,
  byteBudget: ByteBudget,
  hasPotentialBody: boolean,
  prefixTimeoutMs: number,
  skipCapture = false,
) {
  const chunks: Buffer[] = []
  const reasons: string[] = []
  let len = 0, acquired = 0, totalBytes = 0
  let frozen = !hasPotentialBody, complete = false, budgetHit = false, released = false
  let transport: 'complete' | 'truncated' | 'not-read' = hasPotentialBody ? 'truncated' : 'not-read'
  let prefixTimer: NodeJS.Timeout | undefined

  const freeze = (isComplete: boolean, reason?: string) => {
    if (frozen) return
    frozen = true
    clearTimeout(prefixTimer)
    complete = isComplete
    transport = isComplete ? 'complete' : 'truncated'
    if (reason && !reasons.includes(reason)) reasons.push(reason)
  }

  if (hasPotentialBody) {
    prefixTimer = setTimeout(() => freeze(false, 'prefix-timeout'), prefixTimeoutMs)
    prefixTimer.unref()
  }

  req.on('data', (chunk: Buffer) => {
    totalBytes += chunk.length
    if (released || skipCapture) return
    if (!hasPotentialBody && transport === 'not-read') {
      frozen = false; complete = false; transport = 'truncated'
    }
    if (frozen) return
    if (len >= MAX_PREFIX_BYTES) return freeze(false, '>64KiB')
    const take = Math.min(chunk.length, MAX_PREFIX_BYTES - len)
    if (!byteBudget.tryAcquire(take)) {
      budgetHit = true
      return freeze(false, 'budget')
    }
    acquired += take
    chunks.push(Buffer.from(chunk.subarray(0, take)))
    len += take
    if (chunk.length > take) freeze(false, '>64KiB')
  })
  req.on('end', () => { if (!frozen) freeze(true) })

  return {
    get totalBytes() { return totalBytes },
    takeAndRelease() {
      if (!frozen) freeze(req.readableEnded)
      const prefixBuf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks)
      released = true
      clearTimeout(prefixTimer)
      if (acquired > 0) { byteBudget.release(acquired); acquired = 0 }
      chunks.length = 0
      return { prefixBuf, bodyComplete: complete, transport, transportReasons: reasons, budgetHit }
    },
  }
}

export type ProxyV2Options = {
  guard?: Guard
  siteName?: string
  vault?: SecretVault
  getCdpCursor?: () => number
  isLiveOrCooldown?: () => boolean
  byteBudget?: ByteBudget
  prefixTimeoutMs?: number
  streamTimeoutMs?: number
  maxLogBytes?: number
  maxUpstreams?: number
  maxPreviewBytes?: number
}

export type ProxyController = {
  stopAdmission: () => void
  finalizeAtSeal: () => { logCursor: number; droppedGets: number; refusedFull: number }
  getLogPage: (after: number, limit?: number) => {
    oldestCursor: number
    nextCursor: number
    hasMore: boolean
    dropped: number
    entries: LogRecord[]
  }
  getCurrentCursor: () => number
  getDroppedCount: () => number
  clear: () => void
}

export type ProxyServer = http.Server & {
  controller: ProxyController
  ready: Promise<void>
}

export type Site = {
  hosts: string[]
  internalHosts?: string[]
  start_url?: string
  siteName?: string
  headers?: Record<string, string>
  public?: boolean
  open?: boolean
  except?: string[]
  hardExcept?: string[]
  disallow?: string[]
  httpsOnlyExternal?: boolean
  strictHosts?: boolean
  via?: { url: string, token: string, hosts: string[] }
}
type Target = { scheme: string, authority: string }

const ALLOWED_FETCH_DESTS = new Set([
  'audio', 'audioworklet', 'document', 'embed', 'empty', 'fencedframe', 'font', 'frame',
  'iframe', 'image', 'manifest', 'object', 'paintworklet', 'report', 'script',
  'serviceworker', 'sharedworker', 'style', 'track', 'video', 'webidentity', 'worker', 'xslt',
])

const MAX_ENTRY_BYTES = 12 * 1024
const MAX_PREVIEW_BYTES_PER_SESSION = 256 * 1024
const MAX_PAGE_BYTES = 4 * 1024 * 1024

const internal = new net.BlockList(), never = new net.BlockList()
for (const [a, n] of [['0.0.0.0', 8], ['127.0.0.0', 8], ['169.254.0.0', 16], ['168.63.129.16', 32]] as const) for (const l of [internal, never]) l.addSubnet(a, n, 'ipv4')
for (const [a, n] of [['::', 127], ['fe80::', 10], ['fd00:ec2::254', 128]] as const) for (const l of [internal, never]) l.addSubnet(a, n, 'ipv6')
for (const [a, n] of [['10.0.0.0', 8], ['100.64.0.0', 10], ['172.16.0.0', 12], ['192.168.0.0', 16]] as const) internal.addSubnet(a, n, 'ipv4')
internal.addSubnet('fc00::', 7, 'ipv6')

export const isInternal = (address: string, family: number, list = internal) => {
  const v4 = family === 6 ? /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)?.[1] : undefined
  return v4 ? list.check(v4, 'ipv4') : list.check(address, family === 6 ? 'ipv6' : 'ipv4')
}
export const isNever = (address: string, family: number) => isInternal(address, family, never)

const hopByHop = ['connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'te', 'trailer', 'transfer-encoding', 'upgrade']

const plain = (socket: net.Socket) => {
  const d = new Duplex({
    read: () => socket.resume(),
    write: (chunk, encoding, cb) => socket.write(chunk, encoding, cb),
    final: cb => socket.end(cb),
    destroy: (err, cb) => { socket.destroy(); cb(err) },
  })
  socket.on('data', c => d.push(c) || socket.pause())
  socket.on('end', () => d.push(null))
  socket.on('close', () => { if (!d.destroyed) d.destroy() })
  socket.on('error', err => { if (!d.destroyed) d.destroy(err) })
  return d
}

const extractAuthorityHost = (authority: string): string => {
  if (typeof authority !== 'string') return ''
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']')
    return end >= 0 ? authority.slice(0, end + 1) : authority
  }
  return authority.split(':')[0]
}

function classifyMethod(method: string | undefined, headers: Record<string, string | string[] | undefined>) {
  const sem = parseSemanticMethods(method, headers)
  return { ...sem, hasOverride: sem.hdr !== undefined }
}

function sanitizeDest(headers: Record<string, string | string[] | undefined>): string | undefined {
  const raw = headers['sec-fetch-dest']
  if (typeof raw !== 'string' || !raw) return undefined
  const v = raw.trim().toLowerCase()
  return ALLOWED_FETCH_DESTS.has(v) ? v : 'other'
}

function parseDeclaredBytes(headers: Record<string, string | string[] | undefined>): number | undefined {
  const cl = headers['content-length']
  if (typeof cl !== 'string') return undefined
  const n = Number(cl.trim())
  return Number.isInteger(n) && n >= 0 ? n : undefined
}

export function startProxy(
  path: string,
  site: Site,
  key: { key: string; cert: string },
  isLive: () => boolean,
  log: LogRecord[],
  onWrite?: () => void,
  liveGen?: () => number,
  opts?: ProxyV2Options,
): ProxyServer {
  const guard = opts?.guard
  const vault = opts?.vault ?? (guard ? new SecretVault() : undefined)
  if (guard) vault!.ingestTrustedHeaders(site.headers, site.via?.token)
  const siteName = site.siteName ?? opts?.siteName ?? (site.start_url ? URL.parse(site.start_url)?.hostname : undefined) ?? site.hosts[0] ?? 'site'
  const byteBudget = opts?.byteBudget ?? new ByteBudget()
  const prefixTimeoutMs = opts?.prefixTimeoutMs ?? 10_000
  const streamTimeoutMs = opts?.streamTimeoutMs ?? 35_000
  const maxLogBytes = opts?.maxLogBytes ?? 6 * 1024 * 1024
  const maxPreviewBytes = opts?.maxPreviewBytes ?? MAX_PREVIEW_BYTES_PER_SESSION
  const isLiveNow = () => guard?.manual || (opts?.isLiveOrCooldown ?? isLive)()
  let offeredPreviewBytes = 0

  let seqCounter = 0
  let cursorCounter = 0
  let logBytes = 0
  let previewBytes = 0
  let inflightSiteWrites = 0
  let droppedGets = 0
  let refusedFullCount = 0
  let incompleteAtSeal = 0
  let droppedLateOutcomes = 0
  let gate: 'open' | 'stopped' | 'sealed' = 'open'
  const closed = () => gate !== 'open' || guard?.stopped || guard?.expired
  const activeUpstreams = new Set<http.ClientRequest | net.Socket>()
  const maxUpstreams = Math.min(256, opts?.maxUpstreams ?? 256)
  const atCapacity = () => guard && activeUpstreams.size >= maxUpstreams
  const activeTunnels = new Set<net.Socket>()
  const activeUpgradeSockets = new Set<net.Socket>()
  const activeInFlight = new Map<number, { finalize: () => void }>()

  const strictHosts =
    site.strictHosts ??
    Boolean(site.disallow !== undefined || site.hardExcept !== undefined || site.httpsOnlyExternal !== undefined)
  const compiledDisallow = site.disallow?.length ? compileDisallowRules(site.disallow) : undefined

  const legacyMatches = (list: string[], rawHost: string) => {
    const h = rawHost.toLowerCase()
    return list.some(pat => {
      const p = pat.toLowerCase()
      return p === h || (p.startsWith('*.') && h.endsWith(p.slice(1)))
    })
  }
  const matches = (list: string[], host: string) =>
    strictHosts ? hostMatchesHardExcept(host, list) : legacyMatches(list, host)
  const isSiteHost = (url: URL | null) => Boolean(url && matches(site.hosts, url.hostname))
  const exact = (host: string) => {
    if (!strictHosts) {
      const lower = host.toLowerCase()
      return site.hosts.some(h => h.toLowerCase() === lower)
    }
    const norm = normalizeHostname(host)
    return Boolean(norm && site.hosts.some(h => normalizeHostname(h) === norm))
  }
  const explicitInternalSet = site.internalHosts !== undefined
    ? new Set(
        site.internalHosts
          .map(h => (strictHosts ? normalizeHostname(h) : h.replace(/\.$/, '').toLowerCase()))
          .filter((h): h is string => Boolean(h)),
      )
    : undefined
  const isExplicitInternal = (host: string) => {
    if (site.public || !explicitInternalSet) return false
    const norm = strictHosts ? normalizeHostname(host) : host.replace(/\.$/, '').toLowerCase()
    return Boolean(norm && explicitInternalSet.has(norm))
  }
  const allowInternal = (host: string) => {
    if (site.public) return false
    if (explicitInternalSet) return isExplicitInternal(host)
    const norm = strictHosts ? normalizeHostname(host) : host.replace(/\.$/, '').toLowerCase()
    return Boolean(norm && exact(norm))
  }
  const via = (host: string) =>
    !!site.via && matches(site.via.hosts, strictHosts ? host : host.replace(/\.$/, ''))
  const origin = site.start_url && new URL(site.start_url).origin
  const secureContext = tls.createSecureContext(key)
  const agents = [0, 1, 2].map(() => ({ 'http:': new http.Agent({ keepAlive: true, autoSelectFamily: false }), 'https:': new https.Agent({ keepAlive: true, autoSelectFamily: false }) }))
  if (site.via) {
    const viaCfg = site.via, proxy = new URL(viaCfg.url)
    if (proxy.protocol !== 'http:' && proxy.protocol !== 'https:') throw new Error('via.url: http://host:port or https://host:port')
    const proxyIp = proxy.hostname.replace(/^\[(.*)\]$/, '$1')
    const proxyServername = net.isIP(proxyIp) ? '' : proxy.hostname
    for (const [protocol, agent] of Object.entries(agents[2])) agent.createConnection = (connOpts, cb) => {
      if (closed()) {
        cb(new Error('rollforward-browser: session sealed'))
        return
      }
      let settled = false
      const finish = (err: Error | null, sock?: net.Socket) => {
        if (settled) return
        settled = true
        cb(err, sock)
      }
      const authority = `${net.isIP(connOpts.host) === 6 ? `[${connOpts.host}]` : connOpts.host}:${connOpts.port}`
      const connect = (proxy.protocol === 'https:' ? https : http).request(proxy, {
        method: 'CONNECT',
        path: authority,
        headers: { host: authority, 'proxy-authorization': `Bearer ${viaCfg.token}` },
        agent: false,
        ...(proxy.protocol === 'https:' ? { servername: proxyServername } : {}),
      })
      activeUpstreams.add(connect)
      const cleanupConnect = () => activeUpstreams.delete(connect)
      connect.on('close', cleanupConnect)
      const timer = setTimeout(() => connect.destroy(new Error('upstream proxy CONNECT: no answer in 30s')), 30_000)
      timer.unref()
      connect.on('connect', (res, socket, head) => {
        clearTimeout(timer)
        cleanupConnect()
        if (closed()) {
          socket.on('error', () => socket.destroy())
          socket.destroy()
          finish(new Error('rollforward-browser: session sealed'))
          return
        }
        if (res.statusCode !== 200) {
          socket.on('error', () => socket.destroy())
          socket.destroy()
          finish(new Error(`upstream proxy CONNECT: ${res.statusCode}`))
          return
        }
        if (head.length) socket.unshift(head)
        finish(null, protocol === 'https:' ? tls.connect({ ...connOpts, socket }) : socket)
      })
      connect.on('error', e => {
        clearTimeout(timer)
        cleanupConnect()
        finish(e)
      })
      connect.end()
    }
  }

  const lookup = (strict: boolean) => (host: string, _opts: dns.LookupOptions, cb: (...a: any[]) => void) =>
    dns.lookup(host, { all: true }, (err, addrs) => {
      if (err) return cb(err)
      const ok = addrs.filter(a => !(strict ? isInternal : isNever)(a.address, a.family))
      if (!ok.length) return cb(new Error(`${host} resolves only to ${strict ? 'internal' : 'loopback, link-local or WireServer'} addresses`))
      const one = ok.find(a => a.family === 4) ?? ok[0]
      cb(null, one.address, one.family)
    })

  const urlOf = (req: http.IncomingMessage) => {
    const t = (req.socket as any).target as Target | undefined
    if (t ? !req.url!.startsWith('/') : !/^https?:\/\//.test(req.url!)) return null
    return URL.parse(t ? `${t.scheme}://${t.authority}${req.url}` : req.url!)
  }

  const check = (url: URL | null) => {
    if (!url) return 'malformed request'
    if (guard && (url.username || url.password)) return 'malformed request'
    const host = strictHosts ? normalizeHostname(url.hostname) : url.hostname
    if (!host) return 'malformed request'
    if ((site.public || site.open || (site.httpsOnlyExternal && !isExplicitInternal(host) && !via(host))) && url.protocol !== 'https:') return 'https only'
    if (site.hardExcept?.length && hostMatchesHardExcept(host, site.hardExcept)) return 'host not on the list'
    if (site.open && site.except?.length && matches(site.except, strictHosts ? host : host.replace(/\.$/, ''))) return 'host not on the list'
    if (compiledDisallow && isHostDisallowedCompiled(host, compiledDisallow)) return 'disallowed by policy'
    if (site.open && isBlocked(host, { strict: strictHosts })) return 'on a blocklist'
    const ip = host.replace(/^\[(.*)\]$/, '$1')
    if (net.isIP(ip)) return !exact(host) ? 'host not on the list' : !via(host) && (!allowInternal(host) ? isInternal : isNever)(ip, net.isIP(ip)) ? 'internal address' : undefined
    if (!matches(site.hosts, host) && !site.open) return 'host not on the list'
  }

  const buildOutboundSnapshot = (req: http.IncomingMessage, url: URL) => {
    const headers: Record<string, string | string[] | undefined> = { ...req.headers }
    // Normalize site.headers keys to lowercase so mixed-case site overrides replace inbound headers consistently!
    if (url.origin === origin && site.headers) {
      for (const [k, v] of Object.entries(site.headers)) headers[k.toLowerCase()] = v
    }
    headers.host = url.host
    const hadChunked = Boolean(req.headers['transfer-encoding'])
    for (const h of hopByHop) delete headers[h]
    delete headers['expect']
    // Preserve chunked body framing upstream when inbound was chunked without Content-Length (critical for chunked GET/OPTIONS!)
    if (hadChunked && headers['content-length'] === undefined) {
      headers['transfer-encoding'] = 'chunked'
    }
    const strict = !allowInternal(url.hostname)
    const rawHost = url.hostname.replace(/^\[(.*)\]$/, '$1')
    return {
      method: req.method,
      headers,
      lookup: lookup(strict),
      agent: agents[via(url.hostname) ? 2 : strict ? 1 : 0][url.protocol as 'http:'],
      servername: net.isIP(rawHost) ? '' : url.hostname,
    }
  }

  const classifyArrival = (req: http.IncomingMessage, url: URL | null, effectiveHeaders?: Record<string, string | string[] | undefined>) => {
    const hdrs = effectiveHeaders ?? req.headers
    const sem = classifyMethod(req.method, hdrs)
    if (guard && sem.hdr) {
      // Never echo arbitrary override header contents in a guard offer or audit.
      for (const [name, value] of Object.entries(sem.hdr)) {
        const verb = value.trim().toUpperCase()
        if (!http.METHODS.includes(verb)) sem.invalidOrConflictingOverride = true
        sem.hdr[name] = http.METHODS.includes(verb) ? verb : '[REDACTED]'
      }
      if (!http.METHODS.includes(sem.effectiveMethod)) sem.effectiveMethod = 'UNKNOWN'
    }
    const declaredBytes = parseDeclaredBytes(hdrs)
    const hasBodyHint = (declaredBytes ?? 0) > 0 || Boolean(req.headers['transfer-encoding']) || Boolean(hdrs['transfer-encoding'])
    const hasPotentialBody = !SAFE_METHODS.has(sem.wireMethod) || hasBodyHint
    const isWrite = !SAFE_METHODS.has(sem.wireMethod) || sem.hasOverride || hasBodyHint
    const isAuth = url ? isAuthUrl(url) : false
    return { sem, declaredBytes, hasPotentialBody, isWrite, isAuth }
  }

  const isLateLive = (liveAtStart: boolean, genAtStart: number | undefined): boolean =>
    !liveAtStart && (isLiveNow() || (genAtStart !== undefined && liveGen?.() !== genAtStart))

  const scrubErr = (msg?: string) => (msg ? truncateUtf8HeadTail(scrubText(msg).text, 256) : undefined)

  type SiteWriteReservation = { tryReserve: (needed: boolean) => boolean; consume: () => boolean }
  const createSiteWriteReservation = (): SiteWriteReservation => {
    let held = false
    return {
      tryReserve: needed => {
        if (!needed) return true
        if (logBytes + (inflightSiteWrites + 1) * MAX_ENTRY_BYTES > maxLogBytes) { refusedFullCount++; return false }
        inflightSiteWrites++
        return (held = true)
      },
      consume: () => {
        if (!held) return false
        held = false
        inflightSiteWrites = Math.max(0, inflightSiteWrites - 1)
        return true
      },
    }
  }

  const scrubProjection = <T extends SafeRequestProjection>(draft: T, used: number) => {
    const scrubbed = scrubDeep(draft, vault, { skipTopLevelKeys: true })
    let pBytes = 0
    if (guard && scrubbed.bodyPreview !== draft.bodyPreview) {
      // A vault match can also appear after projection (for instance in
      // a JSON number). Never send or retain a partially substituted value.
      delete scrubbed.bodyPreview
      scrubbed.completeness = { ...draft.completeness, extract: 'opaque', reasons: ['withheld'] }
    }
    if (typeof scrubbed.bodyPreview === 'string') {
      const capped = scrubbed.reqTrunc
        ? truncateUtf8HeadTail(scrubbed.bodyPreview, 2048, 2045, 0)
        : truncateUtf8HeadTail(scrubbed.bodyPreview, 2048)
      if (!capped) {
        delete scrubbed.bodyPreview
      } else {
        const candidateBytes = Buffer.byteLength(capped, 'utf8')
        if (used + candidateBytes <= maxPreviewBytes) {
          scrubbed.bodyPreview = capped
          pBytes = candidateBytes
        } else {
          delete scrubbed.bodyPreview
          const prevReasons = scrubbed.completeness.reasons ?? []
          if (!prevReasons.includes('preview-budget')) {
            scrubbed.completeness = { ...scrubbed.completeness, reasons: [...prevReasons, 'preview-budget'] }
          }
        }
      }
    }
    return { scrubbed, pBytes }
  }

  const forGuard = (safe: SafeRequestProjection) => {
    if (safe.kind !== 'http' || !safe.bodyComplete || !safe.decodeComplete || safe.live ||
        safe.overrideInvalid || safe.overrideDowngrade || safe.dupKeys || safe.reqTrunc || safe.reqOmitted ||
        (safe.isWrite && safe.completeness.extract !== 'complete')) return
    const { scrubbed, pBytes } = scrubProjection({ ...safe }, offeredPreviewBytes)
    if (scrubbed.bodyPreview !== safe.bodyPreview || scrubbed.url !== safe.url) return
    offeredPreviewBytes += pBytes
    // The target is caller-supplied catalog metadata, not a page value.
    scrubbed.target = safe.target
    return scrubbed
  }

  const appendV2Entry = (entryWithoutN: Omit<V2Entry, 'n'>, reservation?: SiteWriteReservation): number | null => {
    const hadSiteWriteReservation = reservation?.consume() ?? false
    if (gate === 'sealed') return null

    const draft: V2Entry = { n: cursorCounter + 1, ...entryWithoutN }
    const isSiteWrite = draft.isWrite && matches(site.hosts, extractAuthorityHost(draft.authority))
    let { scrubbed, pBytes } = scrubProjection(draft, previewBytes)
    if (draft.guard) {
      // These are generated states, not request fields; a cookie matching
      // 'manual' or 'dispatched' must not corrupt the audit protocol.
      scrubbed.guard = draft.guard
      scrubbed.dispatch = draft.dispatch
    }
    let bytes = Buffer.byteLength(JSON.stringify(scrubbed), 'utf8')
    if (draft.guard && hadSiteWriteReservation && bytes > MAX_ENTRY_BYTES) {
      // Escapes and late vault matches can expand a valid projection after
      // reservation. Keep attribution and outcome, not oversized details.
      delete scrubbed.bodyPreview
      delete scrubbed.from
      scrubbed.reqOmitted = 'budget'
      scrubbed.url = scrubbed.path = '/'
      scrubbed.actions = []
      scrubbed.completeness = { ...draft.completeness, extract: 'none', reasons: ['audit-budget'] }
      pBytes = 0
      bytes = Buffer.byteLength(JSON.stringify(scrubbed), 'utf8')
    }
    const avail = maxLogBytes - logBytes - inflightSiteWrites * MAX_ENTRY_BYTES

    if (bytes > avail && !hadSiteWriteReservation) {
      if (!isSiteWrite) droppedGets++
      else refusedFullCount++
      return null
    }

    scrubbed.n = ++cursorCounter
    log.push(scrubbed)
    logBytes += bytes
    previewBytes += pBytes
    return scrubbed.n
  }

  const appendLateOutcome = (rec: Omit<LateOutcomeEntry, 'n'>): void => {
    if (gate === 'sealed') return
    const full = scrubDeep({ n: cursorCounter + 1, ...rec }, vault, { skipTopLevelKeys: true })
    const bytes = Buffer.byteLength(JSON.stringify(full), 'utf8')
    if (logBytes + bytes + (guard ? inflightSiteWrites * MAX_ENTRY_BYTES : 0) > maxLogBytes + 64 * 1024) {
      droppedLateOutcomes++
      return
    }
    full.n = ++cursorCounter
    log.push(full)
    logBytes += bytes
  }

  const captureArrival = (req: http.IncomingMessage, prepareOutbound = true, startMs = performance.now()) => {
    const url = urlOf(req)
    const t = new Date().toISOString()
    const seq = ++seqCounter
    const httpCursorAtArrival = cursorCounter
    const cdpCursorAtArrival = opts?.getCdpCursor?.() ?? 0
    const liveAtStart = isLiveNow()
    const genAtStart = prepareOutbound ? liveGen?.() : undefined
    if (prepareOutbound && !guard?.wasManual) vault?.ingestRequestHeaders(req.headers, Boolean(guard))
    const outboundSnap = prepareOutbound && url ? buildOutboundSnapshot(req, url) : undefined
    return {
      req,
      startMs,
      t,
      url,
      seq,
      httpCursorAtArrival,
      cdpCursorAtArrival,
      generation: guard?.generation,
      liveAtStart,
      genAtStart,
      outboundSnap,
      arrival: classifyArrival(req, url, outboundSnap?.headers),
    }
  }

  const buildProjection = (
    ctx: ReturnType<typeof captureArrival>,
    extra: {
      kind: 'http' | 'upgrade'
      effectiveHeaders?: Record<string, string | string[] | undefined>
      prefixBuf?: Buffer
      bodyComplete?: boolean
      transport?: 'complete' | 'truncated' | 'not-read'
      transportReasons?: string[]
      hasBody?: boolean
      fallbackReason?: string
      dispatched?: boolean
    },
  ): SafeRequestProjection => {
    const { req, url, seq, t, arrival, liveAtStart, genAtStart } = ctx
    const { kind } = extra
    const hdrs = extra.effectiveHeaders ?? req.headers
    // Keep only accounting for manual or unverifiable targets. Omitting just
    // the body still leaks credentials in paths, resources and referrers.
    const live = liveAtStart || isLateLive(liveAtStart, genAtStart)
    const target = guard && !live ? guardedTarget(url, vault) : undefined
    if (guard && !target) {
      const reason = live ? 'live' : arrival.isAuth ? 'auth-url' : 'unsupported-target'
      const method = arrival.sem.wireMethod
      return {
        descV: DESC_V, redactV: REDACT_V, extractorV: EXTRACTOR_V,
        surface: 'browser', target: { site: siteName }, seq, t, kind,
        scheme: url?.protocol === 'https:' ? 'https' : 'http', authority: '', url: '/', path: '/',
        method, effectiveMethod: method, methodSource: 'wire', isWrite: arrival.isWrite,
        ...(liveAtStart && { live: true }), prefixBytes: 0, bodyComplete: false, decodeComplete: false,
        completeness: { transport: 'not-read', decode: 'none', extract: 'none', reasons: [reason] },
        actions: [], ...(reason !== 'unsupported-target' && { reqOmitted: reason }),
      }
    }
    const sanUrl = target ?? sanitizeUrl(url ?? req.url ?? '/')
    const dest = sanitizeDest(hdrs)
    const navMode = typeof hdrs['sec-fetch-mode'] === 'string' ? hdrs['sec-fetch-mode'].toLowerCase() : ''
    const isDocumentNav = dest === 'document' || (!dest && (navMode === 'navigate' || (!navMode && typeof hdrs.accept === 'string' && /\btext\/html\b/i.test(hdrs.accept))))
    const logoutNav = extra.dispatched !== false && !extra.fallbackReason && kind === 'http' && isDocumentNav && url ? isLogoutUrl(url.href) : false
    const from = typeof hdrs.referer === 'string' && hdrs.referer
      ? (guard ? guardedTarget(hdrs.referer, vault) : sanitizeUrl(hdrs.referer))?.url : undefined
    const prefixBuf = extra.prefixBuf ?? Buffer.alloc(0)
    const transport = extra.transport ?? 'not-read'
    const bodyComplete = extra.bodyComplete ?? false
    const isWrite = arrival.isWrite || (SAFE_METHODS.has(arrival.sem.wireMethod) && (Boolean(extra.hasBody) || prefixBuf.length > 0))

    const base = {
      descV: DESC_V, redactV: REDACT_V, extractorV: EXTRACTOR_V,
      surface: 'browser' as const, target: { site: siteName },
      seq, t, kind,
      scheme: sanUrl.scheme, authority: sanUrl.authority, path: sanUrl.path, url: sanUrl.url,
      method: arrival.sem.wireMethod, effectiveMethod: arrival.sem.effectiveMethod, methodSource: arrival.sem.methodSource,
      isWrite,
      ...(arrival.sem.hdr && { hdr: arrival.sem.hdr }),
      ...(arrival.sem.hdrConflict && { hdrConflict: true as const }),
      ...(arrival.sem.invalidOrConflictingOverride && { overrideInvalid: true as const }),
      ...(arrival.sem.attemptedDowngrade && { overrideDowngrade: true as const }),
      ...(dest && { dest }),
      ...(logoutNav && { logoutNav: true as const }),
      ...(from && { from }),
      ...(arrival.declaredBytes !== undefined && { declaredBytes: arrival.declaredBytes }),
      cdpCursor: ctx.cdpCursorAtArrival, httpCursor: ctx.httpCursorAtArrival,
      ...(liveAtStart && { live: true as const }),
    }

    if (extra.fallbackReason) {
      return {
        ...base,
        prefixBytes: 0, bodyComplete: false, decodeComplete: false,
        completeness: { transport: 'not-read', decode: 'none', extract: 'none', reasons: [extra.fallbackReason] },
        actions: kind === 'upgrade' ? [{ family: 'upgrade', op: 'upgrade:websocket', resource: sanUrl.path, coverage: 'complete' }] : [],
      }
    }

    const unsupported = (): SafeRequestProjection => ({
      ...base, prefixBytes: 0, bodyComplete: false, decodeComplete: false,
      completeness: { transport, decode: 'none', extract: 'opaque', reasons: ['unsupported-body'] }, actions: [],
    })
    if (guard && kind === 'http' && (transport !== 'complete' || !bodyComplete ||
        req.headers['transfer-encoding'] !== undefined || req.headers.trailer !== undefined ||
        req.rawTrailers.length || req.headersDistinct['content-type']?.length > 1 ||
        (hdrs['content-encoding'] !== undefined && hdrs['content-encoding'] !== 'identity') ||
        (arrival.declaredBytes ?? 0) !== prefixBuf.length)) return unsupported()

    const reqType = normalizeContentType(typeof hdrs['content-type'] === 'string' ? hdrs['content-type'] : undefined)
    const liveOrChanged = liveAtStart || isLiveNow() || (genAtStart !== undefined && liveGen?.() !== genAtStart)
    const decodeRes = kind === 'http' && prefixBuf.length > 0 && !liveOrChanged && !arrival.isAuth
      ? decompressPrefix(
          prefixBuf,
          typeof hdrs['content-encoding'] === 'string' ? hdrs['content-encoding'] : undefined,
          bodyComplete,
          MAX_PREFIX_BYTES,
        )
      : undefined

    const extracted = extractSemantic({
      url: url ?? new URL('http://invalid/'),
      sanitizedPath: sanUrl.path,
      method: arrival.sem.wireMethod,
      effectiveMethod: arrival.sem.effectiveMethod,
      kind,
      hdr: arrival.sem.hdr,
      rawHeaders: hdrs,
      reqType,
      decodedBuf: decodeRes ? decodeRes.buf : prefixBuf,
      decodeResult: decodeRes,
      bodyComplete: transport === 'complete' && bodyComplete,
      transport,
      transportReasons: extra.transportReasons ?? [],
      isWrite,
      isAuth: arrival.isAuth,
      isLive: liveOrChanged,
      extraScrub: vault && !vault.empty ? (s) => vault.scrub(s).text : undefined,
    })

    const bodyPreview = !liveOrChanged && !arrival.isAuth && extracted.bodyPreview
      ? extracted.bodyPreview
      : undefined

    if (guard && prefixBuf.length && (extracted.dupKeys || extracted.reqTrunc || extracted.reqOmitted ||
        extracted.completeness.extract !== 'complete' || arrival.sem.invalidOrConflictingOverride ||
        arrival.sem.attemptedDowngrade || !exactPreview(prefixBuf, hdrs['content-type'], bodyPreview))) return unsupported()

    return {
      ...base,
      ...(reqType && { reqType }),
      prefixBytes: prefixBuf.length,
      bodyComplete: transport === 'complete' && bodyComplete,
      decodeComplete: extracted.decodeComplete,
      completeness: extracted.completeness,
      actions: extracted.actions,
      ...(bodyPreview !== undefined && { bodyPreview }),
      ...(extracted.dupKeys && { dupKeys: true as const }),
      ...(extracted.reqTrunc && { reqTrunc: true as const }),
      ...(extracted.reqOmitted && { reqOmitted: extracted.reqOmitted }),
    }
  }

  type Arrival = ReturnType<typeof captureArrival>
  type Held = { bytes: Buffer; safe: SafeRequestProjection; log: GuardLog }
  const report = (start: number, result: GuardLog['result'], id?: string): GuardLog => ({
    mode: guard!.mode, result, ...(id && { id }), ms: Math.round(performance.now() - start),
  })

  const observeProjection = (guard: Guard, safe: SafeRequestProjection, startMs: number) => {
    const request = forGuard(safe)
    const slot = request && guard.begin(startMs)
    return slot && slot.offer(request) ? report(startMs, 'observe', slot.id) : report(startMs, 'unsupported')
  }

  // Enforce never pipes the request. Only fixed-size messages fit the contract;
  // reject a stream rather than inspecting a prefix and releasing its tail.
  const hold = (guard: Guard, ctx: Arrival, res: http.ServerResponse, reservation: SiteWriteReservation) => {
    const { req, startMs, url, outboundSnap, arrival } = ctx
    const hosts = site.hosts
    const len = arrival.declaredBytes ?? 0
    let bytes: Buffer | undefined
    let seen = 0
    let safe: SafeRequestProjection | undefined
    const refuse = (result: GuardLog['result'], id?: string, reason?: string) => {
      const blocked = reason ?? 'guard: ' + result
      const projection = safe ?? buildProjection(ctx, { kind: 'http', fallbackReason: blocked })
      delete projection.logoutNav
      const log = report(startMs, result, id)
      appendV2Entry({
        ...projection, guard: log, status: 403, blocked, dispatch: 'not_dispatched',
        reqBytes: seen, ms: log.ms, ...(!req.complete && { incomplete: true }),
      }, reservation)
      if (!res.destroyed) {
        res.writeHead(403, { 'content-type': 'text/plain', connection: 'close' }).end('rollforward-browser: ' + blocked + '\n')
      }
      return result === 'deny'
    }
    if (req.headers['transfer-encoding'] !== undefined || req.headers.trailer !== undefined ||
        req.headers['content-length'] !== outboundSnap!.headers['content-length'] ||
        len > MAX_PREFIX_BYTES || !byteBudget.tryAcquire(len)) return refuse('unsupported')

    const slot = guard.begin(startMs, (result, id) => {
      byteBudget.release(len)
      req.off('data', capture)
      req.off('end', complete)
      req.off('error', cancel)
      res.off('close', cancel)
      if (result !== 'allow') return refuse(result, id)
      if (closed() || hosts !== site.hosts || guard.generation !== ctx.generation || !bytes || !safe ||
          !req.complete || req.socket.destroyed || res.destroyed || isLiveNow()) return refuse('cancelled', id)
      const blocked = check(url) ?? (atCapacity() ? 'proxy full' : undefined)
      if (blocked) return refuse('cancelled', id, blocked)
      if (performance.now() - startMs >= HOLD_MS) return refuse('timeout', id)
      const sent = dispatch(ctx, res, reservation, { bytes, safe, log: report(startMs, 'allow', id) })
      if (sent === false) return refuse(closed() ? 'cancelled' : 'timeout', id)
      return true
    })
    if (!slot) {
      byteBudget.release(len)
      return refuse('unsupported')
    }

    const cancel = slot.cancel
    const capture = (chunk: Buffer) => {
      if (seen + chunk.length > len) return slot.reject()
      seen += chunk.copy(bytes!, seen)
    }
    const complete = () => {
      if (seen !== len || !req.complete || req.rawTrailers.length) return slot.reject()
      safe = buildProjection(ctx, {
        kind: 'http', effectiveHeaders: outboundSnap!.headers, prefixBuf: bytes,
        hasBody: len > 0, transport: 'complete', bodyComplete: true,
      })
      const request = forGuard(safe)
      if (!request) return slot.reject()
      slot.offer(request)
    }
    bytes = Buffer.alloc(len)
    res.once('close', cancel)
    req.once('error', cancel)
    req.once('end', complete)
    req.on('data', capture)
  }

  const forward = (req: http.IncomingMessage, res: http.ServerResponse, expectContinue = false) => {
    const startMs = performance.now()
    if (closed()) {
      res.writeHead(503, { 'content-type': 'text/plain', connection: 'close' }).end('rollforward-browser: session sealed\n')
      return
    }
    const ctx = captureArrival(req, true, startMs)
    const { url, arrival } = ctx

    const blocked = check(url) ?? (atCapacity() ? 'proxy full' : undefined)
    if (blocked) {
      const safe = buildProjection(ctx, { kind: 'http', dispatched: false })
      appendV2Entry({ ...safe, status: 403, blocked, dispatch: 'not_dispatched', ms: Math.round(performance.now() - startMs),
        ...(guard && { guard: report(startMs, 'deny') }) })
      const detail = guard ? '' : `: ${req.method} ${url?.href ?? req.url}`
      res.writeHead(403, { 'content-type': 'text/plain' }).end(`rollforward-browser: ${blocked}${detail}\n`)
      return
    }

    if (expectContinue) res.writeContinue()
    // A protected GET may itself be the business effect. Don't release it
    // unless we have reserved space to reconcile that individual attempt.
    const reservation = createSiteWriteReservation()
    if (!reservation.tryReserve(guard?.mode === 'enforce' || (arrival.isWrite && isSiteHost(url)))) {
      res.writeHead(403, { 'content-type': 'application/json', connection: 'close' }).end(JSON.stringify({ error: 'audit log full' }))
      return
    }

    if (guard?.mode === 'enforce' && !guard.manual) return hold(guard, ctx, res, reservation)
    dispatch(ctx, res, reservation)
  }

  const dispatch = (ctx: Arrival, res: http.ServerResponse, reservation: SiteWriteReservation, held?: Held) => {
    const { req, startMs, url, seq, liveAtStart, genAtStart, outboundSnap, arrival } = ctx
    let guardLog = held?.log ?? (guard?.manual ? report(startMs, 'manual') : undefined)
    const tee = held ? undefined : createPrefixTee(req, byteBudget, guard ? !guard.manual : arrival.hasPotentialBody, prefixTimeoutMs, guard?.manual)
    const capturedBytes = held?.bytes.length ?? 0
    const total = () => tee?.totalBytes ?? capturedBytes
    let projected = held?.safe
    const project = () => {
      if (projected) return projected
      const { budgetHit, ...snap } = tee!.takeAndRelease()
      const safe = buildProjection(ctx, { kind: 'http', effectiveHeaders: outboundSnap?.headers, ...snap, hasBody: total() > 0 })
      if (budgetHit && safe.isWrite && !safe.reqOmitted) safe.reqOmitted = 'budget'
      return projected = safe
    }
    let resBytes = 0, status = 0
    let resType: string | undefined, headerMs: number | undefined, errorMsg: string | undefined
    let life: 'inflight' | 'committedEarly' | 'done' = 'inflight'
    let emittedN: number | null = null
    let reqDone = req.readableEnded || !arrival.hasPotentialBody
    let resDone = false

    const commit = (extra: { incomplete?: true; dispatch?: 'unknown' }) => {
      clearTimeout(streamTimer)
      activeInFlight.delete(seq)
      let safe = project()
      const lateLive = isLateLive(liveAtStart, genAtStart)
      if (guard && lateLive) safe = buildProjection(ctx, { kind: 'http' })
      const scrubbedErr = guard && errorMsg ? 'upstream request failed' : scrubErr(errorMsg)
      emittedN = appendV2Entry({
        ...safe,
        ...(guard && { guard: guardLog ?? report(startMs, 'cancelled') }),
        status,
        ...(scrubbedErr && { error: scrubbedErr }),
        ...(resType && !(guard && (liveAtStart || lateLive)) && { resType }),
        reqBytes: total(),
        resBytes,
        ...(headerMs !== undefined && { headerMs }),
        ms: Math.round(performance.now() - startMs),
        dispatch: extra.dispatch ?? (guard && headerMs === undefined ? 'unknown' : 'dispatched'),
        ...(isLateLive(liveAtStart, genAtStart) && { liveAtEnd: true as const }),
        ...(extra.incomplete && { incomplete: true as const }),
      }, reservation)
    }

    const settle = (o: { status?: number; error?: string; incomplete?: true; lateIncomplete?: true; dispatch?: 'unknown' }) => {
      reqDone = true
      resDone = true
      if (life === 'done') return
      if (o.status !== undefined) status = o.status
      if (o.error) errorMsg ||= o.error
      if (life === 'inflight') {
        commit({ incomplete: o.incomplete, dispatch: o.dispatch })
      } else if (emittedN !== null && gate !== 'sealed') {
        const scrubbedErr = guard && errorMsg ? 'upstream request failed' : scrubErr(errorMsg)
        appendLateOutcome({
          rec: 'http_end',
          ref: emittedN,
          t: new Date().toISOString(),
          // A locally generated 502 is not evidence of upstream delivery.
          ...(guard && { dispatch: headerMs === undefined ? 'unknown' as const : 'dispatched' as const }),
          ...(status > 0 && { status }),
          reqBytes: total(),
          resBytes,
          ms: Math.round(performance.now() - startMs),
          ...(scrubbedErr && { error: scrubbedErr }),
          ...((o.lateIncomplete ?? o.incomplete) && { incomplete: true as const }),
        })
      }
      life = 'done'
    }

    const tryComplete = () => { if (reqDone && resDone) settle({}) }
    const reply502 = (msg: string) => {
      if (!res.headersSent && !res.destroyed) res.writeHead(502, { 'content-type': 'text/plain' }).end(`rollforward-browser: ${msg}\n`)
      else if (!res.destroyed && !res.writableEnded) res.destroy()
    }

    const streamTimer = setTimeout(() => {
      if (life === 'inflight' && !(reqDone && resDone)) {
        commit({ incomplete: true })
        life = emittedN !== null ? 'committedEarly' : 'done'
      }
    }, streamTimeoutMs)
    streamTimer.unref()

    activeInFlight.set(seq, {
      finalize: () => {
        if (life !== 'inflight') return
        incompleteAtSeal++
        settle({ incomplete: true, dispatch: 'unknown' })
      },
    })

    const respond = (r: http.IncomingMessage) => {
      headerMs = Math.round(performance.now() - startMs)
      status = r.statusCode ?? 0
      if (!guard?.wasManual) vault?.ingestSetCookie(r.headers['set-cookie'])
      resType = normalizeContentType(r.headers['content-type'])

      const headers = { ...r.headers }
      for (const h of hopByHop) delete headers[h]
      const failBadResponse = (msg: string) => {
        r.on('error', () => {})
        settle({ status: 502, error: msg, lateIncomplete: true })
        r.destroy()
        up.destroy()
        reply502('invalid upstream response')
      }
      if (status < 100 || status > 999) return failBadResponse(`invalid upstream status ${status}`)
      if (!res.headersSent && !res.destroyed) {
        try {
          res.writeHead(status, headers)
        } catch (e: any) {
          return failBadResponse(e?.message ?? 'invalid upstream response')
        }
        r.pipe(res)
      }

      r.on('data', (c: Buffer) => { resBytes += c.length })
      r.on('end', () => {
        resDone = true
        tryComplete()
        if (!liveAtStart && arrival.isWrite && !isLiveNow() && liveGen?.() === genAtStart) onWrite?.()
      })
      r.on('aborted', () => settle({ error: 'upstream response aborted', incomplete: true }))
      r.on('error', e => {
        settle({ error: e.message, incomplete: true })
        if (!res.destroyed) res.destroy()
      })
    }
    let up: http.ClientRequest
    if (closed() || (held && performance.now() - startMs >= HOLD_MS)) {
      clearTimeout(streamTimer)
      activeInFlight.delete(seq)
      if (held) return false
      appendV2Entry({ ...project(), status: 503, blocked: 'session closed', dispatch: 'not_dispatched',
        guard: report(startMs, 'cancelled') }, reservation)
      return res.writeHead(503, { connection: 'close' }).end()
    }
    try {
      up = (url!.protocol === 'https:' ? https : http).request(url!, outboundSnap!, respond)
    } catch {
      clearTimeout(streamTimer)
      activeInFlight.delete(seq)
      appendV2Entry({
        ...project(), ...(guardLog && { guard: guardLog }), status: 502, error: 'invalid request', dispatch: 'not_dispatched',
      }, reservation)
      return reply502('invalid request')
    }
    activeUpstreams.add(up)
    up.on('close', () => activeUpstreams.delete(up))
    up.on('upgrade', (_r, upSock) => {
      upSock.on('error', () => upSock.destroy())
      upSock.destroy()
      settle({ status: 502, error: 'unexpected upstream 101 upgrade', lateIncomplete: true })
      reply502('unexpected upstream upgrade')
    })

    const onCancel = () => {
      if (reqDone && resDone) return
      reqDone = true
      resDone = true
      settle({ incomplete: true })
      up.destroy()
    }
    req.on('error', onCancel)
    res.on('close', () => { if (!res.writableFinished) onCancel() })

    up.on('error', e => {
      settle({ ...(status === 0 && { status: 502 }), error: e.message, lateIncomplete: true })
      reply502(guard ? 'upstream request failed' : e.message)
    })

    if (held) return up.end(held.bytes)

    if (guard && !guard.manual) {
      // Observe does not delay dispatch. Extract on upload completion, never
      // with response evidence or a later live generation.
      const observe = () => {
        if (life !== 'inflight' || guard.generation !== ctx.generation || !req.complete) return
        guardLog = observeProjection(guard, project(), startMs)
      }
      req.once('end', observe)
    }
    if (!reqDone) req.once('end', () => { reqDone = true; tryComplete() })
    req.pipe(up)
  }

  const forwardUpgrade = (req: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
    socket.on('error', () => socket.destroy())
    if (closed()) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\n\r\n')
      return
    }
    activeUpgradeSockets.add(socket)
    socket.once('close', () => activeUpgradeSockets.delete(socket))
    const ctx = captureArrival(req)
    const { startMs, url, seq, liveAtStart, genAtStart, outboundSnap, arrival } = ctx

    let life: 'inflight' | 'done' = 'inflight'
    let dispatchState: 'not_dispatched' | 'dispatched' | 'unknown' = 'not_dispatched'
    const reservation = createSiteWriteReservation()
    const safe = buildProjection(ctx, { kind: 'upgrade', effectiveHeaders: outboundSnap?.headers })
    let guardLog: GuardLog | undefined

    const settle = (extra: { status: number; blocked?: string; error?: string; dispatch?: 'not_dispatched' | 'dispatched' | 'unknown'; incomplete?: true }) => {
      if (life === 'done') return
      life = 'done'
      activeInFlight.delete(seq)
      const scrubbedErr = guard && extra.error ? 'upgrade failed' : scrubErr(extra.error)
      appendV2Entry({
        ...safe,
        ...(guard && { guard: guardLog ?? report(startMs, 'deny') }),
        status: extra.status,
        ...(extra.blocked && { blocked: extra.blocked }),
        ...(scrubbedErr && { error: scrubbedErr }),
        dispatch: extra.dispatch ?? dispatchState,
        ...(isLateLive(liveAtStart, genAtStart) && { liveAtEnd: true as const }),
        ...(extra.incomplete && { incomplete: true as const }),
        ms: Math.round(performance.now() - startMs),
      }, reservation)
    }

    let blocked = check(url) ?? (atCapacity() ? 'proxy full' : undefined)
    if (!blocked && guard?.mode === 'enforce' && !guard.manual) {
      blocked = 'guard: unsupported'
      guardLog = report(startMs, 'unsupported')
    }
    if (blocked) {
      settle({ status: 403, blocked, dispatch: 'not_dispatched' })
      socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n')
      return
    }
    if (!reservation.tryReserve(guard?.mode === 'enforce' || (arrival.isWrite && isSiteHost(url)))) {
      life = 'done'
      const fullJson = JSON.stringify({ error: 'audit log full' })
      socket.end(`HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(fullJson)}\r\nconnection: close\r\n\r\n${fullJson}`)
      return
    }
    if (socket.destroyed) {
      settle({ status: 0, dispatch: 'not_dispatched', incomplete: true })
      return
    }

    activeInFlight.set(seq, {
      finalize: () => {
        if (life !== 'inflight') return
        incompleteAtSeal++
        settle({ status: 0, dispatch: dispatchState === 'dispatched' ? 'unknown' : 'not_dispatched', incomplete: true })
      },
    })

    if (guard?.manual) guardLog = report(startMs, 'manual')
    else if (guard) guardLog = observeProjection(guard, safe, startMs)
    if (closed()) {
      settle({ status: 503, blocked: 'session closed' })
      return socket.destroy()
    }
    const uOpts = outboundSnap!
    uOpts.headers.connection = 'upgrade'
    uOpts.headers.upgrade = req.headers.upgrade
    let up: http.ClientRequest
    try {
      up = (url!.protocol === 'https:' ? https : http).request(url!, uOpts)
    } catch {
      settle({ status: 502, error: 'invalid request' })
      return socket.destroy()
    }
    dispatchState = 'dispatched'
    activeUpstreams.add(up)
    const destroyUp = () => up.destroy()
    up.on('error', e => {
      settle({ status: 502, error: e.message, dispatch: guard ? 'unknown' : 'dispatched' })
      if (!socket.destroyed) socket.end('HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n')
    })
    up.on('close', () => { activeUpstreams.delete(up); socket.off('close', destroyUp) })
    socket.once('close', destroyUp)
    up.on('upgrade', (r, upSocket, upHead) => {
      upSocket.on('error', () => { upSocket.destroy(); socket.destroy() })
      if (socket.destroyed || closed()) {
        upSocket.destroy()
        settle({ status: 101, dispatch: 'dispatched', incomplete: true })
        return
      }
      activeUpstreams.add(upSocket)
      const destroyUpSock = () => upSocket.destroy()
      upSocket.on('close', () => { activeUpstreams.delete(upSocket); socket.off('close', destroyUpSock) })
      socket.once('close', destroyUpSock)
      if (!guard?.wasManual) vault?.ingestSetCookie(r.headers['set-cookie'])
      settle({ status: 101, dispatch: 'dispatched' })
      socket.write(`HTTP/1.1 101 Switching Protocols\r\n${Object.entries(r.headers).map(([k, v]) => `${k}: ${v}\r\n`).join('')}\r\n`)
      upSocket.write(head)
      socket.write(upHead)
      upSocket.pipe(socket).pipe(upSocket)
    })
    up.on('response', r => {
      r.resume()
      settle({ status: r.statusCode ?? 0, dispatch: 'dispatched' })
      if (!socket.destroyed) socket.end(`HTTP/1.1 ${r.statusCode} ${r.statusMessage}\r\nconnection: close\r\n\r\n`)
    })
    up.end()
  }

  const handleContinue = (req: http.IncomingMessage, res: http.ServerResponse) => forward(req, res, true)

  const handleExpectation = (req: http.IncomingMessage, res: http.ServerResponse) => {
    const ctx = captureArrival(req, false)
    const safe = buildProjection(ctx, { kind: 'http', fallbackReason: 'expectation-failed', dispatched: false })
    appendV2Entry({ ...safe, status: 417, blocked: 'expectation failed', dispatch: 'not_dispatched',
      ...(guard && { guard: report(ctx.startMs, 'unsupported') }) })
    res.writeHead(417, { 'content-type': 'text/plain', connection: 'close' }).end('rollforward-browser: 417 Expectation Failed\n')
  }

  const inner = http.createServer(forward)
  inner.on('error', () => {})
  inner.on('upgrade', forwardUpgrade)
  inner.on('checkContinue', handleContinue)
  inner.on('checkExpectation', handleExpectation)

  const outer = http.createServer(forward) as ProxyServer
  if (guard) outer.maxConnections = 256
  let settledReady = false
  let resolveReady!: () => void
  let rejectReady!: (err: Error) => void
  const ready = new Promise<void>((resolve, reject) => {
    resolveReady = resolve
    rejectReady = reject
  })
  ready.catch(() => {})
  outer.ready = ready
  outer.once('listening', () => {
    if (settledReady) return
    settledReady = true
    resolveReady()
  })
  outer.on('error', (err: Error) => {
    if (!settledReady) {
      settledReady = true
      rejectReady(err)
    }
  })
  outer.on('upgrade', forwardUpgrade)
  outer.on('checkContinue', handleContinue)
  outer.on('checkExpectation', handleExpectation)
  outer.on('connect', (req: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
    socket.on('error', () => socket.destroy())
    if (closed()) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\n\r\n')
      return
    }
    activeTunnels.add(socket)
    socket.on('close', () => activeTunnels.delete(socket))
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    const start = (first: Buffer) => {
      if (closed()) return socket.destroy()
      socket.pause()
      socket.unshift(first)
      const s = first[0] === 0x16 ? new tls.TLSSocket(socket, { isServer: true, secureContext, ALPNProtocols: ['http/1.1'] }) : plain(socket)
      ;(s as any).target = { scheme: first[0] === 0x16 ? 'https' : 'http', authority: req.url! } satisfies Target
      inner.emit('connection', s)
    }
    head.length ? start(head) : socket.once('data', start)
  })
  outer.on('close', () => {
    if (!settledReady) {
      settledReady = true
      rejectReady(new Error('proxy closed before listening'))
    }
    inner.close()
    inner.closeAllConnections()
    agents.forEach(pool => Object.values(pool).forEach(a => a.destroy()))
  })

  const teardownConnections = () => {
    outer.closeAllConnections()
    inner.closeAllConnections()
    for (const set of [activeTunnels, activeUpgradeSockets, activeUpstreams]) {
      for (const item of set) item.destroy()
      set.clear()
    }
  }

  const stopAdmission = () => {
    if (gate !== 'open') return
    gate = 'stopped'
    guard?.stop()
    outer.close()
    inner.close()
    teardownConnections()
  }

  outer.controller = {
    stopAdmission,
    finalizeAtSeal: () => {
      if (gate === 'sealed') return { logCursor: cursorCounter, droppedGets, refusedFull: refusedFullCount }
      gate = 'stopped'
      guard?.stop()
      outer.close()
      inner.close()
      for (const item of [...activeInFlight.values()]) item.finalize()
      activeInFlight.clear()
      const summary: SummaryEntry = {
        n: ++cursorCounter,
        rec: '_summary',
        t: new Date().toISOString(),
        droppedGets,
        refusedFullCount,
        incompleteAtSeal,
        ...(droppedLateOutcomes > 0 && { droppedLateOutcomes }),
      }
      log.push(summary)
      gate = 'sealed'
      teardownConnections()
      return { logCursor: cursorCounter, droppedGets, refusedFull: refusedFullCount }
    },
    getLogPage: (after: number, limit = 500) =>
      page(log, e => e.n, cursorCounter, after, Math.min(500, Math.max(1, limit)), MAX_PAGE_BYTES, droppedGets),
    getCurrentCursor: () => cursorCounter,
    getDroppedCount: () => droppedGets + refusedFullCount,
    clear: () => {
      log.length = 0
      logBytes = 0
      previewBytes = 0
      inflightSiteWrites = 0
    },
  }

  outer.listen(path)
  return outer
}
