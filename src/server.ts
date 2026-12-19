import http from 'node:http'
import net from 'node:net'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import { domainToASCII } from 'node:url'
import { BrowserSession, podman, type SealSnapshot } from './browser.ts'
import { blocklist, isBlocked, loadBlocklists } from './blocklists.ts'
import { Guard } from './guard.ts'
import { WsFrameParser } from './cdp-tap.ts'
import { scanJsonDuplicateKeys } from './redact.ts'
import { ByteBudget, type AuditV2Config, type Site, type V2Entry } from './proxy.ts'
import {
  MAX_DISALLOW_RULES,
  isValidDisallowRule,
  normalizeHostname,
  validateHardExceptPattern,
} from './shared/hosts.ts'

const VERSION = '0.5.0'
const port = Number(process.env.BROWSER_PORT ?? 8797)
const host = process.env.BROWSER_HOST ?? '127.0.0.1'
const postTtlGcMs = Number(process.env.BROWSER_POST_TTL_GC_MS ?? 25 * 60_000)
const maxSealedPerClient = Number(process.env.BROWSER_MAX_SEALED_PER_CLIENT ?? 8)
const drainDurationMs = Number(process.env.BROWSER_DRAIN_MS ?? 35 * 60_000)
const drainSoftMs = Number(process.env.BROWSER_DRAIN_SOFT_MS ?? Math.min(30 * 60_000, drainDurationMs))
const MAX_JSON_BODY_BYTES = Number(process.env.BROWSER_MAX_JSON_BYTES ?? 2 * 1024 * 1024)
const MAX_SESSION_OPEN_BYTES = Number(
  process.env.BROWSER_MAX_SESSION_JSON_BYTES ??
    (process.env.BROWSER_MAX_JSON_BYTES !== undefined ? MAX_JSON_BODY_BYTES : 16 * 1024 * 1024),
)
const MAX_FILE_READ_BYTES = Number(process.env.BROWSER_MAX_FILE_READ_BYTES ?? 100 * 1024 * 1024)
const MAX_FILE_UPLOAD_BYTES = Number(process.env.BROWSER_MAX_FILE_UPLOAD_BYTES ?? 50 * 1024 * 1024)

const cdpHostForUrl = (rawHost: string): string => {
  const trimmed = rawHost.trim()
  if (!trimmed || trimmed === '0.0.0.0') return '127.0.0.1'
  const unbracketed = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed
  if (unbracketed === '::' || unbracketed === '0:0:0:0:0:0:0:0') return '[::1]'
  return unbracketed.includes(':') ? `[${unbracketed}]` : unbracketed
}

const keys = process.env.BROWSER_KEYS ?? (process.env.BROWSER_KEY ? `default:${process.env.BROWSER_KEY}` : '')
if (!keys.trim()) throw new Error('BROWSER_KEYS or BROWSER_KEY must be set')
const clients = keys.trim().split(/\s+/).map(pair => {
  const match = /^([a-z0-9-]+):(\S+)$/.exec(pair)
  if (!match) throw new Error('BROWSER_KEYS: whitespace-separated name:key pairs, names a-z 0-9 -')
  const [, name, key] = match
  return { name, key, hash: crypto.hash('sha256', `Bearer ${key}`, 'buffer') }
})
if (new Set(clients.map(c => c.name)).size !== clients.length || new Set(clients.map(c => c.key)).size !== clients.length) throw new Error('BROWSER_KEYS: names and keys must be unique')
const runDir = `${os.tmpdir()}/rollforward-browser-${port}`
const label = `rollforward-browser=${port}`
const viewPage = fs.readFileSync(new URL('view.html', import.meta.url))
const guardedViewPage = viewPage.toString().replace('const guarded = false', 'const guarded = true')
const byteBudget = new ByteBudget()

type Phase = 'starting' | 'active' | 'sealed' | 'reaping'
type Session = BrowserSession & {
  client: string
  phase: Phase
  agentSockets: Set<net.Socket>
  agentOperations: number
  driver?: net.Socket
  expires?: number
  timer?: NodeJS.Timeout
}
const sessions = new Map<string, Session>()
const enter = (s: Session, phase: Phase, timer?: NodeJS.Timeout) => {
  clearTimeout(s.timer)
  s.phase = phase
  s.timer = timer
}

// An update (scripts/update.ts) drains the service before it moves the checkout: no session opens, and once every session has been
// collected with DELETE, its request log with it, or 30 minutes have passed, GET /drained answers 200, for the update to move it and
// restart the service.
let drainStartedAt = -1
let shuttingDown = false
let ready: Promise<void> | undefined
let blocklistInterval: NodeJS.Timeout | undefined

const isDraining = (now = performance.now()) => drainStartedAt >= 0 && now - drainStartedAt < drainDurationMs
const isDrained = (now = performance.now()) => isDraining(now) && (!sessions.size || now - drainStartedAt >= drainSoftMs)

process.on('SIGUSR2', () => {
  const now = performance.now()
  if (!isDraining(now)) drainStartedAt = now
})

const fail = (status: number, message: string) => Object.assign(new Error(message), { status })
const json = (res: http.ServerResponse, status: number, body: unknown, extraHeaders?: Record<string, string>) =>
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders }).end(JSON.stringify(body))
const body = (req: http.IncomingMessage, maxBytes = MAX_JSON_BODY_BYTES) => new Promise<Buffer>((resolve, reject) => {
  const cl = Number(req.headers['content-length'])
  if (Number.isFinite(cl) && cl > maxBytes) {
    req.resume()
    reject(fail(413, 'payload too large'))
    return
  }
  const chunks: Buffer[] = []
  let total = 0
  let settled = false
  const done = (fn: () => void) => {
    if (settled) return
    settled = true
    req.off('data', onData)
    req.off('end', onEnd)
    req.off('error', onError)
    req.off('aborted', onAborted)
    fn()
  }
  const onData = (chunk: Buffer) => {
    total += chunk.length
    if (total > maxBytes) {
      req.pause()
      done(() => reject(fail(413, 'payload too large')))
      return
    }
    chunks.push(chunk)
  }
  const onEnd = () => done(() => resolve(Buffer.concat(chunks, total)))
  const onError = (err: Error) => done(() => reject(err))
  const onAborted = () => done(() => reject(fail(400, 'request aborted')))
  req.on('data', onData)
  req.on('end', onEnd)
  req.on('error', onError)
  req.on('aborted', onAborted)
})
const parseJson = (buf: Buffer) => {
  try {
    return JSON.parse(buf.toString())
  } catch {
    throw fail(400, 'invalid json')
  }
}
const legacyNames = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && /^(\*\.)?[a-z0-9_.-]+$|^\[[0-9a-f:.]+\]$/i.test(h))
const legacyExactNames = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && /^[a-z0-9_.-]+$|^\[[0-9a-f:.]+\]$/i.test(h))
const strictHostPatterns = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && validateHardExceptPattern(h, { asciiOnly: true }))
const strictExactHosts = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && normalizeHostname(h, { asciiOnly: true }) !== null)
const disallowRules = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && isValidDisallowRule(h, { asciiOnly: true }))
const isValidSiteName = (v: unknown): v is string =>
  typeof v === 'string' && v.trim().length > 0 && v.length <= 256 && !/[\x00-\x1f\x7f]/.test(v)

const deleteSession = (s: Session) => {
  enter(s, 'reaping')
  s.reclaim()
  sessions.delete(s.id)
}

const sealSession = (s: Session): Promise<SealSnapshot> => {
  const entering = s.phase !== 'sealed'
  if (entering) enter(s, 'sealed')
  const p = s.seal()
  if (entering) {
    void p.catch(() => {}).finally(() => {
      if (!sessions.has(s.id) || s.phase !== 'sealed' || s.timer) return
      const gc = setTimeout(() => {
        if (sessions.has(s.id) && s.phase === 'sealed') deleteSession(s)
      }, postTtlGcMs)
      gc.unref()
      enter(s, 'sealed', gc)
    })
  }
  return p
}

const reapSession = async <T = void>(s: Session, read?: (snap: SealSnapshot) => T): Promise<T> => {
  enter(s, 'reaping')
  try {
    const snap = await s.seal()
    return read ? read(snap) : (undefined as T)
  } finally {
    deleteSession(s)
  }
}

function validateAuditV2(raw: unknown): AuditV2Config {
  if (raw === undefined || raw === null) {
    return { v: 2, cdp: true, hud: true }
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) throw fail(400, 'auditV2 must be an object')
  const cfg = raw as Record<string, unknown>
  if (cfg.v !== 2) throw fail(400, 'auditV2.v must be 2')
  if (cfg.projection !== undefined && cfg.projection !== 'semantic') {
    throw fail(400, 'auditV2.projection must be "semantic"')
  }
  if (cfg.cdp !== undefined && typeof cfg.cdp !== 'boolean') throw fail(400, 'auditV2.cdp must be boolean')
  if (cfg.hud !== undefined && typeof cfg.hud !== 'boolean') throw fail(400, 'auditV2.hud must be boolean')
  if (cfg.shots !== undefined && typeof cfg.shots !== 'boolean') throw fail(400, 'auditV2.shots must be boolean')
  return {
    v: 2,
    cdp: (cfg.cdp as boolean | undefined) ?? true,
    hud: (cfg.hud as boolean | undefined) ?? true,
    ...(cfg.shots !== undefined && { shots: cfg.shots as boolean }),
    ...(cfg.intent && typeof cfg.intent === 'object' ? { intent: cfg.intent as AuditV2Config['intent'] } : {}),
  }
}

function checkSealedCap(clientName: string) {
  let count = 0
  for (const s of sessions.values()) {
    if (s.client === clientName && s.phase === 'sealed') count++
  }
  if (count >= maxSealedPerClient) {
    throw fail(503, 'too many sealed undrained sessions')
  }
}

function validateStorageState(raw: unknown): void {
  if (raw === undefined || raw === null) return
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw fail(400, 'state must be a storage-state object')
  }
  const st = raw as Record<string, unknown>
  if (st.cookies !== undefined && !Array.isArray(st.cookies)) {
    throw fail(400, 'state.cookies must be an array')
  }
  if (st.origins !== undefined && !Array.isArray(st.origins)) {
    throw fail(400, 'state.origins must be an array')
  }
}

// A site's lists and headers are checked here, as one that the proxy can't use would end the service, every client's sessions with it.
async function open(spec: any, client: typeof clients[number], version: 3 | 4 | 5) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw fail(400, 'request body must be an object')
  validateStorageState(spec.state)
  const { site } = spec
  if (!site || typeof site !== 'object' || Array.isArray(site)) {
    throw fail(400, 'hosts, except, hardExcept and via.hosts: names such as sso.example.com, or *.example.com for any under it')
  }
  let guard: Guard | undefined
  if (version === 5) {
    const g = spec.guard
    if (g?.v !== 1 || (g.mode !== 'enforce' && g.mode !== 'observe') || Object.keys(g).length !== 2) {
      throw fail(400, 'guard: expected v1 enforce or observe')
    }
    if (spec.audit !== true || spec.auditV2?.v !== 2 || !isValidSiteName(site.siteName) ||
        site.open || spec.open || site.probe || spec.probe || !site.hosts?.length) {
      throw fail(400, 'guard requires an audited, named and bounded website session')
    }
    if (site.start_url !== undefined) {
      const url = typeof site.start_url === 'string' && URL.parse(site.start_url)
      if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw fail(400, 'invalid start_url')
    }
    if (site.headers !== undefined && (!site.headers || typeof site.headers !== 'object' || Array.isArray(site.headers) ||
        Object.entries(site.headers).some(([k, v]) => typeof v !== 'string' || /^(content-length|transfer-encoding|trailer)$/i.test(k)))) {
      throw fail(400, 'invalid site headers')
    }
    if (spec.ttl_s !== undefined && (!Number.isFinite(spec.ttl_s) || spec.ttl_s <= 0 || spec.ttl_s * 1000 > 2_147_483_647)) {
      throw fail(400, 'invalid ttl_s')
    }
    guard = new Guard(g.mode)
  } else if (spec.guard !== undefined) {
    throw fail(400, 'guard requires /v5/sessions')
  }
  const strictCeiling = Boolean(
    version >= 4 ||
      site.disallow !== undefined ||
      site.hardExcept !== undefined ||
      site.httpsOnlyExternal !== undefined,
  )
  const checkHostList = strictCeiling ? strictHostPatterns : legacyNames
  const checkExactList = strictCeiling ? strictExactHosts : legacyExactNames
  if (
    !checkHostList(site.hosts) ||
    !checkHostList(site.except ?? []) ||
    (site.hardExcept !== undefined && !strictHostPatterns(site.hardExcept)) ||
    (site.via && !checkHostList(site.via.hosts))
  ) {
    throw fail(400, 'hosts, except, hardExcept and via.hosts: names such as sso.example.com, or *.example.com for any under it')
  }
  if (site.disallow !== undefined) {
    if (!Array.isArray(site.disallow)) throw fail(400, 'disallow: ASCII host patterns such as example.com, *.example.com, or !allow.example.com')
    if (site.disallow.length > MAX_DISALLOW_RULES) throw fail(400, `disallow: at most ${MAX_DISALLOW_RULES} rules`)
    if (!disallowRules(site.disallow)) throw fail(400, 'disallow: ASCII host patterns such as example.com, *.example.com, or !allow.example.com')
  }
  if (site.httpsOnlyExternal !== undefined && typeof site.httpsOnlyExternal !== 'boolean') throw fail(400, 'httpsOnlyExternal: boolean')
  if (site.siteName !== undefined && !isValidSiteName(site.siteName)) throw fail(400, 'siteName: non-empty string up to 256 chars without control characters')
  const rawInternal = spec.internalHosts ?? site.internalHosts
  if (rawInternal !== undefined && !checkExactList(rawInternal)) throw fail(400, 'internalHosts: exact hostnames without wildcards')
  const siteCfg: Site = {
    ...site,
    ...(rawInternal !== undefined ? { internalHosts: rawInternal } : {}),
    strictHosts: strictCeiling,
  }
  const auditV2 = validateAuditV2(spec.auditV2)
  try {
    for (const [name, value] of Object.entries({ ...siteCfg.headers, ...siteCfg.via && { 'proxy-authorization': `Bearer ${siteCfg.via.token}` } })) {
      http.validateHeaderName(name)
      http.validateHeaderValue(name, value)
    }
  } catch (e: any) {
    throw fail(400, e.message)
  }
  if (siteCfg.open && !blocklist) throw fail(503, 'blocklists not loaded yet')
  checkSealedCap(client.name)

  if (ready) await ready
  if (shuttingDown) throw fail(503, 'shutting down')
  if (isDraining()) throw fail(503, 'updating: try again in a few minutes')

  const id = crypto.randomBytes(8).toString('hex')
  const s: Session = Object.assign(
    new BrowserSession(id, `${runDir}/${id}`, label, siteCfg, spec.audit === true, {
      auditV2,
      byteBudget,
      guard,
    }),
    { client: client.name, phase: 'starting' as Phase, agentSockets: new Set<net.Socket>(), agentOperations: 0 },
  )
  sessions.set(id, s)
  try {
    await s.start(spec.state, `ws://${cdpHostForUrl(host)}:${port}/sessions/${id}/cdp`, { authorization: `Bearer ${client.key}` })
  } catch (e) {
    sessions.delete(id)
    await reapSession(s)
    if (guard) throw fail(502, 'browser startup failed')
    throw e
  }
  if (s.phase !== 'starting' || !sessions.has(id) || shuttingDown) {
    await reapSession(s)
    throw fail(410, 'session closed')
  }
  const ttl = (spec.ttl_s ?? 3600) * 1000
  s.expires = Date.now() + ttl
  guard?.setLifetime(ttl)
  enter(s, 'active', setTimeout(() => {
    s.timer = undefined
    if (s.audit) {
      sealSession(s).catch(e => console.error(`sealing ${id}:`, e))
      return
    }
    reapSession(s).catch(e => console.error(`sealing ${id}:`, e))
  }, ttl))
  return {
    id,
    ...(guard && { guard: { v: 1, mode: guard.mode } }),
    cdp: `/sessions/${id}/cdp`,
    view: `/sessions/${id}/view`,
    seal: `/sessions/${id}/seal`,
    logV2: `/sessions/${id}/log`,
    cdpLog: `/sessions/${id}/cdp-log`,
    ...(s.auditV2.hud !== false && { activity: `/sessions/${id}/view/activity` }),
    ...(s.audit && { shots: `/sessions/${id}/shots` }),
  }
}

function plainLog(s: Session) {
  const rows = s.log.filter((e): e is V2Entry => !e.rec)
  if (!s.guard) return rows
  return rows.map(({ t, method, url, status, dest, from, blocked, error, live }) =>
    ({ t, method, url, status, dest, from, blocked, error, live }))
}

async function route(req: http.IncomingMessage, res: http.ServerResponse) {
  const url = URL.parse(req.url!, 'http://x')
  if (url && (url.pathname === '/v5/sessions' || url.pathname.includes('/guard'))) res.setHeader('cache-control', 'no-store')
  if (shuttingDown) throw fail(503, 'shutting down')
  const hash = crypto.hash('sha256', req.headers.authorization ?? '', 'buffer')
  const client = clients.find(c => crypto.timingSafeEqual(c.hash, hash))
  if (!client) throw fail(401, 'bad key')
  if (!url) throw fail(400, 'invalid url')
  const { pathname, searchParams } = url
  if (pathname === '/capabilities' && req.method === 'GET') {
    return json(res, 200, { version: VERSION, auditV2: 2, seal: true, activity: true, ceiling: true, sessionsV4: true, guardV1: true })
  }
  if (pathname === '/blocked' && req.method === 'GET') {
    if (!blocklist) throw fail(503, 'blocklists not loaded yet')
    return json(res, 200, Object.fromEntries(searchParams.getAll('host').map(host => [host, isBlocked(domainToASCII(host), { strict: false })])))
  }
  const now = performance.now()
  if (pathname === '/drained' && req.method === 'GET') {
    return json(res, isDrained(now) ? 200 : 503, { open: sessions.size })
  }
  if ((pathname === '/sessions' || pathname === '/v4/sessions' || pathname === '/v5/sessions') && req.method === 'POST') {
    if (isDraining(now)) throw fail(503, 'updating: try again in a few minutes')
    const version = pathname === '/v5/sessions' ? 5 : pathname === '/v4/sessions' ? 4 : 3
    const payload = await body(req, MAX_SESSION_OPEN_BYTES)
    const spec = parseJson(payload)
    if (version === 5 && scanJsonDuplicateKeys(payload.toString())) throw fail(400, 'duplicate session field')
    const result = await open(spec, client, version)
    if (version === 5 && res.destroyed) {
      const abandoned = sessions.get(result.id)
      if (abandoned) await reapSession(abandoned)
      return
    }
    return json(res, 201, result)
  }
  if (pathname === '/sessions' && req.method === 'GET') {
    if (ready) throw fail(503, 'startup cleanup in progress')
    return json(res, 200, [...sessions.values()].filter(s => s.client === client.name && s.phase !== 'starting').map(s => ({ id: s.id, expires: s.expires, closed: s.phase !== 'active' })))
  }
  const [, id, rest] = pathname.match(/^\/sessions\/([^/]+)(.*)$/) ?? []
  const s = sessions.get(id)
  if (!s || s.client !== client.name || s.phase === 'starting') throw fail(404, 'no such session')
  if (s.guard) res.setHeader('cache-control', 'no-store')
  if (s.phase === 'reaping') throw fail(410, 'session closed')

  // Routes available on sealed / TTL-expired sessions for draining
  if (rest === '' && req.method === 'DELETE') {
    if (searchParams.get('sealed') === '1') {
      await reapSession(s)
      return json(res, 200, { deleted: true })
    }
    const result = await reapSession(s, snap => ({ state: snap.state, log: plainLog(s) }))
    return json(res, 200, result)
  }

  if (rest === '/seal' && req.method === 'POST') {
    return json(res, 200, await sealSession(s))
  }

  if (rest === '/log' && req.method === 'GET') {
    if (searchParams.has('after') || searchParams.has('limit') || (s.guard && searchParams.get('v') === '2')) {
      const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
      const limit = Math.min(500, Math.max(1, Number(searchParams.get('limit') ?? '500') || 500))
      return json(res, 200, s.proxy!.controller.getLogPage(after, limit))
    }
    return json(res, 200, plainLog(s))
  }

  if (rest === '/cdp-log' && req.method === 'GET') {
    const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
    const limit = Math.min(500, Math.max(1, Number(searchParams.get('limit') ?? '500') || 500))
    return json(res, 200, s.cdpTap.getPage(after, limit))
  }

  if (rest === '/shots' && req.method === 'GET') {
    const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
    return json(res, 200, s.getShotsV2(after))
  }

  // ---- Active-session-only routes ----
  if (s.phase !== 'active' || s.guard?.expired) throw fail(410, 'session closed')

  if (rest === '/guard' || rest === '/guard/start') return guardRoute(s, rest, req, res)
  if (!s.navigationReady) throw fail(409, 'initial navigation required')
  if (rest === '/view' && req.method === 'GET') {
    return res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' }).end(s.guard ? guardedViewPage : viewPage)
  }
  if (rest === '/view/activity' && req.method === 'GET') {
    if (s.auditV2.hud === false) throw fail(404, 'activity hud not enabled')
    const num = (k: string) => Math.max(0, Number(searchParams.get(k) ?? '0') || 0)
    return json(res, 200, s.getActivity({ httpAfter: num('httpAfter'), cdpAfter: num('cdpAfter') }), { 'cache-control': 'no-store' })
  }
  // File transfers and pending page operations cannot cross into a manual
  // interval. A driver may retry once these finish; never overlap the two.
  if (s.driver || s.guard?.manual) throw fail(409, 'agent control unavailable')
  s.agentOperations++
  try {
    return await agentRoute(s, rest, req, res)
  } finally {
    s.agentOperations--
  }
}

async function agentRoute(s: Session, rest: string, req: http.IncomingMessage, res: http.ServerResponse) {
  if (rest === '/page' && req.method === 'GET') return json(res, 200, await s.page())
  if (rest === '/hosts' && req.method === 'PUT') {
    const { hosts } = parseJson(await body(req, MAX_JSON_BODY_BYTES))
    const validHosts = s.site.strictHosts ? strictHostPatterns(hosts) : legacyNames(hosts)
    if (!validHosts) throw fail(400, 'hosts: names such as sso.example.com, or *.example.com for any under it')
    if (s.guard) {
      if (s.phase !== 'active' || s.guard.manual) throw fail(409, 'agent control unavailable')
      if (hosts.some((h: string) => !s.site.hosts.includes(h))) throw fail(400, 'cannot expand guarded hosts')
      s.guard.cancelAll()
    }
    s.site.hosts = hosts
    return json(res, 200, { hosts })
  }
  if (rest === '/reload' && req.method === 'POST') return (await s.reload(), json(res, 200, {}))
  if (rest === '/screenshot' && req.method === 'GET') {
    const png = await s.screenshot()
    return res.writeHead(200, { 'content-type': 'image/png' }).end(png)
  }
  if (rest.startsWith('/files/')) {
    let path: string
    try {
      path = decodeURIComponent(rest.slice('/files'.length))
    } catch {
      throw fail(400, 'invalid file path')
    }
    if (!path || path.includes('\0')) throw fail(400, 'invalid file path')
    if (req.method === 'GET') {
      await s.streamReadFile(path, res, MAX_FILE_READ_BYTES)
      return
    }
    if (req.method === 'PUT') {
      await s.streamWriteFile(path, req, res, MAX_FILE_UPLOAD_BYTES)
      return res.writeHead(204).end()
    }
  }
  throw fail(404, 'no such route')
}

async function guardRoute(s: Session, rest: string, req: http.IncomingMessage, res: http.ServerResponse) {
  const guard = s.guard
  if (!guard) throw fail(404, 'not a guarded session')
  if (req.method === 'GET' && rest === '/guard') {
    if (guard.manual) throw fail(409, 'manual control')
    const ctl = new AbortController()
    res.once('close', () => ctl.abort())
    const batch = await guard.poll(ctl.signal)
    const abandon = () => {
      if (!res.writableFinished) for (const item of batch.requests) guard.abandon(item.id)
    }
    if (res.destroyed) return abandon()
    if (s.phase !== 'active' || guard.expired) throw fail(410, 'session closed')
    if (guard.manual) throw fail(409, 'manual control')
    res.once('close', abandon)
    return json(res, 200, batch)
  }
  if (req.method !== 'POST') throw fail(404, 'no such route')
  const payload = await body(req, 256)
  const input = parseJson(payload)
  if (scanJsonDuplicateKeys(payload.toString())) {
    if (typeof input?.id === 'string') guard.abandon(input.id)
    throw fail(400, 'duplicate guard field')
  }
  if (s.phase !== 'active' || guard.stopped || guard.expired) throw fail(410, 'session closed')
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw fail(400, 'expected object')
  if (rest === '/guard/start') {
    if (Object.keys(input).length) throw fail(400, 'expected empty object')
    if (res.destroyed) return
    const abort = () => {
      if (!res.writableFinished && s.phase === 'active') void sealSession(s).catch(() => {})
    }
    res.once('close', abort)
    try {
      await s.startNavigation()
    } catch (e: any) {
      res.off('close', abort)
      if (e.status !== 409) abort()
      throw e
    }
    return json(res, 200, { started: true })
  }
  const { id, action } = input
  if (typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id) ||
      (action !== 'allow' && action !== 'deny') || Object.keys(input).length !== 2) {
    if (typeof id === 'string') guard.abandon(id)
    throw fail(400, 'invalid guard answer')
  }
  if (res.destroyed || req.socket.destroyed) return guard.abandon(id)
  return json(res, 200, { accepted: guard.answer(id, action) })
}

const server = http.createServer((req, res) => route(req, res).catch(e => {
  if (res.headersSent || res.destroyed) return res.destroy()
  const status = e.status ?? 500
  // URLs and file paths can appear in Playwright and subprocess exception text.
  const error = res.getHeader('cache-control') === 'no-store' ? http.STATUS_CODES[status] ?? 'request failed' : e.message
  json(res, status, { error }, status === 413 ? { connection: 'close' } : undefined)
}))

// What a watcher may ask of the browser: its tabs, and a screencast of one.
const WATCH = new Set(['Target.setDiscoverTargets', 'Target.attachToTarget', 'Target.detachFromTarget', 'Page.startScreencast', 'Page.stopScreencast', 'Page.screencastFrameAck'])

// A watcher's websocket frames, each read whole, never compressed: ping, pong and close go on as they came; a text frame, whole and
// small, of a method it may ask goes on as its JSON parsed and written again, so the browser reads the method the filter did; anything
// else, such as input, a script, or a frame unmasked, binary or in parts, ends the socket, so watching never drives.
function watchOnly(socket: net.Socket, up: net.Socket, head: Buffer) {
  let buf = Buffer.alloc(0)
  let waitingDrain = false
  const end = () => (socket.destroy(), up.destroy())
  const writeUp = (data: Buffer) => {
    if (socket.destroyed || up.destroyed) return
    if (!up.write(data) && !waitingDrain) {
      waitingDrain = true
      socket.pause()
      up.once('drain', () => {
        waitingDrain = false
        if (!socket.destroyed && !up.destroyed) socket.resume()
      })
    }
  }
  const take = (chunk: Buffer) => {
    if (socket.destroyed || up.destroyed) return
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk
    for (;;) {
      if (buf.length < 2) return
      const b0 = buf[0], b1 = buf[1]
      const fin = (b0 & 0x80) !== 0
      const rsv = b0 & 0x70
      const opcode = b0 & 0x0f
      const n = b1 & 0x7f, at = n === 126 ? 4 : n === 127 ? 10 : 2
      if (buf.length < at + 4) return
      const len = n === 126 ? buf.readUInt16BE(2) : n === 127 ? Number(buf.readBigUInt64BE(2)) : n
      if (!(b1 & 0x80) || len > 16_384) return end()
      if (buf.length < at + 4 + len) return
      const frame = buf.subarray(0, at + 4 + len)
      buf = buf.subarray(frame.length)
      if (opcode >= 8) {
        if (!fin || rsv !== 0 || opcode > 0x0a || len > 125) return end()
        writeUp(frame)
        continue
      }
      const mask = frame.subarray(at, at + 4)
      const data = Buffer.from(frame.subarray(at + 4).map((b, i) => b ^ mask[i % 4]))
      let m
      try { m = JSON.parse(data.toString()) } catch {}
      if (b0 !== 0x81 || !WATCH.has(m?.method)) return end()
      const text = Buffer.from(JSON.stringify(m))
      if (text.length > 16_384) return end()
      const key = crypto.randomBytes(4)
      writeUp(Buffer.concat([Buffer.from(text.length < 126 ? [0x81, 0x80 | text.length] : [0x81, 0xfe, text.length >> 8, text.length & 255]), key, text.map((b, i) => b ^ key[i % 4])]))
    }
  }
  if (head.length) take(head)
  socket.on('data', take)
}

// A guarded driver has exclusive use of this browser until it closes. The
// reservation fences commands *before* the upstream handshake. Only a verified
// 101 written to this driver enables manual traffic, and only until disconnect.
function guardedDrive(s: Session, socket: net.Socket, up: net.Socket, key: string) {
  const guard = s.guard!
  s.driver = socket
  for (const end of s.agentSockets) end.destroy()
  guard.cancelAll()

  let heartbeat: NodeJS.Timeout | undefined
  const finish = () => {
    if (s.driver !== socket) return
    clearTimeout(timer)
    clearInterval(heartbeat)
    s.driver = undefined
    if (guard.manual) {
      s.onDriverEnd()
      // sealSession synchronously stops all proxy admission before awaiting
      // storageState. Never return this browser to the agent.
      if (s.phase === 'active') void sealSession(s).catch(() => {})
    }
    socket.destroy()
    up.destroy()
  }
  const timer = setTimeout(finish, 5_000)
  for (const end of [socket, up]) {
    end.once('error', finish)
    end.once('end', finish)
    end.once('close', finish)
  }
  socket.on('data', finish) // no command before the upgrade
  let buf = Buffer.alloc(0)
  const active = () => !shuttingDown && s.phase === 'active' && s.driver === socket &&
    !guard.stopped && !guard.expired && !socket.destroyed && !up.destroyed && !socket.readableEnded && !up.readableEnded
  const handshake = (data: Buffer) => {
    buf = Buffer.concat([buf, data])
    const end = buf.indexOf('\r\n\r\n')
    if (end < 0 && buf.length <= 16_384) return
    if (end < 0 || end > 16_384 || !active()) return finish()
    const response = buf.subarray(0, end).toString('latin1')
    const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    if (!/^HTTP\/1\.1 101\b/.test(response) ||
        !/^upgrade:[ \t]*websocket[ \t]*$/im.test(response) ||
        !/^connection:[ \t]*upgrade[ \t]*$/im.test(response) ||
        /^sec-websocket-accept:[ \t]*(\S+)/im.exec(response)?.[1] !== accept) return finish()

    up.pause().off('data', handshake)
    socket.pause().off('data', finish)
    socket.write(buf, error => {
      if (error || !active()) return finish()
      guard.takeover()
      s.onDriverStart()
      clearTimeout(timer)
      // A dead or frozen relay may never send FIN. Require a fresh, masked
      // pong from the far side; ordinary CDP traffic cannot extend the lease.
      // Chromium writes arbitrary chunks: never splice a ping into a frame.
      const frames = new WsFrameParser(() => {}, finish, 0, true)
      frames.onCloseFrame = finish
      frames.feed(buf.subarray(end + 4))
      if (!active()) return finish()
      let nonce: Buffer | undefined
      let nextPing = performance.now() + 1000
      const pulse = () => {
        if (!active()) return finish()
        if (!nonce && frames.atBoundary && performance.now() >= nextPing) {
          nonce = crypto.randomBytes(16)
          socket.write(Buffer.concat([Buffer.from([0x89, nonce.length]), nonce]))
        }
      }
      const onPong = (payload: Buffer) => {
        if (!nonce || !payload.equals(nonce)) return
        if (!guard.renewDriver()) return finish()
        nonce = undefined
        nextPing = performance.now() + 1000
      }
      heartbeat = setInterval(pulse, 200)
      up.on('data', (chunk: Buffer) => {
        frames.feed(chunk)
        if (!nonce && frames.atBoundary && performance.now() >= nextPing) queueMicrotask(pulse)
      })
      const tap = s.cdpTap.attachConnection({ live: true, onError: finish, onCloseFrame: finish, onPong })
      socket.on('close', () => tap.close())
      socket.on('data', (chunk: Buffer) => tap.feed(chunk))
      socket.pipe(up)
      up.pipe(socket)
    })
  }
  up.on('data', handshake)
}

// CDP websockets go straight through to the session's browser; /view/drive marks a person at the controls, and /view/watch passes
// only what watching asks.
server.on('upgrade', (req: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
  socket.on('error', () => socket.destroy())
  if (shuttingDown) return socket.end('HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\n\r\n')
  const hash = crypto.hash('sha256', req.headers.authorization ?? '', 'buffer')
  const client = clients.find(c => crypto.timingSafeEqual(c.hash, hash))
  const url = client ? URL.parse(req.url!, 'http://x') : null
  const [, id, rest] = url?.pathname.match(/^\/sessions\/([^/]+)(\/cdp|\/view\/watch|\/view\/drive)$/) ?? []
  const s = id ? sessions.get(id) : undefined
  const isInternalPw = Boolean(s && rest === '/cdp' && (!s.guard || s.phase === 'starting') &&
    s.verifyInternalNonce(req.headers['x-rf-internal']))
  if (!client || !s || s.client !== client.name || !s.wsPath || !(s.phase === 'active' || (s.phase === 'starting' && isInternalPw))) {
    return socket.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\n\r\n')
  }

  const tapExternalCdp = rest === '/cdp' && !isInternalPw
  const tapDriveVault = rest === '/view/drive'
  const exclusive = s.guard && tapDriveVault
  if (s.guard?.expired || (!isInternalPw && !s.navigationReady) ||
      (rest !== '/view/watch' && (s.driver || s.guard?.manual)) || (exclusive && s.agentOperations)) {
    return socket.end('HTTP/1.1 409 Conflict\r\nconnection: close\r\n\r\n')
  }
  const wsKey = req.headers['sec-websocket-key']
  if (exclusive && (req.method !== 'GET' || head.length || req.headers.upgrade?.toLowerCase() !== 'websocket' ||
      typeof wsKey !== 'string' || !/^[a-zA-Z0-9+/]{22}==$/.test(wsKey) || req.headers['sec-websocket-version'] !== '13')) {
    return socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n')
  }

  s.registerUpgradeSocket(socket, isInternalPw)
  if (socket.destroyed) return

  const up = net.connect(s.cdpSocket)
  up.on('error', () => socket.destroy())
  up.on('close', () => socket.destroy())
  socket.on('close', () => up.destroy())

  if (s.guard) {
    s.registerUpgradeSocket(up, isInternalPw)
    if (tapExternalCdp) {
      // Both ends, including pending opens, must be gone before handoff.
      for (const end of [socket, up]) {
        s.agentSockets.add(end)
        end.once('close', () => s.agentSockets.delete(end))
      }
    }
  }

  const headers: Record<string, unknown> = { ...req.headers, host: 'localhost' }
  delete headers.authorization
  delete headers.origin
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase().startsWith('x-rf-')) delete headers[k]
  }
  if (rest === '/view/watch' || tapDriveVault || tapExternalCdp) {
    delete headers['sec-websocket-extensions']
  }

  up.write(`GET ${s.wsPath} HTTP/1.1\r\n${Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join('')}\r\n`)

  if (exclusive) return guardedDrive(s, socket, up, wsKey!)
  if (rest === '/view/watch') {
    watchOnly(socket, up, head)
  } else {
    const onTapError = () => {
      socket.destroy()
      up.destroy()
    }
    const tap = tapExternalCdp
      ? s.cdpTap.attachConnection({ onError: onTapError })
      : tapDriveVault
        ? s.cdpTap.attachConnection({ live: true, driveVault: true, onError: onTapError })
        : undefined
    if (tap && head.length) {
      tap.feed(head)
      if (socket.destroyed) return
    }
    up.write(head)
    if (tap) {
      socket.on('data', (c: Buffer) => tap.feed(c))
      socket.on('close', () => tap.close())
    }
    socket.pipe(up)
  }

  if (rest === '/view/drive') {
    let respBuf = Buffer.alloc(0)
    let driverStarted = false
    let handedOff = false
    const onUpData = (chunk: Buffer) => {
      if (handedOff) return
      respBuf = respBuf.length ? Buffer.concat([respBuf, chunk]) : chunk
      const headerEnd = respBuf.indexOf('\r\n\r\n')
      if (headerEnd === -1) {
        if (respBuf.length > 16_384) {
          up.off('data', onUpData)
          socket.destroy()
          up.destroy()
        }
        return
      }
      handedOff = true
      up.off('data', onUpData)
      const statusLine = respBuf.subarray(0, respBuf.indexOf('\r\n')).toString('latin1')
      if (/^HTTP\/1\.[01] 101\b/.test(statusLine) && !socket.destroyed && s.phase === 'active') {
        driverStarted = true
        s.onDriverStart()
      }
      if (!socket.destroyed) {
        socket.write(respBuf)
        up.pipe(socket)
      }
      respBuf = Buffer.alloc(0)
    }
    socket.on('close', () => {
      if (driverStarted) {
        driverStarted = false
        s.onDriverEnd()
      }
    })
    up.on('data', onUpData)
  } else {
    up.pipe(socket)
  }
})

const shutdown = async () => {
  if (shuttingDown) return
  shuttingDown = true
  const wasListening = server.listening
  clearInterval(blocklistInterval)
  for (const s of sessions.values()) {
    clearTimeout(s.timer)
    s.timer = undefined
    s.destroyActiveUpgrades(true)
    s.proxy?.controller.stopAdmission()
  }
  server.close()
  server.closeAllConnections()
  if (wasListening) {
    try {
      await podman(['rm', '-f', '-t', '0', '--filter', `label=${label}`], undefined, 15_000)
    } catch {}
    try {
      fs.rmSync(runDir, { recursive: true, force: true })
    } catch {}
  }
  process.exit(0)
}
process.on('SIGTERM', () => { void shutdown() })
process.on('SIGINT', () => { void shutdown() })

server.on('error', err => {
  console.error(err)
  process.exit(1)
})

server.listen(port, host, () => {
  void loadBlocklists()
  blocklistInterval = setInterval(loadBlocklists, 24 * 60 * 60_000)
  blocklistInterval.unref()
  ready = (async () => {
    await podman(['rm', '-f', '-t', '0', '--filter', `label=${label}`], undefined, 30_000)
    fs.rmSync(runDir, { recursive: true, force: true })
    fs.mkdirSync(runDir, { recursive: true, mode: 0o700 })
    ready = undefined
  })()
  ready.then(() => {
    if (!shuttingDown) console.log(`rollforward-browser listening on ${host}:${port}`)
  }, err => {
    console.error('startup cleanup failed:', err)
    process.exit(1)
  })
})
