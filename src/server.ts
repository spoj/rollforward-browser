import http from 'node:http'
import net from 'node:net'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import { domainToASCII } from 'node:url'
import { BrowserSession, podman, type SealSnapshot } from './browser.ts'
import { blocklist, isBlocked, loadBlocklists } from './blocklists.ts'
import { createDriveVaultTap } from './cdp-tap.ts'
import { ByteBudget, type AuditV2Config, type V2Entry } from './proxy.ts'

const VERSION = '0.3.4'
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
const byteBudget = new ByteBudget()

type Session = BrowserSession & {
  client: string
  starting?: boolean
  expires?: number
  timer?: NodeJS.Timeout
  gcTimer?: NodeJS.Timeout
  closing?: Promise<SealSnapshot>
  reaping?: boolean
}
const sessions = new Map<string, Session>()

// An update (scripts/update.ts) drains the service before it moves the checkout: no session opens, and once every session has been
// collected with DELETE, its request log with it, or 30 minutes have passed, GET /drained answers 200, for the update to move it and
// restart the service.
let drainUntil = 0
let drainSoftDeadline = 0
let drainTimer: NodeJS.Timeout | undefined
let shuttingDown = false
let listeningSucceeded = false
let startupCleanupDone = false
let startupCleanupPromise: Promise<void> | undefined
let blocklistInterval: NodeJS.Timeout | undefined

process.on('SIGUSR2', () => {
  const now = Date.now()
  if (drainUntil > now) return
  drainSoftDeadline = now + drainSoftMs
  drainUntil = now + drainDurationMs
  clearTimeout(drainTimer)
  drainTimer = setTimeout(() => {
    drainUntil = 0
    drainSoftDeadline = 0
    drainTimer = undefined
  }, drainDurationMs)
  drainTimer.unref()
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
const names = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && /^(\*\.)?[a-z0-9_.-]+$|^\[[0-9a-f:.]+\]$/i.test(h))
const exactNames = (list: unknown) => Array.isArray(list) && list.every(h => typeof h === 'string' && /^[a-z0-9_.-]+$|^\[[0-9a-f:.]+\]$/i.test(h))

const deleteSession = (s: Session) => {
  clearTimeout(s.timer)
  s.timer = undefined
  clearTimeout(s.gcTimer)
  s.gcTimer = undefined
  s.reclaim()
  sessions.delete(s.id)
}

const sealSession = (s: Session, scheduleGc = false): Promise<SealSnapshot> => {
  clearTimeout(s.timer)
  s.timer = undefined
  if (!s.closing) {
    s.closing = s.seal()
  }
  if (scheduleGc && !s.reaping && !s.gcTimer) {
    void s.closing.catch(() => {}).finally(() => {
      if (!sessions.has(s.id) || s.reaping || s.gcTimer) return
      s.gcTimer = setTimeout(() => {
        if (!sessions.has(s.id) || !s.closing) return
        deleteSession(s)
      }, postTtlGcMs)
      s.gcTimer.unref()
    })
  }
  return s.closing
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
    if (s.client === clientName && s.closing && !s.reaping) count++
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
async function open(spec: any, client: typeof clients[number]) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw fail(400, 'request body must be an object')
  validateStorageState(spec.state)
  const { site } = spec
  if (!site || !names(site.hosts) || !names(site.except ?? []) || site.via && !names(site.via.hosts)) throw fail(400, 'hosts, except and via.hosts: names such as sso.example.com, or *.example.com for any under it')
  const rawInternal = spec.internalHosts ?? site.internalHosts
  if (rawInternal !== undefined && !exactNames(rawInternal)) throw fail(400, 'internalHosts: exact hostnames without wildcards')
  const siteCfg = rawInternal !== undefined ? { ...site, internalHosts: rawInternal } : site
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

  if (!startupCleanupDone && startupCleanupPromise) {
    await startupCleanupPromise
  }
  if (shuttingDown) throw fail(503, 'shutting down')
  if (drainUntil > Date.now()) throw fail(503, 'updating: try again in a few minutes')

  const id = crypto.randomBytes(8).toString('hex')
  const s: Session = Object.assign(
    new BrowserSession(id, `${runDir}/${id}`, label, siteCfg, spec.audit === true, {
      auditV2,
      byteBudget,
    }),
    { client: client.name, starting: true },
  )
  sessions.set(id, s)
  try {
    await s.start(spec.state, `ws://${cdpHostForUrl(host)}:${port}/sessions/${id}/cdp`, { authorization: `Bearer ${client.key}` })
  } catch (e) {
    sessions.delete(id)
    try {
      await sealSession(s)
    } finally {
      deleteSession(s)
    }
    throw e
  }
  if (s.reaping || s.closing || !sessions.has(id) || shuttingDown) {
    try {
      await sealSession(s)
    } finally {
      deleteSession(s)
    }
    throw fail(410, 'session closed')
  }
  s.starting = false
  const ttl = (spec.ttl_s ?? 3600) * 1000
  s.expires = Date.now() + ttl
  s.timer = setTimeout(() => {
    s.timer = undefined
    if (s.audit) {
      sealSession(s, true).catch(e => console.error(`sealing ${id}:`, e))
      return
    }
    s.reaping = true
    sealSession(s)
      .catch(e => console.error(`sealing ${id}:`, e))
      .finally(() => deleteSession(s))
  }, ttl)
  return {
    id,
    cdp: `/sessions/${id}/cdp`,
    view: `/sessions/${id}/view`,
    seal: `/sessions/${id}/seal`,
    logV2: `/sessions/${id}/log`,
    cdpLog: `/sessions/${id}/cdp-log`,
    ...(s.auditV2.hud !== false && { activity: `/sessions/${id}/view/activity` }),
    ...(s.audit && { shots: `/sessions/${id}/shots` }),
  }
}

async function route(req: http.IncomingMessage, res: http.ServerResponse) {
  if (shuttingDown) throw fail(503, 'shutting down')
  const hash = crypto.hash('sha256', req.headers.authorization ?? '', 'buffer')
  const client = clients.find(c => crypto.timingSafeEqual(c.hash, hash))
  if (!client) throw fail(401, 'bad key')
  const url = URL.parse(req.url!, 'http://x')
  if (!url) throw fail(400, 'invalid url')
  const { pathname, searchParams } = url
  if (pathname === '/capabilities' && req.method === 'GET') {
    return json(res, 200, { version: VERSION, auditV2: 2, seal: true, activity: true })
  }
  if (pathname === '/blocked' && req.method === 'GET') {
    if (!blocklist) throw fail(503, 'blocklists not loaded yet')
    return json(res, 200, Object.fromEntries(searchParams.getAll('host').map(host => [host, isBlocked(domainToASCII(host))])))
  }
  const now = Date.now()
  if (drainUntil && drainUntil <= now) {
    drainUntil = 0
    drainSoftDeadline = 0
    clearTimeout(drainTimer)
    drainTimer = undefined
  }
  const draining = drainUntil > now
  if (pathname === '/drained' && req.method === 'GET') {
    return json(res, draining && (!sessions.size || now >= drainSoftDeadline) ? 200 : 503, { open: sessions.size })
  }
  if (pathname === '/sessions' && req.method === 'POST' && draining) throw fail(503, 'updating: try again in a few minutes')
  if (pathname === '/sessions' && req.method === 'POST') return json(res, 201, await open(parseJson(await body(req, MAX_SESSION_OPEN_BYTES)), client))
  if (pathname === '/sessions' && req.method === 'GET') {
    if (!startupCleanupDone) throw fail(503, 'startup cleanup in progress')
    return json(res, 200, [...sessions.values()].filter(s => s.client === client.name && !s.starting).map(s => ({ id: s.id, expires: s.expires, closed: !!s.closing })))
  }
  const [, id, rest] = pathname.match(/^\/sessions\/([^/]+)(.*)$/) ?? []
  const s = sessions.get(id)
  if (!s || s.client !== client.name || s.starting) throw fail(404, 'no such session')
  if (s.reaping) throw fail(410, 'session closed')

  // Routes available on sealed / TTL-expired sessions for draining
  if (rest === '' && req.method === 'DELETE') {
    s.reaping = true
    clearTimeout(s.gcTimer)
    s.gcTimer = undefined
    if (searchParams.get('sealed') === '1') {
      try {
        await sealSession(s)
      } finally {
        deleteSession(s)
      }
      return json(res, 200, { deleted: true })
    }
    let result: { state: unknown; log: V2Entry[] }
    try {
      const snap = await sealSession(s)
      result = { state: snap.state, log: s.log.filter((e): e is V2Entry => !e.rec) }
    } finally {
      deleteSession(s)
    }
    return json(res, 200, result)
  }

  if (rest === '/seal' && req.method === 'POST') {
    const snap = await sealSession(s, true)
    return json(res, 200, snap)
  }

  if (rest === '/log' && req.method === 'GET') {
    if (searchParams.has('after') || searchParams.has('limit')) {
      const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
      const limit = Math.min(500, Math.max(1, Number(searchParams.get('limit') ?? '500') || 500))
      return json(res, 200, s.proxy!.controller.getLogPage(after, limit))
    }
    return json(res, 200, s.log.filter((e): e is V2Entry => !e.rec))
  }

  if (rest === '/cdp-log' && req.method === 'GET') {
    if (!s.cdpTap) {
      return json(res, 200, { oldestCursor: 0, nextCursor: 0, hasMore: false, dropped: 0, entries: [] })
    }
    const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
    const limit = Math.min(500, Math.max(1, Number(searchParams.get('limit') ?? '500') || 500))
    return json(res, 200, s.cdpTap.getPage(after, limit))
  }

  if (rest === '/shots' && req.method === 'GET') {
    const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
    return json(res, 200, s.getShotsV2(after))
  }

  // ---- Active-session-only routes ----
  if (s.closing) throw fail(410, 'session closed')

  if (rest === '/view' && req.method === 'GET') return res.writeHead(200, { 'content-type': 'text/html' }).end(viewPage)
  if (rest === '/view/activity' && req.method === 'GET') {
    if (s.auditV2.hud === false) throw fail(404, 'activity hud not enabled')
    const after = Math.max(0, Number(searchParams.get('after') ?? '0') || 0)
    return json(res, 200, s.getActivity(after), { 'cache-control': 'no-store' })
  }
  if (rest === '/page' && req.method === 'GET') return json(res, 200, await s.page())
  if (rest === '/hosts' && req.method === 'PUT') {
    const { hosts } = parseJson(await body(req, MAX_JSON_BODY_BYTES))
    if (!names(hosts)) throw fail(400, 'hosts: names such as sso.example.com, or *.example.com for any under it')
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

const server = http.createServer((req, res) => route(req, res).catch(e => {
  if (res.headersSent || res.destroyed) return res.destroy()
  const status = e.status ?? 500
  json(res, status, { error: e.message }, status === 413 ? { connection: 'close' } : undefined)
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
  const isInternalPw = Boolean(s && rest === '/cdp' && s.verifyInternalNonce(req.headers['x-rf-internal']))
  if (!client || !s || s.client !== client.name || s.closing || (s.starting && !isInternalPw) || !s.wsPath) {
    return socket.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\n\r\n')
  }

  const tapExternalCdp = rest === '/cdp' && !isInternalPw && Boolean(s.cdpTap)
  const tapDriveVault = rest === '/view/drive'

  s.registerUpgradeSocket(socket, isInternalPw)
  if (socket.destroyed) return

  const up = net.connect(s.cdpSocket)
  up.on('error', () => socket.destroy())
  up.on('close', () => socket.destroy())
  socket.on('close', () => up.destroy())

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

  if (rest === '/view/watch') {
    watchOnly(socket, up, head)
  } else {
    const onTapError = () => {
      socket.destroy()
      up.destroy()
    }
    const tap = tapExternalCdp
      ? s.cdpTap!.attachConnection({ onError: onTapError })
      : tapDriveVault
        ? (s.cdpTap
            ? s.cdpTap.attachConnection({ live: true, driveVault: true, onError: onTapError })
            : createDriveVaultTap(s.vault, onTapError))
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
      if (/^HTTP\/1\.[01] 101\b/.test(statusLine) && !socket.destroyed && !s.closing) {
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
  clearTimeout(drainTimer)
  clearInterval(blocklistInterval)
  for (const s of sessions.values()) {
    clearTimeout(s.timer)
    s.timer = undefined
    clearTimeout(s.gcTimer)
    s.gcTimer = undefined
    s.destroyActiveUpgrades(true)
    s.proxy?.controller.stopAdmission()
  }
  server.close()
  server.closeAllConnections()
  if (listeningSucceeded) {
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
  listeningSucceeded = true
  void loadBlocklists()
  blocklistInterval = setInterval(loadBlocklists, 24 * 60 * 60_000)
  blocklistInterval.unref()
  startupCleanupPromise = (async () => {
    await podman(['rm', '-f', '-t', '0', '--filter', `label=${label}`], undefined, 30_000)
    fs.rmSync(runDir, { recursive: true, force: true })
    fs.mkdirSync(runDir, { recursive: true, mode: 0o700 })
    startupCleanupDone = true
  })()
  startupCleanupPromise.then(() => {
    if (!shuttingDown) console.log(`rollforward-browser listening on ${host}:${port}`)
  }, err => {
    console.error('startup cleanup failed:', err)
    process.exit(1)
  })
})
