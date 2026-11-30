import { execFileSync, spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import path from 'node:path'
import { chromium, type Browser, type Page } from 'playwright-core'
import { CdpSessionTap, type CdpEntry } from './cdp-tap.ts'
import { page } from './page.ts'
import {
  ByteBudget,
  startProxy,
  type AuditV2Config,
  type LogRecord,
  type ProxyServer,
  type Site,
  type V2Entry,
} from './proxy.ts'
import { SecretVault, isAuthUrl, sanitizeUrl, scrubDeep } from './redact.ts'

export type ShotTrigger = 'nav' | 'load' | 'write' | 'download' | 'tab' | 'file-upload'

export type AuditShot = {
  seq: number
  at: string
  url: string
  trigger: ShotTrigger
  httpCursor: number
  cdpCursor: number
  jpeg: Buffer
}

export type HudEvent = {
  n: number
  t: string
  kind: 'http' | 'cdp'
  method?: string
  status?: number
  blocked?: string
  isWrite?: boolean
  severity?: 'high'
  detail: string
}

export type SealSnapshot = {
  sealed: true
  state: unknown
  logCursor: number
  cdpCursor: number
  shotCursor: number
  gaps: {
    droppedGets: number
    droppedCdp: number
    droppedShots: number
    refusedFull: number
  }
}

const MAX_SHOTS = 60
const MAX_SINGLE_SHOT_BYTES = 5 * 1024 * 1024
const MAX_SHOT_BYTES = 20 * 1024 * 1024
const SHOT_SETTLE_MS = 500
const SHOT_MIN_INTERVAL_MS = 1_500
const MAX_SHOTS_PAGE_BYTES = 8 * 1024 * 1024
const LIVE_COOLDOWN_MS = 5_000
const SEAL_STEP_TIMEOUT_MS = 10_000
const HUD_CURSOR_STRIDE = 1_000_000

const withTimeout = <T>(p: Promise<T>, ms: number, fallback: T): Promise<T> => {
  let timer: NodeJS.Timeout | undefined
  return Promise.race([
    p.catch(() => fallback),
    new Promise<T>(r => { timer = setTimeout(() => r(fallback), ms); timer.unref() }),
  ]).finally(() => clearTimeout(timer))
}

const pem = execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=rollforward-browser', '-days', '3650', '-keyout', '-', '-out', '-'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString()
const tlsKey = { key: pem.slice(0, pem.indexOf('-----BEGIN CERTIFICATE')), cert: pem.slice(pem.indexOf('-----BEGIN CERTIFICATE')) }
const spki = crypto.createHash('sha256').update(new crypto.X509Certificate(tlsKey.cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64')

const containerFlags = ['--network', 'none', '--userns', 'keep-id', '--read-only', '--tmpfs', '/tmp:size=2g', '--memory', '2g', '--pids-limit', '1024',
  '--cap-drop', 'all', '--security-opt', 'no-new-privileges', '--log-driver', 'none']

const noPasskeys = `(() => {
  delete window.PublicKeyCredential
  const c = navigator.credentials
  if (!c) return
  for (const name of ['get', 'create']) {
    const own = c[name].bind(c)
    c[name] = options => options && options.publicKey ? Promise.reject(new DOMException('This browser has no passkeys', 'NotAllowedError')) : own(options)
  }
})()`

export const cdpVersion = (sock: string, timeoutMs = 2_000) => new Promise<string>((resolve, reject) => {
  let settled = false
  const finish = (fn: () => void) => {
    if (settled) return
    settled = true
    fn()
  }
  const req = http.get({ socketPath: sock, path: '/json/version' }, res => {
    let body = ''
    let bodyBytes = 0
    res.on('data', (c: Buffer) => {
      bodyBytes += c.length
      if (bodyBytes > 256 * 1024) {
        req.destroy(new Error('cdpVersion response too large'))
        return
      }
      body += c.toString('utf8')
    })
    res.on('error', err => finish(() => reject(err)))
    res.on('aborted', () => finish(() => reject(new Error('cdpVersion response aborted'))))
    res.on('close', () => {
      if (!res.complete) finish(() => reject(new Error('cdpVersion response truncated')))
    })
    res.on('end', () => finish(() => {
      try {
        const parsed = JSON.parse(body)
        if (!parsed || typeof parsed.webSocketDebuggerUrl !== 'string') {
          throw new Error('cdpVersion missing webSocketDebuggerUrl')
        }
        resolve(new URL(parsed.webSocketDebuggerUrl).pathname)
      } catch (err) {
        reject(err)
      }
    }))
  })
  req.setTimeout(timeoutMs, () => req.destroy(new Error('cdpVersion timeout')))
  req.on('error', err => finish(() => reject(err)))
})

export type BrowserSessionOptions = {
  auditV2?: AuditV2Config
  byteBudget?: ByteBudget
  sealTimeoutMs?: number
  startTimeoutMs?: number
}

export class BrowserSession {
  log: LogRecord[] = []
  shots: AuditShot[] = []
  shotSeq = 0
  shotsDropped = 0
  drivers = 0
  driverGen = 0
  lastDriverEndedAt = 0
  wsPath = ''
  proxy?: ProxyServer
  pw?: Browser
  id: string
  dir: string
  label: string
  site: Site
  audit: boolean
  auditV2: AuditV2Config
  cdpSocket: string
  container: string
  internalNonce: string
  vault: SecretVault
  cdpTap?: CdpSessionTap
  sealedAt?: number

  private opts: BrowserSessionOptions
  private lastShotAt = 0
  private lastJpeg?: Buffer
  private containerStarted = false
  private podmanRunPromise?: Promise<unknown>
  private externalUpgradeSockets = new Set<net.Socket>()
  private internalUpgradeSockets = new Set<net.Socket>()
  private shotTimer?: NodeJS.Timeout
  private shotPage?: Page
  private shotTrigger: ShotTrigger = 'nav'
  private capturing = false
  private stopped = false
  private sealPromise?: Promise<SealSnapshot>
  private sealedSnapshot?: SealSnapshot
  private shotBytes = 0

  constructor(id: string, dir: string, label: string, site: Site, audit = false, opts: BrowserSessionOptions = {}) {
    this.id = id
    this.dir = dir
    this.label = label
    this.site = site
    this.auditV2 = opts.auditV2 ?? { v: 2, cdp: true, hud: true }
    this.audit = audit || this.auditV2.shots === true
    this.opts = opts
    this.cdpSocket = `${dir}/cdp.sock`
    this.container = `rollforward-browser-${id}`
    this.internalNonce = crypto.randomBytes(16).toString('hex')
    this.vault = new SecretVault()

    if (site.headers) {
      for (const [name, val] of Object.entries(site.headers)) {
        if (typeof val !== 'string') continue
        this.vault.addTrustedHeader(val)
        const lower = name.toLowerCase()
        if (lower === 'authorization') {
          const trimmed = val.trim()
          if (trimmed) this.vault.addTrustedHeader(trimmed)
          const stripped = trimmed.replace(/^(?:Bearer|Basic|Token)\s+/i, '').trim()
          if (stripped && stripped !== trimmed) this.vault.addTrustedHeader(stripped)
        } else if (lower === 'cookie') {
          for (const part of val.split(';')) {
            const eq = part.indexOf('=')
            if (eq < 0) continue
            const attr = part.slice(0, eq).trim().toLowerCase()
            if (attr === 'path' || attr === 'domain' || attr === 'expires' || attr === 'max-age' || attr === 'samesite') continue
            const raw = part.slice(eq + 1).trim()
            if (!raw) continue
            this.vault.addTrustedHeader(raw)
            try {
              const dec = decodeURIComponent(raw)
              if (dec !== raw) this.vault.addTrustedHeader(dec)
            } catch {}
          }
        }
      }
    }
    if (site.via?.token) {
      this.vault.addTrustedHeader(site.via.token)
    }

    if (this.auditV2.cdp !== false) {
      this.cdpTap = new CdpSessionTap({
        vault: this.vault,
        isLive: () => this.isLiveOrCooldown(),
        onFileUpload: () => this.scheduleShot(undefined, 'file-upload'),
      })
    }
  }

  isSealed(): boolean {
    return this.sealedSnapshot !== undefined
  }

  registerUpgradeSocket(sock: net.Socket, internal = false): void {
    const set = internal ? this.internalUpgradeSockets : this.externalUpgradeSockets
    if (this.stopped && !internal) {
      sock.destroy()
      return
    }
    set.add(sock)
    sock.once('close', () => set.delete(sock))
  }

  destroyActiveUpgrades(includeInternal = false): void {
    for (const sock of [...this.externalUpgradeSockets]) sock.destroy()
    this.externalUpgradeSockets.clear()
    if (includeInternal) {
      for (const sock of [...this.internalUpgradeSockets]) sock.destroy()
      this.internalUpgradeSockets.clear()
    }
  }

  isLiveOrCooldown(): boolean {
    return this.drivers > 0 || (this.lastDriverEndedAt > 0 && Date.now() - this.lastDriverEndedAt < LIVE_COOLDOWN_MS)
  }

  verifyInternalNonce(headerVal: string | string[] | undefined): boolean {
    if (typeof headerVal !== 'string') return false
    const a = Buffer.from(headerVal, 'utf8')
    const b = Buffer.from(this.internalNonce, 'utf8')
    return a.length === b.length && crypto.timingSafeEqual(a, b)
  }

  getActivity(after: number) {
    const afterHttp = Math.floor(after / HUD_CURSOR_STRIDE)
    const afterCdp = after % HUD_CURSOR_STRIDE
    let writeCount = 0
    let blockedCount = 0
    let latestHttp = afterHttp
    let latestCdp = afterCdp

    const raw: Array<Omit<HudEvent, 'n'> & { srcN: number }> = []
    const httpTail: V2Entry[] = []
    for (const r of this.log) {
      if (r.rec === '_summary' || r.rec === 'http_end') continue
      if (r.live || r.liveAtEnd) continue
      if (r.isWrite) writeCount++
      if (r.blocked) blockedCount++
      if (r.n > latestHttp) latestHttp = r.n
      if (r.n > afterHttp) httpTail.push(r)
    }
    for (const e of httpTail.slice(-100)) {
      const detail = (e.authority ? `${e.authority}${e.path}` : e.path || '/').slice(0, 160)
      raw.push({
        srcN: e.n,
        t: e.t,
        kind: 'http',
        method: e.effectiveMethod ?? e.method,
        status: e.status,
        ...(e.blocked && { blocked: e.blocked }),
        ...(e.isWrite && { isWrite: true }),
        detail,
      })
    }

    const cdpTail: CdpEntry[] = []
    for (const r of this.cdpTap?.entries ?? []) {
      if (r.rec === '_tap.summary' || r.live) continue
      if (r.n > latestCdp) latestCdp = r.n
      if (r.n > afterCdp) cdpTail.push(r)
    }
    for (const e of cdpTail.slice(-100)) {
      let hostPath = ''
      if (typeof e.summary?.url === 'string') {
        const parsed = URL.parse(e.summary.url)
        if (parsed) {
          const san = sanitizeUrl(parsed)
          hostPath = ` ${san.authority}${san.path}`
        }
      }
      raw.push({
        srcN: e.n,
        t: e.t,
        kind: 'cdp',
        method: e.method,
        ...(e.severity && { severity: e.severity }),
        detail: `${e.method}${hostPath}`.slice(0, 160),
      })
    }

    raw.sort((a, b) => a.t.localeCompare(b.t))
    let h = afterHttp
    let c = afterCdp
    const merged: HudEvent[] = raw.map(({ srcN, ...rest }) => {
      if (rest.kind === 'http') h = Math.max(h, srcN)
      else c = Math.max(c, srcN)
      return { n: h * HUD_CURSOR_STRIDE + c, ...rest }
    })

    const cur = latestHttp * HUD_CURSOR_STRIDE + latestCdp
    const p = page(merged, e => e.n, cur, after, 100, 256 * 1024, 0)
    return {
      live: this.drivers > 0,
      oldestCursor: p.oldestCursor,
      nextCursor: p.nextCursor,
      dropped: p.dropped,
      writeCount,
      blockedCount,
      events: p.entries,
    }
  }

  async start(state: unknown, cdpUrl: string, headers: Record<string, string>) {
    if (this.stopped) throw new Error('session stopped before startup')
    const startTimeoutMs = this.opts.startTimeoutMs ?? Number(process.env.BROWSER_START_TIMEOUT_MS ?? 60_000)
    const deadline = Date.now() + startTimeoutMs
    const timeoutErr = () => Object.assign(new Error(`session startup timed out after ${startTimeoutMs}ms`), { status: 504 })
    const remaining = () => {
      const rem = deadline - Date.now()
      if (rem <= 0) throw timeoutErr()
      return rem
    }
    const raceDeadline = <T>(p: Promise<T>): Promise<T> => {
      void p.catch(() => {})
      const rem = remaining()
      let timer: NodeJS.Timeout | undefined
      return Promise.race([
        p,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(timeoutErr()), rem)
          timer.unref()
        }),
      ]).finally(() => clearTimeout(timer))
    }

    try {
      if (state) this.vault.ingestStorageState(state)
      fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 })
      const proxyOpts = {
        auditV2: this.auditV2,
        vault: this.vault,
        getCdpCursor: () => this.cdpTap?.currentCursor ?? 0,
        isLiveOrCooldown: () => this.isLiveOrCooldown(),
        byteBudget: this.opts.byteBudget,
      }
      this.proxy = startProxy(
        `${this.dir}/proxy.sock`,
        this.site,
        tlsKey,
        () => this.drivers > 0,
        this.log,
        this.audit ? () => this.scheduleShot(undefined, 'write') : undefined,
        () => this.driverGen,
        proxyOpts,
      )
      await raceDeadline(this.proxy.ready)
      if (this.stopped) throw new Error('session stopped during startup')
      this.containerStarted = true
      const runPromise = podman(
        ['run', '-d', '--rm', '--name', this.container, '--label', this.label, ...containerFlags, '-v', `${this.dir}:/run/rollforward-browser`, 'rollforward-browser', spki],
        undefined,
        remaining(),
      )
      this.podmanRunPromise = runPromise
      try {
        await runPromise
      } finally {
        if (this.podmanRunPromise === runPromise) this.podmanRunPromise = undefined
      }
      if (this.stopped) throw new Error('session stopped during startup')
      while (!this.wsPath) {
        if (this.stopped) throw new Error('session stopped during startup')
        const rem = remaining()
        this.wsPath = await cdpVersion(this.cdpSocket, Math.min(2_000, rem)).catch(e => {
          if (Date.now() >= deadline) throw timeoutErr()
          return ''
        })
        if (!this.wsPath) {
          const sleepMs = Math.min(100, remaining())
          await new Promise(r => setTimeout(r, sleepMs))
        }
      }
      if (this.stopped) throw new Error('session stopped during startup')
      const pwPromise = chromium.connectOverCDP(cdpUrl, {
        headers: { ...headers, 'x-rf-internal': this.internalNonce },
        noDefaults: true,
        timeout: remaining(),
      })
      pwPromise.then(
        b => {
          if (this.stopped && b !== this.pw) {
            void withTimeout(b.close(), this.opts.sealTimeoutMs ?? SEAL_STEP_TIMEOUT_MS, undefined)
          }
        },
        () => {},
      )
      const pw = await raceDeadline(pwPromise)
      if (this.stopped) {
        await withTimeout(pw.close(), this.opts.sealTimeoutMs ?? SEAL_STEP_TIMEOUT_MS, undefined)
        throw new Error('session stopped during startup')
      }
      this.pw = pw
      const ctx = this.pw.contexts()[0]
      await raceDeadline(ctx.addInitScript(noPasskeys))
      if (state) await raceDeadline(ctx.setStorageState(state as any))
      if (this.audit) {
        const watch = (p: Page) => {
          p.on('framenavigated', f => { if (f === p.mainFrame()) this.scheduleShot(p, 'nav') })
          p.on('load', () => this.scheduleShot(p, 'load'))
          p.on('download', () => this.scheduleShot(p, 'download'))
        }
        ctx.on('page', p => { watch(p); this.scheduleShot(p, 'tab') })
        for (const p of ctx.pages()) watch(p)
      }
      if (this.site.start_url) {
        const p = ctx.pages()[0] ?? await raceDeadline(ctx.newPage())
        await raceDeadline(p.goto(this.site.start_url, { waitUntil: 'commit', timeout: remaining() }))
      }
    } catch (e: any) {
      if (Date.now() >= deadline && e && typeof e === 'object' && e.status === undefined) {
        e.status = 504
      }
      await this.seal().catch(() => {})
      throw e
    }
  }

  onDriverStart() {
    this.drivers++
    this.driverGen++
    clearTimeout(this.shotTimer)
    this.shotTimer = undefined
    this.shotPage = undefined
  }

  onDriverEnd() {
    this.drivers = Math.max(0, this.drivers - 1)
    this.driverGen++
    this.lastDriverEndedAt = Date.now()
  }

  private scheduleShot(page?: Page, trigger: ShotTrigger = 'nav') {
    if (!this.audit || this.stopped || this.isLiveOrCooldown()) return
    if (page) this.shotPage = page
    this.shotTrigger = trigger
    if (this.capturing || this.shotTimer) return
    const delay = Math.max(SHOT_SETTLE_MS, SHOT_MIN_INTERVAL_MS - (Date.now() - this.lastShotAt))
    this.shotTimer = setTimeout(() => {
      this.shotTimer = undefined
      void this.captureAudit()
    }, delay)
    this.shotTimer.unref()
  }

  private async isSafeForShot(p: Page): Promise<boolean> {
    if (isAuthUrl(p.url())) return false
    const check = Promise.all(
      p.frames().map(async f => {
        if (isAuthUrl(f.url())) return true
        return (await f.locator('input[type=password]:visible').count()) > 0
      }),
    ).then(hits => !hits.some(Boolean))
    return withTimeout(check, 1_000, false)
  }

  private async captureAudit() {
    if (!this.audit || this.stopped || this.capturing || this.isLiveOrCooldown() || !this.pw?.isConnected()) return
    this.capturing = true
    try {
      const gen = this.driverGen
      const trigger = this.shotTrigger
      const pages = this.pw.contexts()[0]?.pages() ?? []
      const p = (this.shotPage && !this.shotPage.isClosed() && pages.includes(this.shotPage)) ? this.shotPage : pages.at(-1)
      this.shotPage = undefined
      if (!p || p.isClosed()) return
      const urlBefore = p.url()
      if (!(await this.isSafeForShot(p))) return
      if (this.stopped || this.isLiveOrCooldown() || this.driverGen !== gen || p.isClosed()) return
      const jpeg = await p.screenshot({ type: 'jpeg', quality: 65, timeout: 3000 }).catch(() => null)
      if (!jpeg || jpeg.length > MAX_SINGLE_SHOT_BYTES || this.stopped || this.isLiveOrCooldown() || this.driverGen !== gen || p.isClosed() || p.url() !== urlBefore) return
      this.lastShotAt = Date.now()
      if (this.lastJpeg?.equals(jpeg)) return
      this.lastJpeg = jpeg
      const sanUrl = scrubDeep(sanitizeUrl(urlBefore).url, this.vault)
      this.shots.push({
        seq: ++this.shotSeq,
        at: new Date().toISOString(),
        url: sanUrl,
        trigger,
        httpCursor: this.proxy?.controller.getCurrentCursor() ?? 0,
        cdpCursor: this.cdpTap?.currentCursor ?? 0,
        jpeg,
      })
      this.shotBytes += jpeg.length
      while (this.shots.length > MAX_SHOTS || (this.shotBytes > MAX_SHOT_BYTES && this.shots.length > 1)) {
        const evicted = this.shots.shift()!
        this.shotBytes -= evicted.jpeg.length
        this.shotsDropped++
      }
    } catch {
      // Best-effort audit capture must never affect the browser session.
    } finally {
      this.capturing = false
    }
  }

  getShotsV2(after: number) {
    const p = page(this.shots, s => s.seq, this.shotSeq, after, 50, MAX_SHOTS_PAGE_BYTES, this.shotsDropped, s => ({
      seq: s.seq,
      at: s.at,
      url: s.url,
      trigger: s.trigger,
      httpCursor: s.httpCursor,
      cdpCursor: s.cdpCursor,
      jpeg: s.jpeg.toString('base64'),
    }))
    return { oldestSeq: p.oldestCursor, nextSeq: p.nextCursor, hasMore: p.hasMore, dropped: p.dropped, items: p.entries }
  }

  seal(): Promise<SealSnapshot> {
    return (this.sealPromise ??= this.doSeal())
  }

  private async doSeal(): Promise<SealSnapshot> {
    this.stopped = true
    this.sealedAt = Date.now()
    clearTimeout(this.shotTimer)
    this.shotTimer = undefined
    this.destroyActiveUpgrades(false)

    const pSnap = this.proxy?.controller.finalizeAtSeal() ?? { logCursor: 0, droppedGets: 0, refusedFull: 0 }

    const timeoutMs = this.opts.sealTimeoutMs ?? SEAL_STEP_TIMEOUT_MS
    let state: unknown = null
    try {
      const ctx = this.pw?.isConnected() ? this.pw.contexts()[0] : undefined
      state = ctx ? await withTimeout(ctx.storageState(), timeoutMs, null) : null
    } finally {
      if (this.pw) await withTimeout(this.pw.close(), timeoutMs, undefined)
      this.destroyActiveUpgrades(true)
      if (this.podmanRunPromise) await withTimeout(this.podmanRunPromise, timeoutMs, undefined)
      if (this.containerStarted) {
        const rmTimeoutMs = this.opts.sealTimeoutMs ?? 15_000
        await podman(['rm', '-f', '-i', '-t', '0', this.container], undefined, rmTimeoutMs).catch(() => {})
      }
      try {
        fs.rmSync(this.dir, { recursive: true, force: true })
      } catch {}
    }

    const cSnap = this.cdpTap?.seal() ?? { cdpCursor: 0, droppedCdp: 0 }

    this.sealedSnapshot = {
      sealed: true,
      state,
      logCursor: pSnap.logCursor,
      cdpCursor: cSnap.cdpCursor,
      shotCursor: this.shotSeq,
      gaps: {
        droppedGets: pSnap.droppedGets,
        droppedCdp: cSnap.droppedCdp,
        droppedShots: this.shotsDropped,
        refusedFull: pSnap.refusedFull,
      },
    }
    return this.sealedSnapshot
  }

  reclaim() {
    this.proxy?.controller.clear()
    this.cdpTap?.clear()
    this.log.length = 0
    this.shots = []
    this.shotBytes = 0
    this.lastJpeg = undefined
    this.vault.clear()
    if (this.sealedSnapshot) this.sealedSnapshot.state = null
  }

  async close() {
    const snap = await this.seal()
    const result = { state: snap.state, log: this.log.filter((e): e is V2Entry => !e.rec) }
    this.reclaim()
    return result
  }

  async screenshot() {
    return await this.pw!.contexts()[0].pages().at(-1)!.screenshot()
  }

  async page() {
    const p = this.pw!.contexts()[0].pages().at(-1)!
    await p.waitForLoadState('load')
    return { url: p.url(), password: await p.isVisible('input[type=password]') }
  }

  async reload() {
    await this.pw!.contexts()[0].pages().at(-1)!.reload({ waitUntil: 'commit' })
  }

  streamReadFile(filePath: string, res: http.ServerResponse, maxBytes = 100 * 1024 * 1024, timeoutMs = 60_000): Promise<void> {
    return new Promise((resolve, reject) => {
      let settled = false
      let started = false
      let total = 0
      let timedOut = false
      let tooLarge = false
      let aborted = false
      const errChunks: Buffer[] = []
      let errBytes = 0
      const script = 'if [ ! -e "$1" ] && [ ! -L "$1" ]; then echo "no such file" >&2; exit 44; fi; if [ -L "$1" ] || [ ! -f "$1" ]; then echo "not a regular file" >&2; exit 40; fi; exec cat -- "$1"'
      const p = spawn('podman', ['exec', this.container, 'sh', '-c', script, 'sh', filePath], { stdio: ['ignore', 'pipe', 'pipe'] })
      const killChild = () => {
        try { p.kill('SIGKILL') } catch {}
      }
      const finish = (fn: () => void) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        res.off('close', onResClose)
        fn()
      }
      const onResClose = () => {
        if (!res.writableFinished) {
          aborted = true
          killChild()
          finish(() => resolve())
        }
      }
      const timer = setTimeout(() => {
        timedOut = true
        killChild()
        if (started) {
          if (!res.destroyed) res.destroy()
          finish(() => resolve())
        } else {
          finish(() => reject(Object.assign(new Error('file read timed out'), { status: 504 })))
        }
      }, timeoutMs)
      timer.unref()
      res.on('close', onResClose)
      p.stderr.on('data', (c: Buffer) => {
        if (errBytes < 4096) {
          errChunks.push(c)
          errBytes += c.length
        }
      })
      p.stdout.on('data', (chunk: Buffer) => {
        if (settled || aborted) return
        total += chunk.length
        if (total > maxBytes) {
          tooLarge = true
          killChild()
          if (started) {
            if (!res.destroyed) res.destroy()
            finish(() => resolve())
          } else {
            finish(() => reject(Object.assign(new Error('file too large'), { status: 413 })))
          }
          return
        }
        if (!started) {
          started = true
          if (res.destroyed) {
            aborted = true
            killChild()
            finish(() => resolve())
            return
          }
          res.writeHead(200, { 'content-type': 'application/octet-stream' })
        }
        if (!res.write(chunk)) {
          p.stdout.pause()
          res.once('drain', () => { if (!settled && !aborted) p.stdout.resume() })
        }
      })
      p.on('error', err => {
        if (started) {
          if (!res.destroyed) res.destroy()
          finish(() => resolve())
        } else {
          finish(() => reject(err))
        }
      })
      p.on('close', (code, signal) => {
        if (settled || aborted || timedOut || tooLarge) return
        if (code === 0 && signal === null) {
          if (!started) {
            started = true
            if (!res.destroyed) res.writeHead(200, { 'content-type': 'application/octet-stream' })
          }
          if (!res.destroyed) res.end()
          finish(() => resolve())
        } else {
          const msg = Buffer.concat(errChunks).toString().trim() || (signal ? `podman killed by ${signal}` : `podman exited with code ${code}`)
          if (started) {
            if (!res.destroyed) res.destroy()
            finish(() => resolve())
          } else {
            const status = code === 40 ? 400 : 404
            finish(() => reject(Object.assign(new Error(msg), { status })))
          }
        }
      })
    })
  }

  streamWriteFile(filePath: string, req: http.IncomingMessage, res: http.ServerResponse, maxBytes = 50 * 1024 * 1024, timeoutMs = 60_000): Promise<void> {
    return new Promise((resolve, reject) => {
      const cl = Number(req.headers['content-length'])
      if (Number.isFinite(cl) && cl > maxBytes) {
        req.resume()
        reject(Object.assign(new Error('payload too large'), { status: 413 }))
        return
      }
      if (filePath.endsWith('/')) {
        req.resume()
        reject(Object.assign(new Error('cannot write to symlink or directory'), { status: 400 }))
        return
      }
      const deadline = Date.now() + timeoutMs
      const tmpPath = path.posix.join(
        path.posix.dirname(filePath),
        `.rf-upload-${crypto.randomBytes(8).toString('hex')}`,
      )
      let settled = false
      let total = 0
      let reqEnded = false
      let promoted = false
      const errChunks: Buffer[] = []
      let errBytes = 0
      const writeScript = 'if [ -L "$1" ] || [ -d "$1" ]; then echo "cannot write to symlink or directory" >&2; exit 40; fi; mkdir -p -- "$(dirname -- "$1")" && cat > "$2" || { rc=$?; rm -f -- "$2"; exit "$rc"; }'
      const p = spawn('podman', ['exec', '-i', this.container, 'sh', '-c', writeScript, 'sh', filePath, tmpPath], { stdio: ['pipe', 'ignore', 'pipe'] })
      const cleanupTmp = () => {
        void podman(['exec', this.container, 'rm', '-f', '--', tmpPath], undefined, 5_000).catch(() => {})
      }
      const killChild = () => {
        try { p.stdin.destroy() } catch {}
        try { p.kill('SIGKILL') } catch {}
      }
      const finish = (fn: () => void) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        req.off('data', onData)
        req.off('end', onEnd)
        req.off('error', onReqError)
        req.off('aborted', onAborted)
        res.off('close', onResClose)
        fn()
      }
      const timer = setTimeout(() => {
        killChild()
        finish(() => reject(Object.assign(new Error('file write timed out'), { status: 504 })))
      }, timeoutMs)
      timer.unref()
      const onData = (chunk: Buffer) => {
        if (settled) return
        total += chunk.length
        if (total > maxBytes) {
          req.pause()
          killChild()
          finish(() => reject(Object.assign(new Error('payload too large'), { status: 413 })))
          return
        }
        if (!p.stdin.destroyed && !p.stdin.write(chunk)) {
          req.pause()
          p.stdin.once('drain', () => { if (!settled) req.resume() })
        }
      }
      const onEnd = () => {
        reqEnded = true
        if (!p.stdin.destroyed) p.stdin.end()
      }
      const onReqError = (err: Error) => {
        killChild()
        finish(() => reject(err))
      }
      const onAborted = () => {
        killChild()
        finish(() => reject(Object.assign(new Error('request aborted'), { status: 400 })))
      }
      const onResClose = () => {
        if (!res.writableFinished && !settled) {
          killChild()
          finish(() => reject(Object.assign(new Error('client closed connection'), { status: 499 })))
        }
      }
      p.stdin.on('error', () => {})
      p.stderr.on('data', (c: Buffer) => {
        if (errBytes < 4096) {
          errChunks.push(c)
          errBytes += c.length
        }
      })
      p.on('error', err => {
        cleanupTmp()
        finish(() => reject(err))
      })
      p.on('close', (code, signal) => {
        if (settled || !reqEnded || !req.complete || code !== 0 || signal !== null) {
          if (!promoted) cleanupTmp()
          finish(() => {
            if (code === 0 && signal === null) {
              reject(Object.assign(new Error('request aborted'), { status: 400 }))
              return
            }
            const msg = Buffer.concat(errChunks).toString().trim() || (signal ? `podman killed by ${signal}` : `podman exited with code ${code}`)
            const status = code === 40 ? 400 : 500
            reject(Object.assign(new Error(msg), { status }))
          })
          return
        }
        const rem = deadline - Date.now()
        if (rem <= 0) {
          cleanupTmp()
          finish(() => reject(Object.assign(new Error('file write timed out'), { status: 504 })))
          return
        }
        const commitScript = 'if [ -L "$1" ] || [ -d "$1" ]; then rm -f -- "$2"; echo "cannot write to symlink or directory" >&2; exit 40; fi; mv -f -- "$2" "$1" || { rc=$?; rm -f -- "$2"; exit "$rc"; }'
        podman(['exec', this.container, 'sh', '-c', commitScript, 'sh', filePath, tmpPath], undefined, rem).then(
          () => {
            promoted = true
            finish(() => resolve())
          },
          err => {
            cleanupTmp()
            const msg = (err as Error)?.message ?? 'file commit failed'
            const status = msg.includes('cannot write to symlink or directory') ? 400 : msg.includes('timed out') ? 504 : 500
            finish(() => reject(Object.assign(new Error(msg), { status })))
          },
        )
      })
      req.on('data', onData)
      req.on('end', onEnd)
      req.on('error', onReqError)
      req.on('aborted', onAborted)
      res.on('close', onResClose)
      if (req.readableEnded) onEnd()
    })
  }
}

export function podman(args: string[], input?: Buffer, timeoutMs?: number) {
  return new Promise<Buffer>((resolve, reject) => {
    let settled = false
    let timer: NodeJS.Timeout | undefined
    const done = (fn: () => void) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      fn()
    }
    const p = spawn('podman', args, { stdio: [input ? 'pipe' : 'ignore', 'pipe', 'pipe'] })
    if (timeoutMs && timeoutMs > 0) {
      timer = setTimeout(() => {
        try { p.kill('SIGKILL') } catch {}
        done(() => reject(new Error(`podman timed out after ${timeoutMs}ms`)))
      }, timeoutMs)
      timer.unref()
    }
    const out: Buffer[] = [], err: Buffer[] = []
    p.stdout.on('data', c => out.push(c))
    p.stderr.on('data', c => err.push(c))
    p.stdin?.on('error', () => {})
    p.on('error', e => done(() => reject(e)))
    p.on('close', (code, signal) => done(() => {
      if (code !== 0 || signal !== null) {
        const msg = Buffer.concat(err).toString().trim()
        reject(new Error(msg || (signal ? `podman killed by ${signal}` : `podman exited with code ${code}`)))
      } else {
        resolve(Buffer.concat(out))
      }
    }))
    p.stdin?.end(input)
  })
}
