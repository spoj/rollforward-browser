import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import path from 'node:path'
import { chromium, type Browser, type Page } from 'playwright-core'
import { CdpSessionTap, sanitizeNavUrl, type CdpEntry } from './cdp-tap.ts'
import { page } from './page.ts'
import type { Guard } from './guard.ts'
import { guardedTarget } from './guard-evidence.ts'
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

export type ShotTrigger = 'nav' | 'write' | 'file-upload'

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

const MAX_SHOTS = 120
const MAX_SINGLE_SHOT_BYTES = 5 * 1024 * 1024
const MAX_SHOT_BYTES = 20 * 1024 * 1024
const SHOT_SETTLE_MS = 500
const SHOT_MIN_INTERVAL_MS = 1_500
const MAX_SHOTS_PAGE_BYTES = 8 * 1024 * 1024
const LIVE_COOLDOWN_MS = 5_000
const SEAL_STEP_TIMEOUT_MS = 10_000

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
  guard?: Guard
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
  cdpTap: CdpSessionTap
  readonly guard?: Guard
  private navigation: 'waiting' | 'starting' | 'ready'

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
  private stopCtl = new AbortController()
  private sealPromise?: Promise<SealSnapshot>
  private sealedSnapshot?: SealSnapshot
  private shotBytes = 0

  private get stopped(): boolean {
    return this.stopCtl.signal.aborted
  }

  constructor(id: string, dir: string, label: string, site: Site, audit = false, opts: BrowserSessionOptions = {}) {
    this.id = id
    this.dir = dir
    this.label = label
    this.site = site
    this.auditV2 = opts.auditV2 ?? { v: 2, cdp: true, hud: true }
    this.audit = audit || this.auditV2.shots === true
    this.opts = opts
    this.guard = opts.guard
    this.navigation = this.guard ? 'waiting' : 'ready'
    this.cdpSocket = `${dir}/cdp.sock`
    this.container = `rollforward-browser-${id}`
    this.internalNonce = crypto.randomBytes(16).toString('hex')
    this.vault = new SecretVault()
    this.vault.ingestTrustedHeaders(site.headers, site.via?.token)

    this.cdpTap = new CdpSessionTap({
      vault: this.vault,
      isLive: () => this.isLiveOrCooldown(),
      record: this.auditV2.cdp !== false,
      guarded: Boolean(this.guard),
      onFileUpload: () => this.scheduleShot(undefined, 'file-upload'),
    })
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

  getActivity(opts: { httpAfter?: number; cdpAfter?: number } = {}) {
    const afterHttp = Math.max(0, Math.floor(opts.httpAfter ?? 0))
    const afterCdp = Math.max(0, Math.floor(opts.cdpAfter ?? 0))
    let writeCount = 0
    let blockedCount = 0
    let latestHttp = afterHttp
    let latestCdp = afterCdp

    const raw: HudEvent[] = []
    const httpTail: V2Entry[] = []
    for (const r of this.log) {
      if (r.rec === '_summary' || r.rec === 'http_end') continue
      if (r.live || r.liveAtEnd) continue
      if (r.isWrite) writeCount++
      if (r.blocked) blockedCount++
      if (r.n > latestHttp) latestHttp = r.n
      if (r.n > afterHttp) httpTail.push(r)
    }
    const httpWindow = httpTail.slice(-100)
    for (const e of httpWindow) {
      const detail = (e.authority ? `${e.authority}${e.path}` : e.path || '/').slice(0, 160)
      raw.push({
        n: e.n,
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
    for (const r of this.cdpTap.entries) {
      if (r.rec === '_tap.summary' || r.live) continue
      if (r.n > latestCdp) latestCdp = r.n
      if (r.n > afterCdp) cdpTail.push(r)
    }
    const cdpWindow = cdpTail.slice(-100)
    for (const e of cdpWindow) {
      let hostPath = ''
      if (typeof e.url === 'string' && e.url) {
        const parsed = URL.parse(e.url)
        if (parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
          const san = sanitizeUrl(parsed)
          hostPath = ` ${san.authority}${san.path}`
        } else {
          hostPath = ` ${e.url}`
        }
      }
      raw.push({
        n: e.n,
        t: e.t,
        kind: 'cdp',
        method: e.method,
        detail: `${e.method}${hostPath}`.slice(0, 160),
      })
    }

    raw.sort((a, b) => a.t.localeCompare(b.t) || a.n - b.n)
    const events: HudEvent[] = []
    let bytes = 128
    const maxBytes = 256 * 1024
    const tail = raw.slice(-100)
    for (const ev of tail) {
      const size = Buffer.byteLength(JSON.stringify(ev), 'utf8') + 1
      if (events.length > 0 && bytes + size > maxBytes) break
      events.push(ev)
      bytes += size
    }
    const dropped =
      Math.max(0, httpTail.length - httpWindow.length) +
      Math.max(0, cdpTail.length - cdpWindow.length) +
      Math.max(0, raw.length - events.length) +
      this.cdpTap.dropped +
      (this.proxy?.controller.getDroppedCount() ?? 0)

    return {
      live: this.drivers > 0,
      httpCursor: latestHttp,
      cdpCursor: latestCdp,
      dropped,
      writeCount,
      blockedCount,
      events,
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
    const step = <T>(p: Promise<T>): Promise<T> => {
      void p.catch(() => {})
      if (this.stopped) return Promise.reject(new Error('session stopped during startup'))
      const rem = remaining()
      let timer: NodeJS.Timeout | undefined
      let onAbort: (() => void) | undefined
      return Promise.race([
        p,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(timeoutErr()), rem)
          timer.unref()
          onAbort = () => reject(new Error('session stopped during startup'))
          this.stopCtl.signal.addEventListener('abort', onAbort, { once: true })
        }),
      ]).finally(() => {
        clearTimeout(timer)
        if (onAbort) this.stopCtl.signal.removeEventListener('abort', onAbort)
      })
    }

    try {
      if (state) this.vault.ingestStorageState(state)
      fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 })
      const proxyOpts = {
        guard: this.guard,
        vault: this.vault,
        getCdpCursor: () => this.cdpTap.currentCursor,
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
      await step(this.proxy.ready)
      if (this.stopCtl.signal.aborted) throw new Error('session stopped')
      this.containerStarted = true
      const runPromise = podman(
        ['run', '-d', '--rm', '--name', this.container, '--label', this.label, ...containerFlags, '-v', `${this.dir}:/run/rollforward-browser`, 'rollforward-browser', spki],
        undefined,
        remaining(),
      )
      this.podmanRunPromise = runPromise
      void runPromise.finally(() => {
        if (this.podmanRunPromise === runPromise) this.podmanRunPromise = undefined
      }).catch(() => {})
      await step(runPromise)
      while (!this.wsPath) {
        const rem = remaining()
        this.wsPath = await step(cdpVersion(this.cdpSocket, Math.min(2_000, rem)).catch(() => {
          if (Date.now() >= deadline) throw timeoutErr()
          return ''
        }))
        if (!this.wsPath) {
          await step(new Promise(r => setTimeout(r, Math.min(100, remaining()))))
        }
      }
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
      const pw = await step(pwPromise)
      if (this.stopped) {
        await withTimeout(pw.close(), this.opts.sealTimeoutMs ?? SEAL_STEP_TIMEOUT_MS, undefined)
        throw new Error('session stopped during startup')
      }
      this.pw = pw
      const ctx = this.pw.contexts()[0]
      await step(ctx.addInitScript(noPasskeys))
      if (state) await step(ctx.setStorageState(state as any))
      if (this.audit) {
        const watch = (p: Page) => {
          p.on('framenavigated', f => { if (f === p.mainFrame()) this.scheduleShot(p, 'nav') })
        }
        ctx.on('page', p => { watch(p); this.scheduleShot(p, 'nav') })
        for (const p of ctx.pages()) watch(p)
      }
      if (!this.guard && this.site.start_url) {
        const p = ctx.pages()[0] ?? await step(ctx.newPage())
        await step(p.goto(this.site.start_url, { waitUntil: 'commit', timeout: remaining() }))
      }
    } catch (e: any) {
      if (Date.now() >= deadline && e && typeof e === 'object' && e.status === undefined) {
        e.status = 504
      }
      await this.seal().catch(() => {})
      throw e
    }
  }

  get navigationReady() { return this.navigation === 'ready' }

  // Guarded creation returns first, so the client can register the session
  // and start polling before even the first navigation reaches the proxy.
  async startNavigation() {
    if (!this.guard || this.navigation !== 'waiting' || this.stopped) {
      throw Object.assign(new Error('session already started'), { status: 409 })
    }
    this.navigation = 'starting'
    try {
      const ctx = this.pw!.contexts()[0]
      if (this.site.start_url) {
        const p = ctx.pages()[0] ?? await ctx.newPage()
        const response = await p.goto(this.site.start_url, { waitUntil: 'commit', timeout: 30_000 })
        if (!response || response.status() >= 400) throw new Error('navigation refused')
      }
      if (this.stopped) throw new Error('session stopped')
      this.navigation = 'ready'
    } catch {
      // Playwright errors may include the full URL.
      throw Object.assign(new Error('initial navigation failed'), { status: 502 })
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
    const unsafe = (url: string) => this.guard ? !guardedTarget(url, this.vault) : isAuthUrl(url)
    if (unsafe(p.url())) return false
    const check = Promise.all(
      p.frames().map(async f => {
        if (unsafe(f.url())) return true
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
      const sanUrl = scrubDeep(sanitizeNavUrl(urlBefore, this.vault, Boolean(this.guard)), this.vault)
      this.shots.push({
        seq: ++this.shotSeq,
        at: new Date().toISOString(),
        url: sanUrl,
        trigger,
        httpCursor: this.proxy?.controller.getCurrentCursor() ?? 0,
        cdpCursor: this.cdpTap.currentCursor,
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
    this.stopCtl.abort()
    this.guard?.stop()
    clearTimeout(this.shotTimer)
    this.shotTimer = undefined
    this.destroyActiveUpgrades(false)

    const pSnap = this.proxy?.controller.finalizeAtSeal() ?? { logCursor: 0, droppedGets: 0, refusedFull: 0 }

    const timeoutMs = this.opts.sealTimeoutMs ?? SEAL_STEP_TIMEOUT_MS
    let state: unknown = null
    try {
      // Never even collect cookies or local storage after manual control:
      // the person may have signed in as someone else in the same tab.
      const ctx = !this.guard?.wasManual && this.pw?.isConnected() ? this.pw.contexts()[0] : undefined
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

    const cSnap = this.cdpTap.seal()
    if (this.guard?.wasManual) this.vault.clear()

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
    this.cdpTap.clear()
    this.log.length = 0
    this.shots = []
    this.shotBytes = 0
    this.lastJpeg = undefined
    this.vault.clear()
    if (this.sealedSnapshot) this.sealedSnapshot.state = null
  }

  async screenshot() {
    const p = this.pw!.contexts()[0].pages().at(-1)!
    const url = p.url()
    if (this.guard && !await this.isSafeForShot(p)) throw Object.assign(new Error('private page'), { status: 403 })
    const image = await p.screenshot()
    if (this.guard && p.url() !== url) throw Object.assign(new Error('page changed'), { status: 409 })
    return image
  }

  async page() {
    const p = this.pw!.contexts()[0].pages().at(-1)!
    await p.waitForLoadState('load')
    return { url: this.guard ? sanitizeNavUrl(p.url(), this.vault, true) : p.url(), password: await p.isVisible('input[type=password]') }
  }

  async reload() {
    await this.pw!.contexts()[0].pages().at(-1)!.reload({ waitUntil: 'commit' })
  }

  async streamReadFile(filePath: string, res: http.ServerResponse, maxBytes = 100 * 1024 * 1024, timeoutMs = 60_000): Promise<void> {
    const ac = new AbortController()
    let started = false
    let total = 0
    let clientAborted = false
    const onResClose = () => {
      if (!res.writableFinished) {
        clientAborted = true
        ac.abort()
      }
    }
    res.on('close', onResClose)
    const script = 'if [ ! -e "$1" ] && [ ! -L "$1" ]; then echo "no such file" >&2; exit 44; fi; if [ -L "$1" ] || [ ! -f "$1" ]; then echo "not a regular file" >&2; exit 40; fi; exec cat -- "$1"'
    try {
      const out = await runPodman(['exec', this.container, 'sh', '-c', script, 'sh', filePath], {
        stdout: 'pipe',
        stderrLimit: 4096,
        signal: ac.signal,
        timeoutMs,
        timeoutErr: () => {
          const err = Object.assign(new Error('file read timed out'), { status: 504 })
          ac.abort(err)
          return err
        },
        onSpawn: p => {
          p.stdout!.on('data', (chunk: Buffer) => {
            if (ac.signal.aborted) return
            total += chunk.length
            if (total > maxBytes) {
              ac.abort(Object.assign(new Error('file too large'), { status: 413 }))
              return
            }
            if (!started) {
              if (res.headersSent || res.destroyed) {
                clientAborted = true
                ac.abort()
                return
              }
              started = true
              res.writeHead(200, { 'content-type': 'application/octet-stream' })
            }
            if (!res.write(chunk)) {
              p.stdout!.pause()
              res.once('drain', () => { if (!ac.signal.aborted) p.stdout!.resume() })
            }
          })
        },
      })
      if (out.code === 0 && out.signal === null) {
        if (!started && !res.destroyed) res.writeHead(200, { 'content-type': 'application/octet-stream' })
        if (!res.destroyed) res.end()
        return
      }
      throw Object.assign(new Error(podmanFailureMessage(out)), { status: out.code === 40 ? 400 : 404 })
    } catch (err) {
      if (clientAborted) return
      if (started) {
        if (!res.destroyed) res.destroy()
        return
      }
      throw err
    } finally {
      ac.abort()
      res.off('close', onResClose)
    }
  }

  async streamWriteFile(filePath: string, req: http.IncomingMessage, res: http.ServerResponse, maxBytes = 50 * 1024 * 1024, timeoutMs = 60_000): Promise<void> {
    const cl = Number(req.headers['content-length'])
    if (Number.isFinite(cl) && cl > maxBytes) {
      req.resume()
      throw Object.assign(new Error('payload too large'), { status: 413 })
    }
    if (filePath.endsWith('/')) {
      req.resume()
      throw Object.assign(new Error('cannot write to symlink or directory'), { status: 400 })
    }
    const deadline = Date.now() + timeoutMs
    const tmpPath = path.posix.join(path.posix.dirname(filePath), `.rf-upload-${crypto.randomBytes(8).toString('hex')}`)
    const ac = new AbortController()
    let total = 0
    let reqEnded = false
    let promoted = false
    let childClosed = Promise.resolve()
    let onData: ((chunk: Buffer) => void) | undefined
    let onEnd: (() => void) | undefined
    const onReqError = (err: Error) => ac.abort(err)
    const onAborted = () => ac.abort(Object.assign(new Error('request aborted'), { status: 400 }))
    const onResClose = () => {
      if (!res.writableFinished) ac.abort(Object.assign(new Error('client closed connection'), { status: 499 }))
    }
    const writeScript = 'if [ -L "$1" ] || [ -d "$1" ]; then echo "cannot write to symlink or directory" >&2; exit 40; fi; mkdir -p -- "$(dirname -- "$1")" && cat > "$2" || { rc=$?; rm -f -- "$2"; exit "$rc"; }'
    try {
      const out = await runPodman(['exec', '-i', this.container, 'sh', '-c', writeScript, 'sh', filePath, tmpPath], {
        stdin: 'pipe',
        stderrLimit: 4096,
        signal: ac.signal,
        timeoutMs,
        timeoutErr: () => Object.assign(new Error('file write timed out'), { status: 504 }),
        onSpawn: p => {
          childClosed = new Promise(r => { p.once('close', () => r()); p.once('error', () => r()) })
          onData = (chunk: Buffer) => {
            if (ac.signal.aborted) return
            total += chunk.length
            if (total > maxBytes) {
              req.pause()
              ac.abort(Object.assign(new Error('payload too large'), { status: 413 }))
              return
            }
            if (!p.stdin!.destroyed && !p.stdin!.write(chunk)) {
              req.pause()
              p.stdin!.once('drain', () => { if (!ac.signal.aborted) req.resume() })
            }
          }
          onEnd = () => {
            reqEnded = true
            if (!p.stdin!.destroyed) p.stdin!.end()
          }
          req.on('data', onData)
          req.on('end', onEnd)
          req.on('error', onReqError)
          req.on('aborted', onAborted)
          res.on('close', onResClose)
          if (req.readableEnded) onEnd()
        },
      })
      if (out.code !== 0 || out.signal !== null) {
        throw Object.assign(new Error(podmanFailureMessage(out)), { status: out.code === 40 ? 400 : 500 })
      }
      if (!reqEnded || !req.complete) {
        throw Object.assign(new Error('request aborted'), { status: 400 })
      }
      const rem = deadline - Date.now()
      if (rem <= 0) throw Object.assign(new Error('file write timed out'), { status: 504 })
      const commitScript = 'if [ -L "$1" ] || [ -d "$1" ]; then rm -f -- "$2"; echo "cannot write to symlink or directory" >&2; exit 40; fi; mv -f -- "$2" "$1" || { rc=$?; rm -f -- "$2"; exit "$rc"; }'
      const commitOut = await runPodman(['exec', this.container, 'sh', '-c', commitScript, 'sh', filePath, tmpPath], {
        stderrLimit: 4096,
        signal: ac.signal,
        timeoutMs: rem,
        timeoutErr: () => Object.assign(new Error('file write timed out'), { status: 504 }),
      })
      if (commitOut.code !== 0 || commitOut.signal !== null) {
        const msg = podmanFailureMessage(commitOut)
        const status = commitOut.code === 40 || msg.includes('cannot write to symlink or directory') ? 400 : 500
        throw Object.assign(new Error(msg), { status })
      }
      promoted = true
    } finally {
      if (onData) req.off('data', onData)
      if (onEnd) req.off('end', onEnd)
      req.off('error', onReqError)
      req.off('aborted', onAborted)
      res.off('close', onResClose)
      if (!promoted) {
        void childClosed.finally(() => {
          void podman(['exec', this.container, 'rm', '-f', '--', tmpPath], undefined, 5_000).catch(() => {})
        })
      }
    }
  }
}

type RunPodmanResult = { code: number | null; signal: NodeJS.Signals | null; stderr: string }

const podmanFailureMessage = ({ code, signal, stderr }: RunPodmanResult) =>
  stderr || (signal ? `podman killed by ${signal}` : `podman exited with code ${code}`)

function runPodman(
  args: string[],
  opts: {
    stdin?: 'pipe' | 'ignore'
    stdout?: 'pipe' | 'ignore'
    stderrLimit?: number
    signal?: AbortSignal
    timeoutMs?: number
    timeoutErr?: () => Error
    onSpawn?: (p: ChildProcess) => void
  } = {},
): Promise<RunPodmanResult> {
  return new Promise((resolve, reject) => {
    if (opts.signal?.aborted) {
      reject(opts.signal.reason ?? new Error('aborted'))
      return
    }
    let settled = false
    let timer: NodeJS.Timeout | undefined
    const p = spawn('podman', args, { stdio: [opts.stdin ?? 'ignore', opts.stdout ?? 'ignore', 'pipe'] })
    const kill = () => {
      try { p.stdin?.destroy() } catch {}
      try { p.kill('SIGKILL') } catch {}
    }
    const onAbort = () => {
      kill()
      done(() => reject(opts.signal!.reason ?? new Error('aborted')))
    }
    const done = (fn: () => void) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      opts.signal?.removeEventListener('abort', onAbort)
      fn()
    }
    opts.signal?.addEventListener('abort', onAbort, { once: true })
    if (opts.timeoutMs && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        kill()
        done(() => reject(opts.timeoutErr ? opts.timeoutErr() : new Error(`podman timed out after ${opts.timeoutMs}ms`)))
      }, opts.timeoutMs)
      timer.unref()
    }
    const errChunks: Buffer[] = []
    let errBytes = 0
    const errLimit = opts.stderrLimit ?? Infinity
    p.stdin?.on('error', () => {})
    p.stderr!.on('data', (c: Buffer) => {
      if (errBytes < errLimit) {
        errChunks.push(c)
        errBytes += c.length
      }
    })
    p.on('error', err => done(() => reject(err)))
    p.on('close', (code, signal) => done(() => resolve({ code, signal, stderr: Buffer.concat(errChunks).toString().trim() })))
    opts.onSpawn?.(p)
  })
}

export async function podman(args: string[], input?: Buffer, timeoutMs?: number): Promise<Buffer> {
  const out: Buffer[] = []
  const res = await runPodman(args, {
    stdin: input !== undefined ? 'pipe' : 'ignore',
    stdout: 'pipe',
    timeoutMs,
    onSpawn: p => {
      p.stdout!.on('data', (c: Buffer) => out.push(c))
      if (input !== undefined) p.stdin!.end(input)
    },
  })
  if (res.code !== 0 || res.signal !== null) throw new Error(podmanFailureMessage(res))
  return Buffer.concat(out)
}
