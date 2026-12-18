import crypto from 'node:crypto'
import fs from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'
import { page } from './page.ts'
import { guardedTarget } from './guard-evidence.ts'
import {
  isDataLikeKey,
  isSensitiveValue,
  sanitizeUrl,
  scrubDeep,
  scrubText,
  truncateUtf8HeadTail,
  type SecretVault,
} from './redact.ts'

const MAX_MSG_HEAD = 65_536
const MAX_CONTROL_LEN = 125
const MAX_FRAME_LEN = 256 * 1024 * 1024
const MAX_METHOD_NAMES = 256
const MAX_METHOD_NAME_BYTES = 64
const DEFAULT_MAX_ENTRIES = 4_000
const MAX_PAGE_BYTES = 4 * 1024 * 1024
const SAFE_CDP_METHOD_RE = /^[A-Za-z][A-Za-z0-9_]{0,31}\.[A-Za-z][A-Za-z0-9_]{0,47}$/

const EVAL_SCRIPT_METHODS = new Set([
  'Runtime.callFunctionOn',
  'Runtime.evaluate',
  'Page.addScriptToEvaluateOnNewDocument',
  'Runtime.compileScript',
  'Debugger.evaluateOnCallFrame',
  'Debugger.setScriptSource',
])

export type CdpEntry = {
  n: number
  t: string
  conn: number
  cdpSession?: string
  method: string
  live?: true
  url?: string
  files?: string[]
  bytes?: number
  sha256?: string
  innerMethod?: string
  depthLimited?: true
}

export type CdpTapSummary = {
  n: number
  rec: '_tap.summary'
  t: string
  methodCounts: Record<string, number>
  depthLimited: number
  droppedCdp: number
}

export type CdpLogRecord = CdpEntry | CdpTapSummary

export type ParsedWsMessage = {
  opcode: number
  head: Buffer
  totalBytes: number
  truncated: boolean
}

export class WsFrameParser {
  private failed = false
  private state: 'hdr2' | 'len16' | 'len64' | 'mask' | 'payload' = 'hdr2'
  private hdrBuf = Buffer.alloc(8)
  private hdrPos = 0
  private hdrNeed = 2

  private frameFin = false
  private frameOpcode = 0
  private frameIsControl = false
  private framePayloadRem = 0
  private maskKey = Buffer.alloc(4)
  private maskPos = 0

  private msgActive = false
  private msgOpcode = 0
  private msgHead = Buffer.alloc(0)
  private msgHeadLen = 0
  private msgTotalBytes = 0

  private maxHead: number
  private onMessage: (msg: ParsedWsMessage) => void
  private onError: (reason: string) => void
  onCloseFrame?: () => void
  onPong?: (payload: Buffer) => void
  private pong?: Buffer
  private serverFrames: boolean

  constructor(onMessage: (msg: ParsedWsMessage) => void, onError: (reason: string) => void, maxHead = MAX_MSG_HEAD, serverFrames = false) {
    this.serverFrames = serverFrames
    this.onMessage = onMessage
    this.onError = onError
    this.maxHead = maxHead
  }

  private resetMsg() {
    this.msgActive = false
    this.msgHead = Buffer.alloc(0)
    this.msgHeadLen = 0
    this.msgTotalBytes = 0
  }

  private fail(reason: string) {
    if (this.failed) return
    this.failed = true
    this.resetMsg()
    this.onError(reason)
  }

  close() {
    this.resetMsg()
  }

  get atBoundary() { return !this.failed && this.state === 'hdr2' && this.hdrPos === 0 }

  private haveLength(len: number) {
    this.framePayloadRem = len
    if (this.serverFrames) return this.startPayload()
    this.state = 'mask'
    this.hdrPos = 0
    this.hdrNeed = 4
  }

  private startPayload() {
    if (this.frameIsControl) {
      if (this.frameOpcode === 0xa && this.onPong && this.framePayloadRem) this.pong = Buffer.alloc(this.framePayloadRem)
      this.state = this.framePayloadRem === 0 ? 'hdr2' : 'payload'
      if (this.state === 'hdr2') { this.hdrPos = 0; this.hdrNeed = 2 }
      return
    }
    if (this.frameOpcode === 0x0) {
      if (!this.msgActive) return this.fail('unexpected continuation frame')
    } else {
      if (this.msgActive) return this.fail('new data frame while fragmented message open')
      this.msgActive = true
      this.msgOpcode = this.frameOpcode
      this.msgHead = Buffer.alloc(0)
      this.msgHeadLen = 0
      this.msgTotalBytes = 0
    }
    if (this.framePayloadRem === 0) this.finishFrame()
    else this.state = 'payload'
  }

  private finishFrame() {
    if (this.pong) {
      this.onPong?.(this.pong)
      this.pong = undefined
    }
    if (!this.frameIsControl && this.frameFin) {
      const msg: ParsedWsMessage = {
        opcode: this.msgOpcode,
        head: this.msgHead.subarray(0, this.msgHeadLen),
        totalBytes: this.msgTotalBytes,
        truncated: this.msgTotalBytes > this.maxHead,
      }
      try {
        this.onMessage(msg)
      } finally {
        this.resetMsg()
      }
    }
    this.state = 'hdr2'
    this.hdrPos = 0
    this.hdrNeed = 2
  }

  feed(chunk: Buffer): void {
    if (this.failed || !chunk.length) return
    let off = 0
    const len = chunk.length

    while (off < len && !this.failed) {
      if (this.state !== 'payload') {
        const take = Math.min(this.hdrNeed - this.hdrPos, len - off)
        chunk.copy(this.hdrBuf, this.hdrPos, off, off + take)
        this.hdrPos += take
        off += take
        if (this.hdrPos < this.hdrNeed) return

        if (this.state === 'hdr2') {
          const b0 = this.hdrBuf[0], b1 = this.hdrBuf[1]
          this.frameFin = (b0 & 0x80) !== 0
          const rsv = b0 & 0x70
          this.frameOpcode = b0 & 0x0f
          const masked = (b1 & 0x80) !== 0
          const len7 = b1 & 0x7f
          if (rsv !== 0) return this.fail(`non-zero RSV bits: 0x${rsv.toString(16)}`)
          if (masked === this.serverFrames) return this.fail(masked ? 'masked server frame' : 'unmasked client frame')
          if (this.frameOpcode === 0x8 && this.onCloseFrame) {
            this.failed = true
            this.onCloseFrame()
            return
          }
          this.frameIsControl = this.frameOpcode >= 0x8
          if (this.frameOpcode > 0xa || (this.frameOpcode >= 0x3 && this.frameOpcode <= 0x7)) return this.fail(`invalid opcode: ${this.frameOpcode}`)
          if (this.frameIsControl && !this.frameFin) return this.fail('fragmented control frame')
          if (len7 < 126) {
            if (this.frameIsControl && len7 > MAX_CONTROL_LEN) return this.fail(`control frame too large: ${len7}`)
            this.haveLength(len7)
          } else if (len7 === 126) {
            if (this.frameIsControl) return this.fail('control frame too large')
            this.state = 'len16'; this.hdrPos = 0; this.hdrNeed = 2
          } else {
            if (this.frameIsControl) return this.fail('control frame too large')
            this.state = 'len64'; this.hdrPos = 0; this.hdrNeed = 8
          }
        } else if (this.state === 'len16') {
          this.haveLength(this.hdrBuf.readUInt16BE(0))
        } else if (this.state === 'len64') {
          const big = this.hdrBuf.readBigUInt64BE(0)
          if ((this.hdrBuf[0] & 0x80) !== 0 || big > BigInt(MAX_FRAME_LEN)) return this.fail('64-bit frame length overflow')
          this.haveLength(Number(big))
        } else {
          this.hdrBuf.copy(this.maskKey, 0, 0, 4)
          this.maskPos = 0
          this.startPayload()
        }
      } else {
        const avail = Math.min(this.framePayloadRem, len - off)
        if (this.pong) {
          const start = this.pong.length - this.framePayloadRem
          for (let i = 0; i < avail; i++) this.pong[start + i] = chunk[off + i] ^ this.maskKey[(this.maskPos + i) & 3]
        } else if (!this.frameIsControl) {
          const headRoom = this.maxHead - this.msgHeadLen
          const unmaskLen = Math.min(avail, headRoom)
          if (unmaskLen > 0) {
            if (this.msgHeadLen + unmaskLen > this.msgHead.length) {
              const nextCap = Math.min(this.maxHead, Math.max(4096, this.msgHead.length * 2, this.msgHeadLen + unmaskLen))
              const next = Buffer.allocUnsafe(nextCap)
              if (this.msgHeadLen > 0) this.msgHead.copy(next, 0, 0, this.msgHeadLen)
              this.msgHead = next
            }
            for (let i = 0; i < unmaskLen; i++) {
              this.msgHead[this.msgHeadLen + i] = chunk[off + i] ^ this.maskKey[(this.maskPos + i) & 3]
            }
            this.msgHeadLen += unmaskLen
          }
          this.msgTotalBytes += avail
        }
        off += avail
        this.framePayloadRem -= avail
        this.maskPos = (this.maskPos + avail) & 3
        if (this.framePayloadRem === 0) this.finishFrame()
      }
    }
  }
}

const sha256Hex = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex')

function loadKnownCdpMethods(): ReadonlySet<string> {
  const methods = new Set<string>(EVAL_SCRIPT_METHODS)
  try {
    const req = createRequire(import.meta.url)
    const dtsPath = path.join(path.dirname(req.resolve('playwright-core/package.json')), 'types', 'protocol.d.ts')
    const src = fs.readFileSync(dtsPath, 'utf8')
    for (const m of src.matchAll(/^\s+"([A-Za-z][A-Za-z0-9_]*\.[A-Za-z][A-Za-z0-9_]*)":/gm)) {
      methods.add(m[1])
    }
  } catch {}
  return methods
}
const KNOWN_CDP_METHODS = loadKnownCdpMethods()

const SAFE_NON_HTTP_SCHEMES = new Set([
  'about:', 'data:', 'blob:', 'javascript:', 'file:', 'chrome:', 'chrome-extension:',
  'devtools:', 'mailto:', 'tel:', 'view-source:',
])

function sanitizeCdpMethod(raw: string): string {
  if (KNOWN_CDP_METHODS.has(raw)) return raw
  if (Buffer.byteLength(raw, 'utf8') > MAX_METHOD_NAME_BYTES || !SAFE_CDP_METHOD_RE.test(raw)) return '_unknown'
  if (isSensitiveValue(raw) || raw.split('.').some(part => isDataLikeKey(part))) return '_unknown'
  return scrubText(raw).text === raw ? raw : '_unknown'
}

function scrubCdpSessionId(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || !raw) return undefined
  if (/^[A-Fa-f0-9_-]{1,40}$/.test(raw) && !isSensitiveValue(raw)) return raw
  return `sid:${sha256Hex(raw).slice(0, 16)}`
}

export function sanitizeNavUrl(rawUrl: unknown, vault?: SecretVault, guarded = false): string {
  if (typeof rawUrl !== 'string' || !rawUrl) return ''
  const stripped = rawUrl.trim().replace(/[\u0000-\u001f]+/g, '')
  const parsed = URL.parse(stripped)
  if (!parsed) return '[REDACTED]'
  if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
    if (guarded) return guardedTarget(parsed, vault)?.url ?? '[REDACTED]'
    const rawHost = stripped.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0] ?? ''
    if (vault && (vault.scrub(parsed.host).count > 0 || (rawHost && vault.scrub(rawHost).count > 0))) {
      return `${parsed.protocol}//[REDACTED]`
    }
    return sanitizeUrl(parsed).url
  }
  if (/^about:(?:blank|srcdoc)$/i.test(stripped)) {
    return vault && vault.scrub(stripped).count > 0 ? '[REDACTED]' : stripped.toLowerCase()
  }
  if (SAFE_NON_HTTP_SCHEMES.has(parsed.protocol)) {
    const rawScheme = stripped.slice(0, parsed.protocol.length)
    if (vault && (vault.scrub(parsed.protocol).count > 0 || vault.scrub(rawScheme).count > 0)) {
      return '[REDACTED]'
    }
    return `${parsed.protocol}[REDACTED]`
  }
  return '_custom:[REDACTED]'
}

export type CdpTapOptions = {
  vault?: SecretVault
  isLive: () => boolean
  maxEntries?: number
  record?: boolean
  onFileUpload?: () => void
  guarded?: boolean
}

export class CdpSessionTap {
  entries: CdpLogRecord[] = []
  private cursor = 0
  private connSeq = 0
  private methodCounts = new Map<string, number>()
  private depthLimited = 0
  private droppedCdp = 0
  private sealed = false
  private opts: CdpTapOptions
  private maxEntries: number
  private record: boolean

  constructor(opts: CdpTapOptions) {
    this.opts = opts
    this.maxEntries = opts.maxEntries ?? DEFAULT_MAX_ENTRIES
    this.record = opts.record !== false
  }

  get currentCursor(): number {
    return this.cursor
  }

  get dropped(): number {
    return this.droppedCdp
  }

  private countMethod(rawMethod: string, safeMethod = sanitizeCdpMethod(rawMethod)) {
    const key = safeMethod !== '_unknown' && (this.methodCounts.has(safeMethod) || this.methodCounts.size < MAX_METHOD_NAMES)
      ? safeMethod
      : '_unknown_other'
    this.methodCounts.set(key, (this.methodCounts.get(key) ?? 0) + 1)
  }

  private appendRecord(rec: Omit<CdpEntry, 'n'>): CdpEntry | null {
    if (this.sealed || !this.record) return null
    if (this.entries.length >= this.maxEntries) {
      this.droppedCdp++
      return null
    }
    const entry = scrubDeep({ n: ++this.cursor, ...rec }, this.opts.vault, { skipTopLevelKeys: true })
    this.entries.push(entry)
    return entry
  }

  private handleCommand(
    conn: number,
    rawText: string,
    cdpSessionFallback: string | undefined,
    depth: number,
    forceLive = false,
    onParsed?: (method: string, params: Record<string, unknown>) => void,
  ) {
    if (this.sealed) return
    const live = forceLive || this.opts.isLive()
    let parsed: any
    try {
      parsed = JSON.parse(rawText)
    } catch {
      if (!this.record) return
      this.methodCounts.set('_unparsed', (this.methodCounts.get('_unparsed') ?? 0) + 1)
      this.appendRecord({
        t: new Date().toISOString(),
        conn,
        ...(cdpSessionFallback && { cdpSession: scrubCdpSessionId(cdpSessionFallback) }),
        method: '_tap.unparsed',
        bytes: Buffer.byteLength(rawText, 'utf8'),
        ...(live && { live: true as const }),
      })
      return
    }
    if (!parsed || typeof parsed !== 'object' || typeof parsed.method !== 'string') {
      if (this.record) this.methodCounts.set('_unparsed', (this.methodCounts.get('_unparsed') ?? 0) + 1)
      return
    }

    const rawMethod: string = parsed.method
    const cdpSession = scrubCdpSessionId(typeof parsed.sessionId === 'string' ? parsed.sessionId : cdpSessionFallback)
    const params: Record<string, unknown> = parsed.params && typeof parsed.params === 'object' ? parsed.params : {}
    onParsed?.(rawMethod, params)

    if (!this.record) {
      if (rawMethod === 'Target.sendMessageToTarget' && typeof params.message === 'string' && depth < 2) {
        const innerSession = typeof params.sessionId === 'string' ? params.sessionId : cdpSession
        this.handleCommand(conn, params.message, innerSession, depth + 1, forceLive, onParsed)
      } else if (rawMethod === 'DOM.setFileInputFiles') {
        this.opts.onFileUpload?.()
      }
      return
    }

    const privateLive = live && this.opts.guarded
    const safeMethod = privateLive && !KNOWN_CDP_METHODS.has(rawMethod) ? '_unknown' : sanitizeCdpMethod(rawMethod)
    this.countMethod(rawMethod, safeMethod)

    // Routine high-frequency screencast acknowledgements and pointer movements are counted in methodCounts
    // without consuming detailed audit slots reserved for navigations, uploads, scripts, and discrete actions.
    if (
      rawMethod === 'Page.screencastFrameAck' ||
      (rawMethod === 'Input.dispatchMouseEvent' && params.type === 'mouseMoved')
    ) {
      return
    }

    // A manual browser won't be handed back. Record the command kind, never
    // the person's navigation, file names, session IDs or script fingerprints.
    if (privateLive) {
      this.appendRecord({ t: new Date().toISOString(), conn, method: safeMethod, live: true })
      return
    }

    if (rawMethod === 'Target.sendMessageToTarget' && typeof params.message === 'string') {
      if (depth >= 2) {
        this.depthLimited++
        this.appendRecord({
          t: new Date().toISOString(),
          conn,
          ...(cdpSession && { cdpSession }),
          method: safeMethod,
          depthLimited: true,
          ...(live && { live: true as const }),
        })
        return
      }
      const innerSession = typeof params.sessionId === 'string' ? params.sessionId : cdpSession
      this.handleCommand(conn, params.message, innerSession, depth + 1, forceLive, onParsed)
      return
    }

    const rec: Omit<CdpEntry, 'n'> = {
      t: new Date().toISOString(),
      conn,
      ...(cdpSession && { cdpSession }),
      method: safeMethod,
      ...(live && { live: true as const }),
    }

    if (rawMethod === 'Page.navigate' || rawMethod === 'Target.createTarget') {
      rec.url = sanitizeNavUrl(params.url, this.opts.vault, this.opts.guarded)
    } else if (rawMethod === 'DOM.setFileInputFiles') {
      rec.files = Array.isArray(params.files)
        ? params.files.filter((f): f is string => typeof f === 'string').slice(0, 32).map(f => truncateUtf8HeadTail(scrubText(f).text, 256))
        : []
      this.opts.onFileUpload?.()
    } else if (EVAL_SCRIPT_METHODS.has(rawMethod)) {
      const code = typeof params.functionDeclaration === 'string'
        ? params.functionDeclaration
        : typeof params.expression === 'string'
          ? params.expression
          : typeof params.source === 'string'
            ? params.source
            : typeof params.scriptSource === 'string'
              ? params.scriptSource
              : ''
      rec.bytes = Buffer.byteLength(code, 'utf8')
      rec.sha256 = sha256Hex(code)
    }

    this.appendRecord(rec)
  }

  attachConnection(connOpts?: { live?: boolean; driveVault?: boolean; onCloseFrame?: () => void; onPong?: (payload: Buffer) => void; onError?: (reason: string) => void }): { feed: (chunk: Buffer) => void; close: () => void } {
    const conn = ++this.connSeq
    const forceLive = connOpts?.live === true
    const driveBuf = connOpts?.driveVault && this.opts.vault ? this.opts.vault.createDriveBuffer() : undefined
    let connFailed = false
    const failConn = (reason: string) => {
      if (connFailed) return
      connFailed = true
      driveBuf?.clear()
      connOpts?.onError?.(reason)
    }

    const parser = new WsFrameParser(
      msg => {
        if (this.sealed || connFailed) return
        if (msg.truncated) {
          if (!this.record) return
          if (this.opts.guarded && (forceLive || this.opts.isLive())) {
            this.appendRecord({ t: new Date().toISOString(), conn, method: '_tap.oversized', live: true })
            return
          }
          const headText = msg.head.toString('utf8')
          const rawInner = /"method"\s*:\s*"([^"]{1,64})"/.exec(headText)?.[1]
          let innerMethod: string | undefined
          if (rawInner) {
            const safeInner = sanitizeCdpMethod(rawInner)
            this.countMethod(rawInner, safeInner)
            if (safeInner !== '_unknown') innerMethod = safeInner
          }
          const sid = scrubCdpSessionId(/"sessionId"\s*:\s*"([^"]{1,128})"/.exec(headText)?.[1])
          const live = forceLive || this.opts.isLive()
          this.appendRecord({
            t: new Date().toISOString(),
            conn,
            ...(sid && { cdpSession: sid }),
            method: '_tap.oversized',
            ...(innerMethod && { innerMethod }),
            bytes: msg.totalBytes,
            ...(live && { live: true as const }),
          })
          return
        }
        const text = msg.head.toString('utf8')
        this.handleCommand(
          conn,
          text,
          undefined,
          0,
          forceLive,
          driveBuf ? (m, p) => driveBuf.onEvent(m, p) : undefined,
        )
      },
      reason => failConn(reason),
    )
    parser.onCloseFrame = connOpts?.onCloseFrame
    parser.onPong = connOpts?.onPong

    return {
      feed: (chunk: Buffer) => {
        if (connFailed || this.sealed) return
        try {
          parser.feed(chunk)
        } catch (e: any) {
          failConn(e?.message ?? 'tap exception')
        }
      },
      close: () => {
        parser.close()
        driveBuf?.flush()
      },
    }
  }

  seal(): { cdpCursor: number; droppedCdp: number } {
    if (this.sealed) return { cdpCursor: this.cursor, droppedCdp: this.droppedCdp }
    this.sealed = true
    if (!this.record) return { cdpCursor: 0, droppedCdp: 0 }
    const summary: CdpTapSummary = {
      n: ++this.cursor,
      rec: '_tap.summary',
      t: new Date().toISOString(),
      methodCounts: Object.fromEntries(this.methodCounts),
      depthLimited: this.depthLimited,
      droppedCdp: this.droppedCdp,
    }
    this.entries.push(scrubDeep(summary, this.opts.vault, { skipTopLevelKeys: true }))
    return { cdpCursor: this.cursor, droppedCdp: this.droppedCdp }
  }

  getPage(after: number, limit = 500) {
    if (!this.record) return { oldestCursor: 0, nextCursor: 0, hasMore: false, dropped: 0, entries: [] as CdpLogRecord[] }
    return page(this.entries, e => e.n, this.cursor, after, Math.min(500, Math.max(1, limit)), MAX_PAGE_BYTES, this.droppedCdp)
  }

  clear(): void {
    this.entries = []
  }
}
