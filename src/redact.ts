import type http from 'node:http'
import { isTokenShaped, safeDecodeURIComponent } from './shared/redact.ts'

export {
  REDACT_V,
  REDACTED,
  REDACTED_SEG,
  SECRET_PATTERNS,
  SINGLE_SECRET_PATTERNS,
  isDataLikeKey,
  isSensitiveKey,
  isSensitiveValue,
  isTokenShaped,
  pairs,
  parseJsonSafe,
  safeDecodeURIComponent,
  sanitizePath,
  sanitizeQueryString,
  sanitizeUrl,
  scanJsonDuplicateKeys,
  scrubText,
  shannonEntropy,
  tokenizeKey,
  truncateUtf8HeadTail,
  type FormPair,
} from './shared/redact.ts'

const TRUSTED_HEADER_BUDGET = 16_384
const TRUSTED_DRIVE_BUDGET = 16_384
const LRU_MAX_ENTRIES = 512
const LRU_MAX_BYTES = 65_536
const LRU_BUCKET_MAX = 8
const LRU_BUCKET_MAX_BYTES = 2_048
const MAX_LRU_TOKEN_BYTES = 8_192
const MIN_TRUSTED_LEN = 6
// V8 Irregexp throws SyntaxError("Regular expression too large") when a single literal atom
// reaches ~32,767 code units or a compiled alternation overflows bytecode limits. Keep chunks
// well below those limits and fall back to exact literal matching for oversized variants.
const MAX_REGEX_ATOM_CHARS = 8_192
const MAX_REGEX_CHUNK_CHARS = 32_768

type CompiledPool = {
  matchers: RegExp[]
  literalFallbacks: string[]
}

type LruBucket = {
  tokens: Set<string>
  bytes: number
  dirty: boolean
  matchers: RegExp[]
  literalFallbacks: string[]
}

const COOKIE_ATTRS = new Set(['path', 'domain', 'expires', 'max-age', 'samesite'])

function unwrapQuotedCookie(val: string): string | undefined {
  return val.length >= 2 && val.startsWith('"') && val.endsWith('"') ? val.slice(1, -1) : undefined
}

function forEachCookieValue(cookie: string, add: (val: string) => void, skipAttrs = false, strictDecode = false): void {
  const ingest = (v: string) => {
    if (!v) return
    add(v)
    if (strictDecode) {
      try {
        const dec = decodeURIComponent(v)
        if (dec !== v) add(dec)
      } catch {}
    } else {
      const dec = safeDecodeURIComponent(v)
      if (dec !== v) add(dec)
    }
  }
  for (const part of cookie.split(';')) {
    const eq = part.indexOf('=')
    if (eq < 0) continue
    if (skipAttrs && COOKIE_ATTRS.has(part.slice(0, eq).trim().toLowerCase())) continue
    const raw = part.slice(eq + 1).trim()
    if (!raw) continue
    ingest(raw)
    const unquoted = unwrapQuotedCookie(raw)
    if (unquoted) ingest(unquoted)
  }
}

function forEachAuthValue(auth: string, add: (val: string) => void): void {
  const trimmed = auth.trim()
  if (!trimmed) return
  add(trimmed)
  const stripped = trimmed.replace(/^(?:Bearer|Basic|Token)\s+/i, '').trim()
  if (stripped && stripped !== trimmed) add(stripped)
}

class BoundedTrustedPool {
  readonly values = new Set<string>()
  private bytes = 0
  private readonly budget: number
  constructor(budget: number) { this.budget = budget }
  add(value: string): 'added' | 'present' | 'rejected' {
    if (typeof value !== 'string' || value.length < MIN_TRUSTED_LEN) return 'rejected'
    if (this.values.has(value)) return 'present'
    const bytes = Buffer.byteLength(value)
    if (this.bytes + bytes > this.budget) return 'rejected'
    this.values.add(value)
    this.bytes += bytes
    return 'added'
  }
  clear() { this.values.clear(); this.bytes = 0 }
}

const AUTH_HOST_RE = /^(?:login|signin|sso|auth|idp|sts|adfs|oauth|accounts)\.|(?:^|\.)(?:okta|oktapreview|auth0|onelogin|pingidentity|duosecurity|login\.microsoftonline|login\.live)\.com$/i
const AUTH_PATH_RE = /(?:^|\/)(?:login|log-in|signin|sign-in|sign_in|logout|auth|authenticate|authentication|oauth|oauth2|oidc|saml|saml2|sso|adfs|token|tokenrequest|authorize|callback|mfa|2fa|otp|totp|webauthn|passkey|password|passwd|reset-password|forgot-password|change-password|j_security_check|kmsi)(?:\.(?:do|jsp|html?|xhtml|aspx?|php|cfm|action|cgi|pl))?(?:\/|$)/i
const VAULT_SENTINEL = '[REDACTED:vault]'

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// Per-connection human /view/drive input buffer so concurrent drivers never interleave keystrokes.
export class DriveInputBuffer {
  private buf = ''
  private vault: SecretVault

  constructor(vault: SecretVault) {
    this.vault = vault
  }

  onEvent(method: string, params?: Record<string, unknown>): void {
    if (method === 'Input.insertText') {
      const text = params?.text
      if (typeof text === 'string' && text.length) {
        if (this.buf.length + text.length <= 4096) this.buf += text
      }
      return
    }
    if (method === 'Input.dispatchMouseEvent') {
      if (params?.type === 'mousePressed') this.flush()
      return
    }
    if (method === 'Input.dispatchKeyEvent') {
      const type = params?.type
      const key = typeof params?.key === 'string' ? params.key : ''
      const text = typeof params?.text === 'string' ? params.text : ''
      const modifiers = typeof params?.modifiers === 'number' ? params.modifiers : 0
      if (type === 'keyUp') return
      if (key === 'Backspace') {
        if (this.buf.length) this.buf = this.buf.slice(0, -1)
        return
      }
      if (key === 'Enter' || key === 'Tab' || text === '\r' || text === '\n' || text === '\t') {
        this.flush()
        return
      }
      if (key === 'ArrowLeft' || key === 'ArrowRight' || key === 'ArrowUp' || key === 'ArrowDown' || key === 'Home' || key === 'End' || key === 'Delete') {
        this.buf = ''
        return
      }
      if ((type === 'keyDown' || type === 'char') && text.length > 0 && (modifiers & 6) === 0) {
        if (this.buf.length + text.length <= 4096) this.buf += text
      }
    }
  }

  flush(): void {
    const val = this.buf
    this.buf = ''
    if (val.length >= MIN_TRUSTED_LEN) this.vault.addTrustedDrive(val)
  }

  clear(): void {
    this.buf = ''
  }
}

export class SecretVault {
  private trustedHeaders = new BoundedTrustedPool(TRUSTED_HEADER_BUDGET)
  private trustedDrive = new BoundedTrustedPool(TRUSTED_DRIVE_BUDGET)
  private trustedDirty = false
  private trustedMatchers: RegExp[] = []
  private trustedLiteralFallbacks: string[] = []
  private lru = new Map<string, { bytes: number; bucket: LruBucket }>()
  private lruBuckets: LruBucket[] = []
  private lruBytes = 0
  private flatDirty = false
  private matchers: RegExp[] = []
  private literalFallbacks: string[] = []

  get empty(): boolean {
    return this.trustedHeaders.values.size === 0 && this.trustedDrive.values.size === 0 && this.lru.size === 0
  }

  private removeFromLru(value: string): void {
    const entry = this.lru.get(value)
    if (!entry) return
    const { bytes, bucket } = entry
    this.lru.delete(value)
    this.lruBytes -= bytes
    bucket.tokens.delete(value)
    bucket.bytes -= bytes
    if (bucket.tokens.size === 0) {
      const idx = this.lruBuckets.indexOf(bucket)
      if (idx >= 0) this.lruBuckets.splice(idx, 1)
    } else {
      bucket.dirty = true
    }
    this.flatDirty = true
  }

  private insertIntoLru(value: string, bytes: number): void {
    const fits = (b: LruBucket) =>
      b.tokens.size < LRU_BUCKET_MAX && (b.tokens.size === 0 || b.bytes + bytes <= LRU_BUCKET_MAX_BYTES)
    let bucket = this.lruBuckets[this.lruBuckets.length - 1]
    if (!bucket || !fits(bucket)) {
      bucket = this.lruBuckets.find(fits) ?? (() => {
        const b: LruBucket = { tokens: new Set(), bytes: 0, dirty: true, matchers: [], literalFallbacks: [] }
        this.lruBuckets.push(b)
        return b
      })()
    }
    bucket.tokens.add(value)
    bucket.bytes += bytes
    bucket.dirty = true
    this.lru.set(value, { bytes, bucket })
    this.lruBytes += bytes
    this.flatDirty = true
  }

  private addToTrusted(pool: BoundedTrustedPool, value: string): boolean {
    const status = pool.add(value)
    if (status === 'rejected') return false
    if (status === 'added') {
      if (this.lru.has(value)) this.removeFromLru(value)
      this.trustedDirty = true
      this.flatDirty = true
    }
    return true
  }

  addTrustedHeader(value: string): boolean {
    return this.addToTrusted(this.trustedHeaders, value)
  }

  addTrustedDrive(value: string): boolean {
    return this.addToTrusted(this.trustedDrive, value)
  }

  addToken(value: string, credential = false): boolean {
    if (credential ? value.length < MIN_TRUSTED_LEN : !isTokenShaped(value)) return false
    if (this.trustedHeaders.values.has(value) || this.trustedDrive.values.has(value)) return true
    const bytes = Buffer.byteLength(value)
    if (bytes > MAX_LRU_TOKEN_BYTES || bytes > LRU_MAX_BYTES) return false
    const existing = this.lru.get(value)
    if (existing) {
      this.lru.delete(value)
      this.lru.set(value, existing)
      return true
    }
    while (this.lru.size >= LRU_MAX_ENTRIES || this.lruBytes + bytes > LRU_MAX_BYTES) {
      const oldest = this.lru.keys().next().value
      if (oldest === undefined) break
      this.removeFromLru(oldest)
    }
    this.insertIntoLru(value, bytes)
    return true
  }

  ingestStorageState(state: unknown): void {
    if (!state || typeof state !== 'object') return
    const st = state as { cookies?: Array<{ value?: unknown }>; origins?: Array<{ localStorage?: Array<{ value?: unknown }> }> }
    if (Array.isArray(st.cookies)) {
      for (const c of st.cookies) {
        if (typeof c?.value === 'string') {
          this.addToken(c.value)
          const dec = safeDecodeURIComponent(c.value)
          if (dec !== c.value) this.addToken(dec)
        }
      }
    }
    if (Array.isArray(st.origins)) {
      for (const o of st.origins) {
        if (!Array.isArray(o?.localStorage)) continue
        for (const item of o.localStorage) {
          if (typeof item?.value !== 'string') continue
          const trimmed = item.value.trim()
          let parsedContainer = false
          if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
            try {
              const parsed = JSON.parse(trimmed)
              if (parsed && typeof parsed === 'object') {
                parsedContainer = true
                let seen = 0
                const walk = (v: unknown, depth: number) => {
                  if (depth > 4 || seen >= 64) return
                  if (typeof v === 'string') {
                    seen++
                    this.addToken(v)
                  } else if (Array.isArray(v)) {
                    for (const el of v) walk(el, depth + 1)
                  } else if (v && typeof v === 'object') {
                    for (const val of Object.values(v)) walk(val, depth + 1)
                  }
                }
                walk(parsed, 0)
              }
            } catch {}
          }
          if (!parsedContainer) this.addToken(item.value)
        }
      }
    }
  }

  ingestTrustedHeaders(headers?: Record<string, string>, viaToken?: string): void {
    if (headers) {
      for (const [name, val] of Object.entries(headers)) {
        if (typeof val !== 'string') continue
        this.addTrustedHeader(val)
        const lower = name.toLowerCase()
        if (lower === 'authorization') forEachAuthValue(val, v => this.addTrustedHeader(v))
        else if (lower === 'cookie') forEachCookieValue(val, v => this.addTrustedHeader(v), true, true)
      }
    }
    if (viaToken) this.addTrustedHeader(viaToken)
  }

  ingestRequestHeaders(headers: http.IncomingHttpHeaders, guarded = false): void {
    // The guard may send evidence off-box immediately. Protect echoes of
    // lower-entropy credentials too, still only in the bounded, untrusted LRU.
    const add = (value: string) => this.addToken(value, guarded)
    if (typeof headers.cookie === 'string') forEachCookieValue(headers.cookie, add)
    if (typeof headers.authorization === 'string') forEachAuthValue(headers.authorization, add)
    for (const h of ['x-csrf-token', 'x-xsrf-token', 'x-requestdigest'] as const) {
      const v = headers[h]
      if (typeof v === 'string' && v.trim()) add(v.trim())
    }
  }

  ingestSetCookie(setCookie: string | string[] | undefined): void {
    if (!setCookie) return
    const list = Array.isArray(setCookie) ? setCookie : [setCookie]
    for (const header of list) {
      if (typeof header !== 'string') continue
      const first = header.split(';')[0]
      const eq = first.indexOf('=')
      if (eq < 0) continue
      const val = first.slice(eq + 1).trim()
      if (!val) continue
      this.addToken(val)
      const dec = safeDecodeURIComponent(val)
      if (dec !== val) this.addToken(dec)
      const unquoted = unwrapQuotedCookie(val)
      if (unquoted) {
        this.addToken(unquoted)
        const decUnq = safeDecodeURIComponent(unquoted)
        if (decUnq !== unquoted) this.addToken(decUnq)
      }
    }
  }

  createDriveBuffer(): DriveInputBuffer {
    return new DriveInputBuffer(this)
  }

  private compileChunk(items: Array<{ raw: string; esc: string }>, out: CompiledPool): void {
    if (!items.length) return
    try {
      const re = new RegExp(items.map(i => i.esc).join('|'), 'g')
      // Force V8 Irregexp compilation for both Latin-1 and UTF-16 subjects eagerly.
      re.test('')
      re.lastIndex = 0
      re.test('\u2603')
      re.lastIndex = 0
      out.matchers.push(re)
    } catch {
      if (items.length === 1) {
        out.literalFallbacks.push(items[0].raw)
        return
      }
      const mid = items.length >> 1
      this.compileChunk(items.slice(0, mid), out)
      this.compileChunk(items.slice(mid), out)
    }
  }

  private compileSecrets(secrets: Iterable<string>): CompiledPool {
    const out: CompiledPool = { matchers: [], literalFallbacks: [] }
    const variants = new Set<string>()
    for (const secret of secrets) {
      variants.add(secret)
      const lower = secret.length >= 8 ? secret.toLowerCase() : secret
      if (lower !== secret) variants.add(lower)
      try {
        const enc = encodeURIComponent(secret)
        if (enc !== secret) variants.add(enc)
        const strictEnc = enc.replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase())
        if (strictEnc !== enc) variants.add(strictEnc)
        const formEnc = strictEnc.replace(/%20/g, '+')
        if (formEnc !== strictEnc) variants.add(formEnc)
      } catch {}
      const jsonEsc = JSON.stringify(secret).slice(1, -1)
      if (jsonEsc !== secret) variants.add(jsonEsc)
      if (/[&<>"']/.test(secret)) {
        const xmlEsc = secret
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&apos;')
        if (xmlEsc !== secret) variants.add(xmlEsc)
        if (secret.includes("'")) variants.add(xmlEsc.replace(/&apos;/g, '&#39;'))
      }
    }
    if (!variants.size) return out

    const sorted = [...variants].sort((a, b) => b.length - a.length)
    let chunk: Array<{ raw: string; esc: string }> = []
    let chunkChars = 0
    for (const raw of sorted) {
      if (!raw) continue
      if (raw.length > MAX_REGEX_ATOM_CHARS) {
        out.literalFallbacks.push(raw)
        continue
      }
      const esc = escapeRe(raw)
      if (esc.length > MAX_REGEX_ATOM_CHARS) {
        out.literalFallbacks.push(raw)
        continue
      }
      const added = chunk.length ? esc.length + 1 : esc.length
      if (chunk.length && chunkChars + added > MAX_REGEX_CHUNK_CHARS) {
        this.compileChunk(chunk, out)
        chunk = []
        chunkChars = 0
      }
      chunk.push({ raw, esc })
      chunkChars += chunk.length === 1 ? esc.length : esc.length + 1
    }
    if (chunk.length) this.compileChunk(chunk, out)
    return out
  }

  private compile(): void {
    if (!this.flatDirty) return
    this.flatDirty = false
    if (this.trustedDirty) {
      this.trustedDirty = false
      const pool = this.compileSecrets([...this.trustedHeaders.values, ...this.trustedDrive.values])
      this.trustedMatchers = pool.matchers
      this.trustedLiteralFallbacks = pool.literalFallbacks
    }
    const matchers: RegExp[] = [...this.trustedMatchers]
    const literalFallbacks: string[] = [...this.trustedLiteralFallbacks]
    for (const bucket of this.lruBuckets) {
      if (bucket.dirty) {
        bucket.dirty = false
        const pool = this.compileSecrets(bucket.tokens)
        bucket.matchers = pool.matchers
        bucket.literalFallbacks = pool.literalFallbacks
      }
      for (const re of bucket.matchers) matchers.push(re)
      for (const lit of bucket.literalFallbacks) literalFallbacks.push(lit)
    }
    this.matchers = matchers
    this.literalFallbacks = literalFallbacks
  }

  scrub(input: string): { text: string; count: number } {
    if (!input || this.empty) return { text: input, count: 0 }
    this.compile()
    if (!this.matchers.length && !this.literalFallbacks.length) return { text: input, count: 0 }
    if (input.includes(VAULT_SENTINEL)) {
      const parts = input.split(VAULT_SENTINEL)
      let count = 0
      for (let i = 0; i < parts.length; i++) {
        if (!parts[i]) continue
        const r = this.scrubChunk(parts[i])
        parts[i] = r.text
        count += r.count
      }
      return { text: parts.join(VAULT_SENTINEL), count }
    }
    return this.scrubChunk(input)
  }

  private scrubChunk(input: string): { text: string; count: number } {
    if (this.matchers.length === 1 && !this.literalFallbacks.length) {
      const re = this.matchers[0]
      re.lastIndex = 0
      let count = 0
      const text = input.replace(re, () => {
        count++
        return VAULT_SENTINEL
      })
      return { text, count }
    }
    const spans: Array<[number, number]> = []
    for (const re of this.matchers) {
      re.lastIndex = 0
      let m: RegExpExecArray | null
      while ((m = re.exec(input)) !== null) {
        if (!m[0].length) {
          re.lastIndex++
          continue
        }
        spans.push([m.index, m.index + m[0].length])
      }
    }
    for (const lit of this.literalFallbacks) {
      if (!lit || lit.length > input.length) continue
      let pos = 0
      while ((pos = input.indexOf(lit, pos)) !== -1) {
        spans.push([pos, pos + lit.length])
        pos += lit.length
      }
    }
    if (!spans.length) return { text: input, count: 0 }
    spans.sort((a, b) => a[0] - b[0] || b[1] - a[1])
    let out = ''
    let cursor = 0
    let count = 0
    let curStart = spans[0][0]
    let curEnd = spans[0][1]
    for (let i = 1; i < spans.length; i++) {
      const [s, e] = spans[i]
      if (s < curEnd) {
        if (e > curEnd) curEnd = e
      } else {
        out += input.slice(cursor, curStart) + VAULT_SENTINEL
        count++
        cursor = curEnd
        curStart = s
        curEnd = e
      }
    }
    out += input.slice(cursor, curStart) + VAULT_SENTINEL + input.slice(curEnd)
    count++
    return { text: out, count }
  }

  clear(): void {
    this.trustedHeaders.clear()
    this.trustedDrive.clear()
    this.trustedDirty = false
    this.trustedMatchers = []
    this.trustedLiteralFallbacks = []
    this.lru.clear()
    this.lruBuckets = []
    this.lruBytes = 0
    this.flatDirty = false
    this.matchers = []
    this.literalFallbacks = []
  }
}

export function scrubDeep<T>(value: T, vault?: SecretVault, opts?: { skipTopLevelKeys?: boolean }): T {
  if (!vault || vault.empty || value == null) return value
  const skipTopLevelKeys = opts?.skipTopLevelKeys === true
  const walk = (v: unknown, depth: number): unknown => {
    if (depth > 16 || v == null) return v
    if (typeof v === 'string') return vault.scrub(v).text
    if (Array.isArray(v)) return v.map(el => walk(el, depth + 1))
    if (typeof v === 'object') {
      const out: Record<string, unknown> = {}
      const keepKeys = skipTopLevelKeys && depth === 0
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        const key = keepKeys ? k : (vault.scrub(k).count > 0 ? '[REDACTED:vault]' : k)
        out[key] = walk(child, depth + 1)
      }
      return out
    }
    return v
  }
  return walk(value, 0) as T
}

export function normalizePathForAuth(rawPath: string): string {
  // Split on '/' before percent-decoding so %2F inside a matrix parameter stays in-segment.
  const parts: string[] = []
  for (const raw of rawPath.split('/')) {
    if (!raw) continue
    const preStrip = raw.split(';')[0]
    const decoded = safeDecodeURIComponent(preStrip)
    for (const sub of decoded.split('/')) {
      if (!sub || sub === '.') continue
      if (sub === '..') {
        parts.pop()
        continue
      }
      const base = sub.split(';')[0]
      if (base) parts.push(base)
    }
  }
  return '/' + parts.join('/')
}

export function isAuthUrl(raw: string | URL): boolean {
  const u = typeof raw === 'string' ? URL.parse(raw) : raw
  if (!u) return false
  const canonicalHost = u.hostname.replace(/\.+$/, '')
  if (AUTH_HOST_RE.test(canonicalHost)) return true
  const norm = normalizePathForAuth(u.pathname)
  return AUTH_PATH_RE.test(norm)
}
