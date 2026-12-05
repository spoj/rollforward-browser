import {
  buildBodyShape,
  buildFormBodyShape,
  isCredentialBearingKey,
  isDataLikeKey,
  isSensitiveContainerKey,
  isSensitiveKey,
  isSensitiveValue,
  pairs,
  parseJsonSafe,
  redactAuditTarget,
  sanitizeUrl,
  scanJsonDuplicateKeys,
  scrubFreeTextSecrets,
  scrubText,
  truncateUtf8HeadTail,
  REDACTED,
  REDACT_V,
} from './redact.ts'

export { sanitizeUrl, REDACT_V }

export const DESC_V = 1
export const EXTRACTOR_V = 1
export const MAX_PREFIX_BYTES = 65_536

export const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const OVERRIDE_HEADERS = ['x-http-method', 'x-http-method-override', 'x-method-override'] as const
const VALID_VERB_RE = /^[A-Z]{3,16}$/

export type SemanticAction = {
  family: 'rest' | 'api' | 'upgrade'
  op: string
  resource?: string
  details?: Record<string, unknown>
  coverage: 'complete' | 'partial' | 'unknown'
}

export type Completeness = {
  transport: 'complete' | 'truncated' | 'not-read'
  decode: 'complete' | 'truncated' | 'error' | 'none'
  extract: 'complete' | 'partial' | 'opaque' | 'none'
  reasons?: string[]
}

export type SafeRequestProjection = {
  descV: 1
  redactV: 1
  extractorV: 1
  surface: 'browser' | 'api'
  target: { site: string } | { connection: string }
  seq: number
  t: string
  kind: 'http' | 'upgrade'
  scheme: 'http' | 'https'
  authority: string
  path: string
  url: string
  method: string
  effectiveMethod: string
  methodSource: 'wire' | 'x-http-method' | 'x-http-method-override' | 'x-method-override'
  isWrite: boolean
  hdr?: Record<string, string>
  hdrConflict?: true
  overrideInvalid?: true
  overrideDowngrade?: true
  dest?: string
  from?: string
  reqType?: string
  declaredBytes?: number
  prefixBytes: number
  bodyComplete: boolean
  decodeComplete: boolean
  completeness: Completeness
  actions: SemanticAction[]
  bodyShape?: Record<string, string>
  dupKeys?: true
  live?: true
}

export type RequestDescriptor = {
  safe: SafeRequestProjection
}

export type SemanticMethodInfo = {
  wireMethod: string
  effectiveMethod: string
  methodSource: SafeRequestProjection['methodSource']
  hdr?: Record<string, string>
  hdrConflict: boolean
  invalidOrConflictingOverride: boolean
  attemptedDowngrade: boolean
  overrideEscalated: boolean
}

export function parseSemanticMethods(
  method: string | undefined,
  headers: Record<string, string | string[] | undefined>,
): SemanticMethodInfo {
  const wireMethod = (method ?? 'GET').toUpperCase()
  const hdr: Record<string, string> = {}
  let invalid = false
  const validTokens: Array<{ header: typeof OVERRIDE_HEADERS[number]; verb: string }> = []

  for (const name of OVERRIDE_HEADERS) {
    const rawVal = headers[name]
    if (rawVal === undefined) continue
    const joined = Array.isArray(rawVal) ? rawVal.join(',') : rawVal
    const scrubbed = scrubText(joined).text
    const safeHdr = scrubbed === joined && isSensitiveValue(joined.trim()) ? REDACTED : scrubbed
    hdr[name] = truncateUtf8HeadTail(safeHdr, 256)

    const parts = joined.split(',').map(p => p.trim().toUpperCase())
    if (!parts.length) {
      invalid = true
      continue
    }
    for (const p of parts) {
      if (!p || !VALID_VERB_RE.test(p)) invalid = true
      else validTokens.push({ header: name, verb: p })
    }
  }

  const distinctVerbs = [...new Set(validTokens.map(v => v.verb))]
  const hdrConflict = distinctVerbs.length > 1
  const invalidOrConflictingOverride = invalid || hdrConflict

  let effectiveMethod = wireMethod
  let methodSource: SafeRequestProjection['methodSource'] = 'wire'
  let attemptedDowngrade = false
  let overrideEscalated = false

  if (validTokens.length > 0) {
    const unsafe = validTokens.find(v => !SAFE_METHODS.has(v.verb))
    if (unsafe) {
      effectiveMethod = unsafe.verb
      methodSource = unsafe.header
      if (SAFE_METHODS.has(wireMethod)) overrideEscalated = true
    } else if (SAFE_METHODS.has(wireMethod)) {
      effectiveMethod = validTokens[0].verb
      methodSource = validTokens[0].header
    } else {
      effectiveMethod = wireMethod
      methodSource = 'wire'
      attemptedDowngrade = true
    }
  }

  return {
    wireMethod,
    effectiveMethod,
    methodSource,
    hdr: Object.keys(hdr).length ? hdr : undefined,
    hdrConflict,
    invalidOrConflictingOverride,
    attemptedDowngrade,
    overrideEscalated,
  }
}

const SAFE_MIME_RE = /^[a-z0-9!#$&^_.+-]{1,40}\/[a-z0-9!#$&^_.+-]{1,64}$/
const STANDARD_MIME_TYPES = new Set(['application', 'audio', 'font', 'image', 'message', 'model', 'multipart', 'text', 'video'])

export function normalizeContentType(header: string | undefined): string | undefined {
  if (!header) return undefined
  const rawEssence = header.split(';')[0].trim()
  if (!rawEssence) return undefined
  const essence = rawEssence.toLowerCase()
  if (!SAFE_MIME_RE.test(essence)) return 'application/x-unknown'
  const slashIdx = rawEssence.indexOf('/')
  const rawSub = slashIdx >= 0 ? rawEssence.slice(slashIdx + 1) : ''
  const [type, subtype] = essence.split('/')
  if (!STANDARD_MIME_TYPES.has(type)) return 'application/x-unknown'
  if (isSensitiveValue(rawSub) || isSensitiveValue(subtype) || isDataLikeKey(rawSub) || isDataLikeKey(subtype)) {
    return `${type}/<redacted>`
  }
  return essence
}

export function isBinaryContentType(reqType: string | undefined): boolean {
  if (!reqType) return false
  if (reqType.endsWith('+xml') || reqType.endsWith('+json')) return false
  if (reqType.startsWith('multipart/')) return true
  if (reqType.startsWith('image/') || reqType.startsWith('video/') || reqType.startsWith('audio/') || reqType.startsWith('font/')) return true
  return (
    reqType === 'application/octet-stream' ||
    reqType === 'application/pdf' ||
    reqType === 'application/zip' ||
    reqType === 'application/gzip' ||
    reqType === 'application/wasm'
  )
}

export function hasBinaryMagic(buf: Buffer): boolean {
  if (!buf.length) return false
  if (buf.length >= 4) {
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true
    if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return true
    if (buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) return true
    if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return true
    if (buf[0] === 0x77 && buf[1] === 0x4f && buf[2] === 0x46 && (buf[3] === 0x46 || buf[3] === 0x32)) return true
  }
  return buf.includes(0x00)
}

export function decodeUtf8Prefix(buf: Buffer, truncated: boolean): string | null {
  if (!buf.length) return ''
  const dec = new TextDecoder('utf-8', { fatal: true })
  const maxTrim = truncated ? Math.min(3, buf.length) : 0
  for (let trim = 0; trim <= maxTrim; trim++) {
    try {
      return dec.decode(trim ? buf.subarray(0, buf.length - trim) : buf)
    } catch {
      // retry with one fewer trailing byte if truncated mid-codepoint
    }
  }
  return null
}

export function canonicalizeTargetPath(rawPathname: string): string {
  const p = rawPathname.trim()
  return p.startsWith('/') ? p : '/' + p
}

export function effectiveAuthority(host: string, port?: string | number, scheme = 'https'): string {
  const h = host.trim().toLowerCase()
  if (!h) return ''
  const rawPort = port !== undefined && port !== null ? String(port).trim() : ''
  const effPort = rawPort || (scheme === 'http' ? '80' : scheme === 'https' ? '443' : '')
  return effPort ? `${h}:${effPort}` : h
}

export function decodePathSegmentsStrict(rawPathname: string): { segments: string[]; decodedPath: string; invalidEncoding: boolean } {
  const parts = rawPathname.split('/')
  const segments: string[] = []
  let invalidEncoding = false
  for (const seg of parts) {
    if (!seg) continue
    try {
      const dec = decodeURIComponent(seg)
      if (/[/\\\x00-\x1f\x7f]/.test(dec) || /%[0-9a-fA-F]{2}/.test(dec) || dec === '.' || dec === '..') {
        invalidEncoding = true
      }
      segments.push(dec)
    } catch {
      invalidEncoding = true
      segments.push(seg)
    }
  }
  return { segments, decodedPath: '/' + segments.join('/'), invalidEncoding }
}

export function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v))
}

export type PreparedExtractBody = {
  hasBody: boolean
  isBinary: boolean
  isStructuredBody: boolean
  binaryReason?: 'multipart' | 'binary' | 'invalid-utf8'
  decodedText?: string
  isJson: boolean
  parsedJson?: unknown
  obj?: Record<string, unknown>
  dupKeys: boolean
  structuredJsonParseFailed: boolean
  reasons: string[]
}

function emptyPreparedBody(): PreparedExtractBody {
  return {
    hasBody: false,
    isBinary: false,
    isStructuredBody: false,
    isJson: false,
    dupKeys: false,
    structuredJsonParseFailed: false,
    reasons: [],
  }
}

function skipBomAndJsonWs(buf: Buffer): number {
  let i = 0
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) i = 3
  while (i < buf.length) {
    const b = buf[i]
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
      i++
      continue
    }
    break
  }
  return i
}

export function hasJsonOrIndeterminatePrefix(buf: Buffer): boolean {
  if (buf.length === 0) return false
  const i = skipBomAndJsonWs(buf)
  if (i >= buf.length) return true
  const b = buf[i]
  return b === 0x7b || b === 0x5b
}

export function hasDeclaredJsonValuePrefix(buf: Buffer): boolean {
  if (buf.length === 0) return false
  const i = skipBomAndJsonWs(buf)
  if (i >= buf.length) return true
  const b = buf[i]
  if (b === 0x7b || b === 0x5b || b === 0x22 || b === 0x2d || (b >= 0x30 && b <= 0x39)) return true
  const rest = buf.subarray(i, Math.min(buf.length, i + 5)).toString('ascii')
  return (
    'true'.startsWith(rest) ||
    'false'.startsWith(rest) ||
    'null'.startsWith(rest) ||
    rest.startsWith('true') ||
    rest.startsWith('false') ||
    rest.startsWith('null')
  )
}

// Pure HTTP transport body classification: JSON / form-urlencoded / XML / json-like-prefix vs binary/multipart/plain-text streams.
export function isStructuredBody(buf: Buffer | undefined, reqType?: string): boolean {
  const ct = normalizeContentType(reqType)
  if (ct && (ct.startsWith('multipart/') || isBinaryContentType(ct))) return false
  if (buf && buf.length > 0) {
    if (hasBinaryMagic(buf)) return false
    if (buf.length <= 3 && (buf[0] === 0xfe || buf[0] === 0xff || (buf[0] >= 0x80 && buf[0] <= 0xbf))) return false
    if (decodeUtf8Prefix(buf, true) === null) return false
  }
  if (ct) {
    if (
      ct === 'application/json' ||
      ct.endsWith('+json') ||
      ct === 'application/x-www-form-urlencoded' ||
      ct === 'application/xml' ||
      ct === 'text/xml' ||
      ct.endsWith('+xml')
    ) {
      return true
    }
  }
  return Boolean(buf && buf.length > 0 && hasJsonOrIndeterminatePrefix(buf))
}

export function prepareExtractBody(
  rawBuf: Buffer,
  reqType: string | undefined,
  bodyComplete: boolean,
): PreparedExtractBody {
  const hasBody = rawBuf.length > 0
  const reasons: string[] = []
  if (hasBody && !bodyComplete && hasJsonOrIndeterminatePrefix(rawBuf)) {
    reasons.push('json-like-prefix')
  }
  const isMultipart = Boolean(reqType?.startsWith('multipart/'))
  let isBinary = false
  let binaryReason: PreparedExtractBody['binaryReason']
  let decodedText: string | undefined
  let parsedJson: unknown
  let isJson = false
  let dupKeys = false
  let structuredJsonParseFailed = false
  if (hasBody) {
    const startIdx = skipBomAndJsonWs(rawBuf)
    const startsWithJsonContainer = startIdx < rawBuf.length && (rawBuf[startIdx] === 0x7b || rawBuf[startIdx] === 0x5b)
    if (isMultipart || isBinaryContentType(reqType) || hasBinaryMagic(rawBuf)) {
      if (bodyComplete && !isMultipart && !hasBinaryMagic(rawBuf) && startsWithJsonContainer) {
        const text = decodeUtf8Prefix(rawBuf, false)
        const parsed = text !== null ? parseJsonSafe(text) : undefined
        if (parsed?.ok) {
          decodedText = text!
          isJson = true
          parsedJson = parsed.value
          dupKeys = parsed.dupKeys
          if (dupKeys) reasons.push('dupKeys')
        } else {
          isBinary = true
          binaryReason = 'binary'
          reasons.push('binary')
        }
      } else {
        isBinary = true
        binaryReason = isMultipart ? 'multipart' : 'binary'
        reasons.push(binaryReason)
      }
    } else {
      const text = decodeUtf8Prefix(rawBuf, !bodyComplete)
      if (text === null) {
        isBinary = true
        binaryReason = 'invalid-utf8'
        reasons.push('invalid-utf8')
      } else {
        decodedText = text
      }
    }
  }

  if (!isJson && decodedText !== undefined) {
    const trimmed = decodedText.trimStart()
    const looksJson = reqType === 'application/json' || Boolean(reqType?.endsWith('+json')) || trimmed.startsWith('{') || trimmed.startsWith('[')
    const parsed = parseJsonSafe(decodedText)
    if (parsed.ok) {
      isJson = true
      parsedJson = parsed.value
      dupKeys = parsed.dupKeys
      if (dupKeys) reasons.push('dupKeys')
    } else if (looksJson) {
      structuredJsonParseFailed = true
      reasons.push('json-parse-failed')
    }
  }

  const obj = isJson && isPlainRecord(parsedJson) ? parsedJson : undefined
  const structured = hasBody && !isBinary && (isJson || isStructuredBody(rawBuf, reqType))
  return {
    hasBody,
    isBinary,
    isStructuredBody: structured,
    ...(binaryReason && { binaryReason }),
    ...(decodedText !== undefined && { decodedText }),
    isJson,
    ...(isJson && { parsedJson }),
    ...(obj && { obj }),
    dupKeys,
    structuredJsonParseFailed,
    reasons,
  }
}

// ---- Secret-scrubbed body preview (pure syntax/wire scrubbing, zero connector semantics) ----

const PREVIEW_MAX_DEPTH = 12
const PREVIEW_MAX_NODES = 2048
const PREVIEW_MAX_SCAN_CHARS = 65_536
const PREVIEW_BASE64_RE = /^[A-Za-z0-9+/=_-]+$/
const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g
const URL_IN_TEXT_RE = /https?:\/\/[^\s"'<>`\\]+/gi
const INLINE_HEADER_LINE_RE = /(^|[\r\n])([ \t]*(?:(?:proxy-)?authorization|(?:set-)?cookie)[ \t]*:[ \t]*)([^\r\n]+)/gi
const INLINE_AUTH_SCHEME_RE = /\b((?:proxy-)?authorization[ \t]*:[ \t]*)(?:(?:digest|aws4-hmac-sha256)[ \t]+[^\r\n]+|(?:token|negotiate|ntlm|apikey|api-key)[ \t]+[^\s"'&,;)}\]<>]+)/gi
const UNSTRUCTURED_TOKEN_RE = /(https?:\/\/[^\s"'<>`\\]+)|([A-Za-z0-9+/=_-]{32,})/gi
const XML_TAG_NAME_RE = /^([A-Za-z_][A-Za-z0-9_.:-]*)/

function scrubEmbeddedUrls(s: string): string {
  return s.replace(URL_IN_TEXT_RE, match => {
    let openParen = 0, closeParen = 0
    let openBrack = 0, closeBrack = 0
    let openBrace = 0, closeBrace = 0
    for (let i = 0; i < match.length; i++) {
      const ch = match[i]
      if (ch === '(') openParen++
      else if (ch === ')') closeParen++
      else if (ch === '[') openBrack++
      else if (ch === ']') closeBrack++
      else if (ch === '{') openBrace++
      else if (ch === '}') closeBrace++
    }
    let end = match.length
    while (end > 0) {
      const last = match[end - 1]
      if (last === ',' || last === ';' || last === '.' || last === '!' || last === '?') {
        end--
        continue
      }
      if (last === ')' && closeParen > openParen) {
        closeParen--
        end--
        continue
      }
      if (last === ']' && closeBrack > openBrack) {
        closeBrack--
        end--
        continue
      }
      if (last === '}' && closeBrace > openBrace) {
        closeBrace--
        end--
        continue
      }
      break
    }
    return redactAuditTarget(match.slice(0, end)) + match.slice(end)
  })
}

function scrubLargeTextBounded(s: string, maxScan: number, scrubber: (chunk: string) => string): string {
  if (s.length <= maxScan) return scrubber(s)
  const headSample = s.slice(0, 4096)
  if (PREVIEW_BASE64_RE.test(headSample) && isSensitiveValue(headSample) && !/[\s<>"{}[\]]/.test(s)) {
    return REDACTED
  }
  const base = s.includes('PRIVATE KEY') ? s.replace(PEM_BLOCK_RE, REDACTED) : s
  if (base.length <= maxScan) return scrubber(base)
  let headEnd = maxScan
  const lastHeadCode = base.charCodeAt(headEnd - 1)
  if (lastHeadCode >= 0xd800 && lastHeadCode <= 0xdbff) headEnd--
  return `${scrubber(base.slice(0, headEnd))}…`
}

function scrubPreviewStringCore(s: string): string {
  if (!s) return s
  // 1. In-place secret patterns first (JWT, Bearer/Basic, AWS/GH/sk-/AIza, PEM, ?sig=).
  let out = scrubText(s).text
  // 2. Embedded URL secrets (user:pass@, query secrets, high-entropy path tokens, #fragment).
  if (out.includes('://')) out = scrubEmbeddedUrls(out)
  // 3. Inline Authorization / Cookie / Set-Cookie header lines and inline auth schemes.
  out = out.replace(INLINE_HEADER_LINE_RE, (_m, lead: string, prefix: string) => `${lead}${prefix}${REDACTED}`)
  out = out.replace(INLINE_AUTH_SCHEME_RE, (_m, prefix: string) => `${prefix}${REDACTED}`)
  // 4. Standalone high-entropy value check.
  const trimmed = out.trim()
  if (trimmed && isSensitiveValue(trimmed)) return REDACTED
  return out
}

function scrubPreviewString(s: string, maxScan = PREVIEW_MAX_SCAN_CHARS): string {
  return scrubLargeTextBounded(s, maxScan, scrubPreviewStringCore)
}

function scrubPreviewStringLeaf(
  s: string,
  leafCap: number,
  maxScan: number,
  depth: number,
  state: { nodes: number },
): string {
  if (!s) return s
  const trimmed = s.trim()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    if (s.length <= maxScan) {
      const nested = parseJsonSafe(trimmed)
      if (nested.ok && !nested.dupKeys && nested.value !== null && typeof nested.value === 'object') {
        if (depth >= PREVIEW_MAX_DEPTH || state.nodes >= PREVIEW_MAX_NODES) return REDACTED
        const scrubbed = scrubJsonForPreview(nested.value, leafCap, maxScan, depth + 1, state)
        const serialized = JSON.stringify(scrubbed)
        return serialized ? truncateUtf8HeadTail(serialized, leafCap) : REDACTED
      }
    }
  } else if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"') && s.length <= maxScan) {
    const nested = parseJsonSafe(trimmed)
    if (nested.ok && typeof nested.value === 'string') {
      if (depth >= PREVIEW_MAX_DEPTH || state.nodes >= PREVIEW_MAX_NODES) return REDACTED
      state.nodes++
      const innerScrubbed = scrubPreviewStringLeaf(nested.value, leafCap, maxScan, depth + 1, state)
      return truncateUtf8HeadTail(JSON.stringify(innerScrubbed), leafCap)
    }
  }
  return truncateUtf8HeadTail(scrubLargeTextBounded(s, maxScan, scrubUnstructuredCore), leafCap)
}

function scrubJsonForPreview(
  value: unknown,
  leafCap: number,
  maxScan: number,
  depth = 0,
  state = { nodes: 0 },
): unknown {
  if (depth >= PREVIEW_MAX_DEPTH || state.nodes >= PREVIEW_MAX_NODES) return '…'
  state.nodes++
  if (typeof value === 'string') {
    return scrubPreviewStringLeaf(value, leafCap, maxScan, depth, state)
  }
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) {
    const out: unknown[] = []
    for (const item of value) {
      if (state.nodes >= PREVIEW_MAX_NODES) {
        out.push('…')
        break
      }
      out.push(scrubJsonForPreview(item, leafCap, maxScan, depth + 1, state))
    }
    return out
  }
  const out = Object.create(null) as Record<string, unknown>
  for (const [rawKey, child] of Object.entries(value as Record<string, unknown>)) {
    if (state.nodes >= PREVIEW_MAX_NODES) break
    const safeKey = isCredentialBearingKey(rawKey) ? REDACTED : rawKey
    const scrubbedVal = isSensitiveKey(rawKey) || isSensitiveContainerKey(rawKey)
      ? REDACTED
      : scrubJsonForPreview(child, leafCap, maxScan, depth + 1, state)
    Object.defineProperty(out, safeKey, {
      value: scrubbedVal,
      enumerable: true,
      configurable: true,
      writable: true,
    })
  }
  return out
}

function readJsonStringEnd(s: string, start: number): number {
  let i = start + 1
  const len = s.length
  while (i < len) {
    const c = s.charCodeAt(i)
    if (c === 0x5c) {
      i += 2
      continue
    }
    if (c === 0x22) return i + 1
    if (c === 0x0a || c === 0x0d) return i
    i++
  }
  return len
}

function consumeJsonValueEnd(s: string, start: number): number {
  const len = s.length
  if (start >= len) return len
  const first = s[start]
  if (first === '"') return readJsonStringEnd(s, start)
  if (first === '{' || first === '[') {
    let depth = 0
    let i = start
    while (i < len) {
      const ch = s[i]
      if (ch === '"') {
        i = readJsonStringEnd(s, i)
        continue
      }
      if (ch === '{' || ch === '[') depth++
      else if (ch === '}' || ch === ']') {
        depth--
        if (depth <= 0) return i + 1
      }
      i++
    }
    return len
  }
  let i = start
  while (i < len) {
    const ch = s[i]
    if (ch === ',' || ch === '}' || ch === ']' || ch === '\r' || ch === '\n') break
    i++
  }
  return i
}

function scrubJsonLikeSensitiveValues(text: string): string {
  if (!text.includes('"') || !text.includes(':')) return text
  const len = text.length
  const parts: string[] = []
  let copyFrom = 0
  let i = 0
  while (i < len) {
    if (text.charCodeAt(i) !== 0x22) {
      i++
      continue
    }
    const strEnd = readJsonStringEnd(text, i)
    let ws = strEnd
    while (ws < len) {
      const c = text.charCodeAt(ws)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) ws++
      else break
    }
    if (ws < len && text.charCodeAt(ws) === 0x3a) {
      const rawLit = text.slice(i, strEnd)
      let key = rawLit.endsWith('"') && rawLit.length >= 2 ? rawLit.slice(1, -1) : rawLit.slice(1)
      if (rawLit.endsWith('"') && rawLit.includes('\\')) {
        try {
          const parsed = JSON.parse(rawLit)
          if (typeof parsed === 'string') key = parsed
        } catch {}
      }
      const keyRedacted = isCredentialBearingKey(key)
      const valSensitive = isSensitiveKey(key) || isSensitiveContainerKey(key)
      if (keyRedacted || valSensitive) {
        parts.push(text.slice(copyFrom, i))
        parts.push(keyRedacted ? `"${REDACTED}"` : rawLit)
        if (valSensitive) {
          let valStart = ws + 1
          while (valStart < len) {
            const c = text.charCodeAt(valStart)
            if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) valStart++
            else break
          }
          parts.push(text.slice(strEnd, valStart))
          const valEnd = consumeJsonValueEnd(text, valStart)
          parts.push(`"${REDACTED}"`)
          i = valEnd
          copyFrom = valEnd
          continue
        }
        i = ws + 1
        copyFrom = strEnd
        continue
      }
      i = ws + 1
      continue
    }
    i = strEnd
  }
  if (copyFrom === 0) return text
  parts.push(text.slice(copyFrom))
  return parts.join('')
}

function scrubXmlSensitiveTags(text: string): string {
  if (!text.includes('<')) return text
  const len = text.length
  const parts: string[] = []
  let copyFrom = 0
  let i = 0
  while (i < len) {
    const lt = text.indexOf('<', i)
    if (lt < 0 || lt + 1 >= len) break
    const nextCh = text[lt + 1]
    if (nextCh === '/' || nextCh === '!' || nextCh === '?') {
      i = lt + 2
      continue
    }
    const m = XML_TAG_NAME_RE.exec(text.slice(lt + 1, lt + 129))
    if (!m) {
      i = lt + 1
      continue
    }
    const tagName = m[1]
    let gt = lt + 1 + tagName.length
    let quote = ''
    while (gt < len) {
      const ch = text[gt]
      if (quote) {
        if (ch === quote) quote = ''
      } else if (ch === '"' || ch === "'") {
        quote = ch
      } else if (ch === '>') {
        break
      }
      gt++
    }
    if (gt >= len) break
    const isSelfClosing = text[gt - 1] === '/'
    const colon = tagName.lastIndexOf(':')
    const localName = colon >= 0 ? tagName.slice(colon + 1) : tagName
    if (!isSensitiveKey(localName) && !isSensitiveContainerKey(localName)) {
      i = gt + 1
      continue
    }
    if (isSelfClosing) {
      parts.push(text.slice(copyFrom, lt), `<${tagName}>${REDACTED}</${tagName}>`)
      copyFrom = gt + 1
      i = gt + 1
      continue
    }
    const openEnd = gt + 1
    const lowerTag = tagName.toLowerCase()
    let depth = 1
    let scan = openEnd
    let closeStart = -1
    let closeEnd = -1
    while (scan < len) {
      const nextLt = text.indexOf('<', scan)
      if (nextLt < 0) break
      if (text.startsWith('<![CDATA[', nextLt)) {
        const cdataEnd = text.indexOf(']]>', nextLt + 9)
        scan = cdataEnd >= 0 ? cdataEnd + 3 : len
        continue
      }
      if (text[nextLt + 1] === '/') {
        const cm = XML_TAG_NAME_RE.exec(text.slice(nextLt + 2, nextLt + 130))
        if (cm && cm[1].toLowerCase() === lowerTag) {
          let cgt = nextLt + 2 + cm[1].length
          while (cgt < len && (text[cgt] === ' ' || text[cgt] === '\t' || text[cgt] === '\r' || text[cgt] === '\n')) cgt++
          if (cgt < len && text[cgt] === '>') {
            depth--
            if (depth === 0) {
              closeStart = nextLt
              closeEnd = cgt + 1
              break
            }
            scan = cgt + 1
            continue
          }
        }
      } else if (text[nextLt + 1] !== '!' && text[nextLt + 1] !== '?') {
        const om = XML_TAG_NAME_RE.exec(text.slice(nextLt + 1, nextLt + 129))
        if (om && om[1].toLowerCase() === lowerTag) {
          let ogt = nextLt + 1 + om[1].length
          let q = ''
          while (ogt < len) {
            const ch = text[ogt]
            if (q) { if (ch === q) q = '' }
            else if (ch === '"' || ch === "'") q = ch
            else if (ch === '>') break
            ogt++
          }
          if (ogt < len && text[ogt - 1] !== '/') depth++
          scan = ogt + 1
          continue
        }
      }
      scan = nextLt + 1
    }
    parts.push(text.slice(copyFrom, lt), `<${tagName}>${REDACTED}`)
    if (closeStart >= 0 && closeEnd >= 0) {
      parts.push(text.slice(closeStart, closeEnd))
      copyFrom = closeEnd
      i = closeEnd
    } else {
      parts.push(`</${tagName}>`)
      copyFrom = len
      i = len
    }
  }
  if (copyFrom === 0) return text
  parts.push(text.slice(copyFrom))
  return parts.join('')
}

const isHtmlWs = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\v' || /\s/.test(ch)

function findAsciiInputTagOpen(text: string, from: number): number {
  const len = text.length
  const target = 'input'
  let pos = from
  while (pos < len) {
    const lt = text.indexOf('<', pos)
    if (lt < 0 || lt + 6 > len) return -1
    let ok = true
    for (let k = 0; k < 5; k++) {
      const c = text.charCodeAt(lt + 1 + k)
      const lowerC = c >= 65 && c <= 90 ? c + 32 : c
      if (lowerC !== target.charCodeAt(k)) { ok = false; break }
    }
    if (ok) {
      const afterName = lt + 6
      if (afterName >= len || isHtmlWs(text[afterName]) || text[afterName] === '/' || text[afterName] === '>') {
        return lt
      }
    }
    pos = lt + 1
  }
  return -1
}

function decodeHtmlAttrValue(val: string): { decoded: string; hasUnresolvedEntity: boolean } {
  if (!val.includes('&')) return { decoded: val, hasUnresolvedEntity: false }
  let hasUnresolvedEntity = false
  const decoded = val.replace(/&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,16}));?/g, (m, hex?: string, dec?: string, named?: string) => {
    if (hex) {
      const cp = Number.parseInt(hex, 16)
      if (cp > 0 && cp <= 0x10ffff) return String.fromCodePoint(cp)
      hasUnresolvedEntity = true
      return m
    }
    if (dec) {
      const cp = Number.parseInt(dec, 10)
      if (cp > 0 && cp <= 0x10ffff) return String.fromCodePoint(cp)
      hasUnresolvedEntity = true
      return m
    }
    const n = (named ?? '').toLowerCase()
    if (n === 'amp') return '&'
    if (n === 'quot') return '"'
    if (n === 'apos') return "'"
    if (n === 'lt') return '<'
    if (n === 'gt') return '>'
    hasUnresolvedEntity = true
    return m
  })
  return { decoded, hasUnresolvedEntity }
}

function scrubHtmlInputValues(text: string): string {
  if (!text.includes('<')) return text
  const len = text.length
  const parts: string[] = []
  let copyFrom = 0
  let i = 0
  while (i < len) {
    const idx = findAsciiInputTagOpen(text, i)
    if (idx < 0) break
    const afterName = idx + 6
    let gt = afterName
    let quote = ''
    while (gt < len) {
      const ch = text[gt]
      if (quote) {
        if (ch === quote) quote = ''
      } else if (ch === '"' || ch === "'") {
        quote = ch
      } else if (ch === '>') {
        break
      }
      gt++
    }
    if (gt >= len) {
      parts.push(text.slice(copyFrom, idx), REDACTED)
      copyFrom = len
      break
    }
    const attrs: Array<{ name: string; val: string; rawStart: number; rawEnd: number; quote: string }> = []
    let p = afterName
    while (p < gt) {
      const iterStart = p
      while (p < gt && (isHtmlWs(text[p]) || text[p] === '/')) p++
      if (p >= gt) break
      const nameStart = p
      while (p < gt && !isHtmlWs(text[p]) && text[p] !== '=' && text[p] !== '/' && text[p] !== '>') p++
      const attrName = text.slice(nameStart, p).toLowerCase()
      while (p < gt && isHtmlWs(text[p])) p++
      if (p < gt && text[p] === '=') {
        p++
        while (p < gt && isHtmlWs(text[p])) p++
        if (p < gt && (text[p] === '"' || text[p] === "'")) {
          const q = text[p]
          const valStart = p + 1
          p++
          while (p < gt && text[p] !== q) p++
          const valEnd = p
          if (p < gt && text[p] === q) p++
          attrs.push({ name: attrName, val: text.slice(valStart, valEnd), rawStart: valStart, rawEnd: valEnd, quote: q })
        } else {
          const valStart = p
          while (p < gt && !isHtmlWs(text[p]) && text[p] !== '>') p++
          let valEnd = p
          if (valEnd > valStart && valEnd === gt && text[valEnd - 1] === '/') valEnd--
          attrs.push({ name: attrName, val: text.slice(valStart, valEnd), rawStart: valStart, rawEnd: valEnd, quote: '' })
        }
      } else if (attrName) {
        attrs.push({ name: attrName, val: '', rawStart: p, rawEnd: p, quote: '' })
      }
      if (p <= iterStart) p = iterStart + 1
    }
    const isSensitiveInput = attrs.some(a => {
      const { decoded, hasUnresolvedEntity } = decodeHtmlAttrValue(a.val)
      if (a.name === 'type') {
        if (hasUnresolvedEntity) return true
        const t = decoded.trim().toLowerCase()
        return t === 'password' || t === 'hidden'
      }
      if (a.name === 'name' || a.name === 'id') {
        if (hasUnresolvedEntity) return true
        return isSensitiveKey(decoded) || isSensitiveContainerKey(decoded)
      }
      if (a.name === 'autocomplete') {
        if (hasUnresolvedEntity) return true
        const ac = decoded.toLowerCase()
        return ac.includes('password') || ac.includes('one-time-code') || ac.includes('cc-')
      }
      return false
    })
    const valueAttrs = isSensitiveInput ? attrs.filter(a => a.name === 'value' && a.rawEnd > a.rawStart) : []
    if (valueAttrs.length > 0) {
      for (const va of valueAttrs) {
        parts.push(text.slice(copyFrom, va.rawStart), REDACTED)
        copyFrom = va.rawEnd
      }
    }
    i = gt + 1
  }
  if (copyFrom === 0) return text
  parts.push(text.slice(copyFrom))
  return parts.join('')
}

function scrubUnstructuredCore(text: string): string {
  let out = scrubPreviewStringCore(text)
  if (out === REDACTED) return out
  out = scrubHtmlInputValues(out)
  out = scrubJsonLikeSensitiveValues(out)
  out = scrubXmlSensitiveTags(out)
  out = scrubFreeTextSecrets(out)
  out = out.replace(UNSTRUCTURED_TOKEN_RE, (m, url: string | undefined, tok: string | undefined) => {
    if (url) return m
    if (!tok || tok.startsWith('/')) return m
    return isSensitiveValue(tok) ? REDACTED : m
  })
  return out
}

export function buildScrubbedBodyPreview(
  decodedBuf: Buffer | undefined,
  reqType?: string,
  maxBytes = 4096,
  opts?: { truncated?: boolean },
): string | undefined {
  if (!decodedBuf || decodedBuf.length === 0 || maxBytes <= 0) return undefined
  const ct = normalizeContentType(reqType)
  if (ct && (ct.startsWith('multipart/') || isBinaryContentType(ct) || ct === 'text/html' || ct === 'application/xhtml+xml')) return undefined
  if (hasBinaryMagic(decodedBuf)) return undefined
  const text = decodeUtf8Prefix(decodedBuf, opts?.truncated ?? true)
  if (text === null || !text.trim()) return undefined

  const maxScan = Math.max(PREVIEW_MAX_SCAN_CHARS, maxBytes * 2)
  const leafCap = Math.min(maxBytes, 2048)

  if (ct === 'application/x-www-form-urlencoded') {
    const outParts: string[] = []
    const formState = { nodes: 0 }
    let count = 0
    for (const p of pairs(text)) {
      if (!p.raw) continue
      if (++count > PREVIEW_MAX_NODES || formState.nodes >= PREVIEW_MAX_NODES) {
        outParts.push('…')
        break
      }
      formState.nodes++
      const safeKey = isSensitiveValue(p.rawKey) || isSensitiveValue(p.key)
        ? REDACTED
        : scrubPreviewString(p.key, maxScan)
      if (!p.hasEq) {
        outParts.push(safeKey)
        continue
      }
      if (isSensitiveKey(p.key) || isSensitiveContainerKey(p.key) || isSensitiveValue(p.val) || isSensitiveValue(p.rawVal)) {
        outParts.push(`${safeKey}=${REDACTED}`)
      } else {
        outParts.push(`${safeKey}=${scrubPreviewStringLeaf(p.val, leafCap, maxScan, 1, formState)}`)
      }
    }
    const out = truncateUtf8HeadTail(outParts.join('&'), maxBytes)
    return out || undefined
  }

  const parsed = parseJsonSafe(text)
  if (
    parsed.ok &&
    !parsed.dupKeys &&
    (ct === 'application/json' || Boolean(ct?.endsWith('+json')) || (parsed.value !== null && typeof parsed.value === 'object'))
  ) {
    const scrubbed = scrubJsonForPreview(parsed.value, leafCap, maxScan)
    const serialized = JSON.stringify(scrubbed)
    if (!serialized) return undefined
    const out = truncateUtf8HeadTail(serialized, maxBytes)
    return out || undefined
  }

  const scrubbed = scrubLargeTextBounded(text, maxScan, scrubUnstructuredCore)
  const out = truncateUtf8HeadTail(scrubbed, maxBytes)
  return out || undefined
}

export type ExtractInput = {
  url: URL
  sanitizedPath: string
  method: string
  effectiveMethod: string
  kind: 'http' | 'upgrade'
  surface?: 'browser' | 'api'
  rawDupKeys?: boolean
  hdr?: Record<string, string>
  rawHeaders: Record<string, string | string[] | undefined>
  reqType?: string
  decodedBuf?: Buffer
  decodeError?: boolean
  bodyComplete: boolean
  transport: 'complete' | 'truncated' | 'not-read'
  transportReasons?: string[]
  isWrite: boolean
  isLive?: boolean
  includePreview?: boolean
}

export type ExtractOutput = {
  actions: SemanticAction[]
  bodyShape?: Record<string, string>
  bodyPreview?: string
  dupKeys?: true
  completeness: Completeness
  decodeComplete: boolean
}

export type ExtractSemanticDetailed = {
  output: ExtractOutput
  body: PreparedExtractBody
  genericFallback: boolean
}

export function extractSemantic(input: ExtractInput): ExtractOutput {
  return extractSemanticWithBody(input).output
}

export function extractSemanticWithBody(input: ExtractInput): ExtractSemanticDetailed {
  const reasons: string[] = [...(input.transportReasons ?? [])]
  const surface: 'browser' | 'api' = input.surface ?? 'browser'
  const family: 'api' | 'rest' = surface === 'api' ? 'api' : 'rest'

  if (input.kind === 'upgrade') {
    return {
      output: {
        actions: [{ family: 'upgrade', op: 'upgrade:websocket', resource: input.sanitizedPath, coverage: 'complete' }],
        completeness: { transport: 'not-read', decode: 'none', extract: 'complete', reasons: reasons.length ? reasons : undefined },
        decodeComplete: true,
      },
      body: emptyPreparedBody(),
      genericFallback: false,
    }
  }

  const decodedPathInfo = decodePathSegmentsStrict(input.url.pathname)
  if (input.isWrite && decodedPathInfo.invalidEncoding) {
    const rawBuf = input.decodedBuf ?? Buffer.alloc(0)
    const ct = normalizeContentType(input.reqType)
    const body = !input.decodeError && rawBuf.length > 0
      ? prepareExtractBody(rawBuf, ct, input.bodyComplete)
      : emptyPreparedBody()
    let dupKeys = Boolean(input.rawDupKeys || body.dupKeys)
    if (!dupKeys && !input.decodeError && body.decodedText && (ct === 'application/json' || ct?.endsWith('+json') || hasJsonOrIndeterminatePrefix(rawBuf))) {
      dupKeys = scanJsonDuplicateKeys(body.decodedText)
    }
    const decodeStatus: Completeness['decode'] = input.decodeError
      ? 'error'
      : rawBuf.length
        ? (input.bodyComplete ? 'complete' : 'truncated')
        : 'none'
    const ambReasons = [...reasons, ...body.reasons.filter(r => !reasons.includes(r)), 'ambiguous-path-encoding']
    if (input.decodeError && !ambReasons.includes('decode-error')) ambReasons.push('decode-error')
    if (dupKeys && !ambReasons.includes('dupKeys')) ambReasons.push('dupKeys')
    return {
      output: {
        actions: [{
          family,
          op: 'ambiguous_path_encoding',
          resource: input.sanitizedPath,
          coverage: 'unknown',
        }],
        ...(dupKeys && { dupKeys: true as const }),
        completeness: {
          transport: input.transport,
          decode: decodeStatus,
          extract: 'opaque',
          reasons: ambReasons,
        },
        decodeComplete: input.bodyComplete && !input.decodeError,
      },
      body: emptyPreparedBody(),
      genericFallback: false,
    }
  }

  try {
    const rawBuf = input.decodedBuf ?? Buffer.alloc(0)
    const decodeStatus: Completeness['decode'] = input.decodeError
      ? 'error'
      : rawBuf.length
        ? (input.bodyComplete ? 'complete' : 'truncated')
        : 'none'
    const decodeComplete = input.bodyComplete && !input.decodeError
    if (input.decodeError && !reasons.includes('decode-error')) reasons.push('decode-error')
    if (input.isLive && !reasons.includes('live')) reasons.push('live')

    const body = prepareExtractBody(rawBuf, input.reqType, input.bodyComplete)
    if (body.reasons.length) reasons.push(...body.reasons)
    const { hasBody, isBinary, decodedText, isJson, parsedJson, structuredJsonParseFailed } = body
    const dupKeys = body.dupKeys || Boolean(input.rawDupKeys)
    if (dupKeys && !reasons.includes('dupKeys')) reasons.push('dupKeys')

    let bodyShape: Record<string, string> | undefined
    if (!input.isLive && hasBody && !isBinary) {
      if (isJson && parsedJson !== null && typeof parsedJson === 'object') {
        bodyShape = buildBodyShape(parsedJson)
      } else if (decodedText !== undefined && input.reqType === 'application/x-www-form-urlencoded') {
        bodyShape = buildFormBodyShape(decodedText)
      }
    }

    const wantPreview = input.includePreview !== false
    const bodyPreview = wantPreview && input.isWrite && !input.isLive && !input.decodeError && hasBody
      ? buildScrubbedBodyPreview(rawBuf, input.reqType, 4096, { truncated: !input.bodyComplete })
      : undefined

    const fullyIntact = input.bodyComplete && !input.decodeError && !dupKeys
    const defaultCov: SemanticAction['coverage'] = fullyIntact ? 'complete' : 'partial'
    const actions: SemanticAction[] = input.isWrite
      ? [{
          family,
          op: `${family}:${input.effectiveMethod}`,
          resource: input.sanitizedPath,
          coverage: isBinary || structuredJsonParseFailed ? 'partial' : defaultCov,
        }]
      : []
    const extractStatus: Completeness['extract'] = input.isWrite
      ? (isBinary || structuredJsonParseFailed ? 'opaque' : fullyIntact ? 'complete' : 'partial')
      : 'none'

    return {
      output: {
        actions,
        bodyShape: bodyShape && Object.keys(bodyShape).length > 0 ? bodyShape : undefined,
        ...(bodyPreview !== undefined && { bodyPreview }),
        dupKeys: dupKeys ? true : undefined,
        completeness: {
          transport: input.transport,
          decode: decodeStatus,
          extract: extractStatus,
          reasons: reasons.length > 0 ? reasons : undefined,
        },
        decodeComplete,
      },
      body,
      genericFallback: true,
    }
  } catch {
    return {
      output: {
        actions: input.isWrite
          ? [{ family, op: `${family}:${input.effectiveMethod}`, resource: input.sanitizedPath, coverage: 'unknown' }]
          : [],
        completeness: {
          transport: input.transport,
          decode: 'none',
          extract: 'none',
          reasons: [...reasons, 'extractor-error'],
        },
        decodeComplete: false,
      },
      body: emptyPreparedBody(),
      genericFallback: false,
    }
  }
}
