import {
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
  scrubHtmlInputValues,
  scrubJsonLikeSensitiveValues,
  scrubText,
  scrubXmlSensitiveTags,
  truncateUtf8HeadTail,
  REDACTED,
  REDACT_V,
} from './redact.ts'

export { sanitizeUrl, REDACT_V }

export const DESC_V = 1
export const EXTRACTOR_V = 2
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
  redactV: number
  extractorV: number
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

const SAFE_MIME_RE = /^[a-z0-9!#$&^_.+-]{1,40}\/[a-z0-9!#$&^_.+-]{1,127}$/
const STANDARD_MIME_TYPES = new Set(['application', 'audio', 'font', 'image', 'message', 'model', 'multipart', 'text', 'video'])

export function normalizeContentType(header: string | undefined): string | undefined {
  if (!header) return undefined
  const rawEssence = header.split(';')[0].trim()
  if (!rawEssence) return undefined
  const essence = rawEssence.toLowerCase()
  if (/^[a-z0-9!#$&^_.+-]{1,40}\/<redacted>(?:\+(?:xml|json))?$/.test(essence)) {
    const [t] = essence.split('/')
    return STANDARD_MIME_TYPES.has(t) ? essence : 'application/x-unknown'
  }
  if (!SAFE_MIME_RE.test(essence)) return 'application/x-unknown'
  const slashIdx = rawEssence.indexOf('/')
  const rawSub = slashIdx >= 0 ? rawEssence.slice(slashIdx + 1) : ''
  const [type, subtype] = essence.split('/')
  if (!STANDARD_MIME_TYPES.has(type)) return 'application/x-unknown'
  if (isSensitiveValue(rawSub) || isSensitiveValue(subtype) || isDataLikeKey(rawSub) || isDataLikeKey(subtype)) {
    const suffix = subtype.endsWith('+xml') ? '+xml' : subtype.endsWith('+json') ? '+json' : ''
    return `${type}/<redacted>${suffix}`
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
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buf, { stream: truncated })
  } catch {
    return null
  }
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
  const isMultipart = Boolean(reqType?.startsWith('multipart/'))
  const confirmedBinaryBytes = hasBody && (hasBinaryMagic(rawBuf) || decodeUtf8Prefix(rawBuf, !bodyComplete) === null)
  if (hasBody && !bodyComplete && !isMultipart && !confirmedBinaryBytes && hasJsonOrIndeterminatePrefix(rawBuf)) {
    reasons.push('json-like-prefix')
  }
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

function truncatePreviewText(str: string, maxBytes: number, headOnly?: boolean): string {
  return headOnly
    ? truncateUtf8HeadTail(str, maxBytes, Math.max(0, maxBytes - 3), 0)
    : truncateUtf8HeadTail(str, maxBytes)
}

function scrubPreviewString(s: string, maxScan = PREVIEW_MAX_SCAN_CHARS, extraScrub?: (s: string) => string): string {
  return scrubLargeTextBounded(s, maxScan, chunk => {
    const out = scrubPreviewStringCore(chunk)
    return extraScrub ? extraScrub(out) : out
  })
}

function scrubPreviewStringLeaf(
  s: string,
  leafCap: number,
  maxScan: number,
  depth: number,
  state: { nodes: number },
  extraScrub?: (s: string) => string,
  headOnly?: boolean,
): string {
  if (!s) return s
  const trimmed = s.trim()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    if (s.length > maxScan) return REDACTED
    const nested = parseJsonSafe(trimmed)
    if (nested.ok && !nested.dupKeys && nested.value !== null && typeof nested.value === 'object') {
      if (depth >= PREVIEW_MAX_DEPTH || state.nodes >= PREVIEW_MAX_NODES) return REDACTED
      const scrubbed = scrubJsonForPreview(nested.value, leafCap, maxScan, depth + 1, state, extraScrub, headOnly)
      const serialized = JSON.stringify(scrubbed)
      return serialized ? truncatePreviewText(serialized, leafCap, headOnly) : REDACTED
    }
  } else if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    if (s.length > maxScan) return REDACTED
    const nested = parseJsonSafe(trimmed)
    if (nested.ok && typeof nested.value === 'string') {
      if (depth >= PREVIEW_MAX_DEPTH || state.nodes >= PREVIEW_MAX_NODES) return REDACTED
      state.nodes++
      const innerScrubbed = scrubPreviewStringLeaf(nested.value, leafCap, maxScan, depth + 1, state, extraScrub, headOnly)
      return truncatePreviewText(JSON.stringify(innerScrubbed), leafCap, headOnly)
    }
  }
  const scrubbed = scrubLargeTextBounded(s, maxScan, chunk => {
    const out = scrubUnstructuredCore(chunk)
    return extraScrub ? extraScrub(out) : out
  })
  return truncatePreviewText(scrubbed, leafCap, headOnly || s.length > maxScan)
}

function scrubJsonForPreview(
  value: unknown,
  leafCap: number,
  maxScan: number,
  depth = 0,
  state = { nodes: 0 },
  extraScrub?: (s: string) => string,
  headOnly?: boolean,
): unknown {
  if (depth >= PREVIEW_MAX_DEPTH || state.nodes >= PREVIEW_MAX_NODES) return '…'
  state.nodes++
  if (typeof value === 'string') {
    return scrubPreviewStringLeaf(value, leafCap, maxScan, depth, state, extraScrub, headOnly)
  }
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) {
    const out: unknown[] = []
    for (const item of value) {
      if (state.nodes >= PREVIEW_MAX_NODES) {
        out.push('…')
        break
      }
      out.push(scrubJsonForPreview(item, leafCap, maxScan, depth + 1, state, extraScrub, headOnly))
    }
    return out
  }
  const out = Object.create(null) as Record<string, unknown>
  for (const [rawKey, child] of Object.entries(value as Record<string, unknown>)) {
    if (state.nodes >= PREVIEW_MAX_NODES) break
    const safeKey = isCredentialBearingKey(rawKey)
      ? REDACTED
      : (extraScrub ? extraScrub(rawKey) : rawKey)
    const scrubbedVal = isSensitiveKey(rawKey) || isSensitiveContainerKey(rawKey)
      ? REDACTED
      : scrubJsonForPreview(child, leafCap, maxScan, depth + 1, state, extraScrub, headOnly)
    Object.defineProperty(out, safeKey, {
      value: scrubbedVal,
      enumerable: true,
      configurable: true,
      writable: true,
    })
  }
  return out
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
  opts?: { truncated?: boolean; extraScrub?: (s: string) => string },
): string | undefined {
  if (!decodedBuf || decodedBuf.length === 0 || maxBytes <= 0) return undefined
  const ct = normalizeContentType(reqType)
  if (ct && (ct.startsWith('multipart/') || isBinaryContentType(ct) || ct === 'text/html' || ct === 'application/xhtml+xml')) return undefined
  if (hasBinaryMagic(decodedBuf)) return undefined
  const truncated = opts?.truncated
  const extraScrub = opts?.extraScrub
  const text = decodeUtf8Prefix(decodedBuf, truncated ?? true)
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
      const safeKey = isCredentialBearingKey(p.rawKey) || isCredentialBearingKey(p.key)
        ? REDACTED
        : scrubPreviewString(p.key, maxScan, extraScrub)
      if (!p.hasEq) {
        outParts.push(safeKey)
        continue
      }
      if (isSensitiveKey(p.key) || isSensitiveContainerKey(p.key) || isSensitiveValue(p.val) || isSensitiveValue(p.rawVal)) {
        outParts.push(`${safeKey}=${REDACTED}`)
      } else {
        const scrubbedVal = scrubPreviewStringLeaf(p.val, leafCap, maxScan, 1, formState, extraScrub, truncated)
        const finalVal = extraScrub && scrubbedVal === p.val && extraScrub(p.rawVal) !== p.rawVal ? REDACTED : scrubbedVal
        outParts.push(`${safeKey}=${finalVal}`)
      }
    }
    const out = truncatePreviewText(outParts.join('&'), maxBytes, truncated)
    return out || undefined
  }

  const parsed = parseJsonSafe(text)
  if (
    parsed.ok &&
    !parsed.dupKeys &&
    (ct === 'application/json' || Boolean(ct?.endsWith('+json')) || (parsed.value !== null && typeof parsed.value === 'object'))
  ) {
    const scrubbed = scrubJsonForPreview(parsed.value, leafCap, maxScan, 0, { nodes: 0 }, extraScrub, truncated)
    const serialized = JSON.stringify(scrubbed)
    if (!serialized) return undefined
    const out = truncatePreviewText(serialized, maxBytes, truncated)
    return out || undefined
  }

  const scrubbed = scrubLargeTextBounded(text, maxScan, chunk => {
    const out = scrubUnstructuredCore(chunk)
    return extraScrub ? extraScrub(out) : out
  })
  const out = truncatePreviewText(scrubbed, maxBytes, truncated || text.length > maxScan)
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
  previewMaxBytes?: number
  extraScrub?: (s: string) => string
}

export type ExtractOutput = {
  actions: SemanticAction[]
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
  const rawEnc = typeof input.rawHeaders?.['content-encoding'] === 'string' ? input.rawHeaders['content-encoding'].trim().toLowerCase() : ''
  if (!input.isLive && input.transport === 'truncated' && (input.decodedBuf?.length ?? 0) === 0 && rawEnc && rawEnc !== 'identity' && !reasons.includes('encoded-prefix-uninspected')) {
    reasons.push('encoded-prefix-uninspected')
  }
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
    if (!dupKeys && !input.decodeError && rawBuf.length > 0 && !hasBinaryMagic(rawBuf)) {
      const scanText = body.decodedText ?? (hasJsonOrIndeterminatePrefix(rawBuf) ? decodeUtf8Prefix(rawBuf, !input.bodyComplete) : null)
      if (scanText && (ct === 'application/json' || ct?.endsWith('+json') || hasJsonOrIndeterminatePrefix(rawBuf))) {
        dupKeys = scanJsonDuplicateKeys(scanText)
      }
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
    const { hasBody, isBinary, structuredJsonParseFailed } = body
    const dupKeys = body.dupKeys || Boolean(input.rawDupKeys)
    if (dupKeys && !reasons.includes('dupKeys')) reasons.push('dupKeys')

    const wantPreview = input.includePreview !== false
    const bodyPreview = wantPreview && input.isWrite && !input.isLive && !input.decodeError && hasBody
      ? buildScrubbedBodyPreview(rawBuf, input.reqType, input.previewMaxBytes ?? 4096, {
          truncated: !input.bodyComplete,
          extraScrub: input.extraScrub,
        })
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
