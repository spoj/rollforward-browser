export const REDACT_V = 2
export const REDACTED = '[REDACTED]'
export const REDACTED_SEG = '[REDACTED:seg]'

const ENTIRE_KEY_ONLY = new Set(['auth', 'authorization', 'key', 'session', 'pin', 'pass', 'sig', 'code', 'sid'])
const CRED_SUFFIX = new Set(['code', 'key', 'pin', 'pass'])
const SENSITIVE_MODIFIER = new Set([
  'auth', 'verify', 'verification', 'security', 'sms', 'otp', 'mfa', 'one', 'time',
  'reset', 'confirm', 'session', 'secret', 'signing', 'encryption', 'master',
  'private', 'access', 'api', 'client', 'pass', 'pin', 'user',
])
const SUFFIX_COMPOUNDS = [
  'client_secret', 'access_token', 'id_token', 'refresh_token', 'session_id',
  'auth_token', 'code_verifier',
]
const UNAMBIGUOUS_TOKENS = new Set([
  'password', 'passwd', 'pwd', 'passcode', 'passphrase', 'secret', 'token',
  'digest', 'cookie', 'cookies', 'credential', 'credentials', 'bearer', 'jwt', 'assertion',
  'saml', 'xsrf', 'csrf', 'otp', 'mfa', 'totp', 'cvv', 'cvc', 'ssn', 'iban',
  'oauth',
  'apikey', 'apisecret', 'apitoken', 'accesstoken', 'refreshtoken', 'idtoken',
  'clientsecret', 'sessionid', 'jsessionid', 'phpsessid', 'aspsessionid', 'aspnetsessionid',
  'cfid', 'cftoken', 'requestdigest', 'authtoken', 'authkey', 'tempauth', 'accesskey',
  'secretkey', 'privatekey', 'signingkey',
])
const SENSITIVE_CONTAINERS = new Set(['credentials', 'cookies', 'tokens', 'secrets'])

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i
const NUMERIC_RE = /^[+-]?\d+(?:\.\d+)?$/
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const BASE64_HEX_RE = /^[A-Za-z0-9+/=_-]+$/

export const SECRET_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /(?<![A-Za-z0-9])u![A-Za-z0-9+/=_-]{12,}/g,
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}\b/g,
  /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}\b/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  /((?:^|[?&])sig=)[A-Za-z0-9%+/=]{20,}/gi,
]

export const SINGLE_SECRET_PATTERNS: RegExp[] = SECRET_PATTERNS.map(
  re => new RegExp(re.source, re.flags.replace('g', '')),
)

const BASIC_AUTH_RE = /\bBasic[ \t]+([A-Za-z0-9+/=_-]{4,})/gi

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true })

function isLikelyBasicCredential(tok: string): boolean {
  if (tok.length < 4) return false
  if (tok.length > 4096) return true
  const norm = tok.replace(/-/g, '+').replace(/_/g, '/')
  if (norm.length % 4 === 1) return false
  try {
    const buf = Buffer.from(norm, 'base64')
    if (buf.length < 3) return false
    const decoded = UTF8_FATAL_DECODER.decode(buf)
    if (!decoded.includes(':')) return false
    for (let i = 0; i < decoded.length; i++) {
      const c = decoded.charCodeAt(i)
      if (c < 0x20 || c === 0x7f || (c >= 0x80 && c <= 0x9f)) return false
    }
    return true
  } catch {
    return false
  }
}

function hasBasicAuth(s: string): boolean {
  if (!s.includes('Basic') && !s.includes('basic') && !s.includes('BASIC') && !/basic/i.test(s)) return false
  BASIC_AUTH_RE.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = BASIC_AUTH_RE.exec(s)) !== null) {
    if (isLikelyBasicCredential(m[1])) return true
  }
  return false
}

function scrubBasicAuth(s: string): string {
  if (!/basic/i.test(s)) return s
  BASIC_AUTH_RE.lastIndex = 0
  return s.replace(BASIC_AUTH_RE, (m, tok: string) => (isLikelyBasicCredential(tok) ? REDACTED : m))
}

const isJwtChar = (c: number) =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c === 45
const isWordChar = (c: number) =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95

function decodeBase64UrlJsonObject(seg: string): Record<string, unknown> | null {
  if (seg.length < 2 || seg.length > 65536) return null
  try {
    const head = Buffer.from(seg.slice(0, 16), 'base64url').toString('utf8').trimStart()
    if (head.length > 0 && head[0] !== '{') return null
    const decoded = Buffer.from(seg, 'base64url').toString('utf8').trim()
    if (!decoded.startsWith('{') || !decoded.endsWith('}')) return null
    const parsed = JSON.parse(decoded)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
  } catch {}
  return null
}

function isJoseHeaderObject(h: Record<string, unknown>): boolean {
  return typeof h.alg === 'string'
}

// Single-pass O(N) compact JWS/JWT scanner covering delimiter-prefixed boundaries (e.g. foo-eyJ..., foo_eyJ...),
// whitespace-formatted JSON headers/claims, empty/short claims (e.g. {} -> e30, {"i":1}), long protected headers,
// and optional signature '=' padding. Strictly bounded within each segment so worst-case work is O(N).
function scanJwtsLinear(s: string, replace: boolean): { found: boolean; text: string } {
  if (!s.includes('.')) return { found: false, text: s }
  const len = s.length
  let searchPos = 0
  let minBack = 0
  let copyFrom = 0
  let parts: string[] | undefined
  while (searchPos < len) {
    const dot1 = s.indexOf('.', searchPos)
    if (dot1 < 0) break
    let seg1ScanStart = dot1
    while (seg1ScanStart > minBack && isJwtChar(s.charCodeAt(seg1ScanStart - 1))) seg1ScanStart--
    let jwtStart = -1
    let seg1IsJose = false
    const seg1FullLen = dot1 - seg1ScanStart
    if (seg1FullLen >= 10) {
      let segDecodeBudget = 8192
      // 1. Check the full segment start (handles leading whitespace headers and headers > 1024 chars in O(1)).
      if (seg1ScanStart === 0 || !isAsciiAlnum(s.charCodeAt(seg1ScanStart - 1))) {
        const seg1 = s.slice(seg1ScanStart, dot1)
        let headOk = false
        try {
          const head = Buffer.from(seg1.slice(0, 16), 'base64url').toString('utf8').trimStart()
          headOk = head.length === 0 || head[0] === '{'
        } catch {}
        if (headOk) {
          if (seg1.length > segDecodeBudget) {
            jwtStart = seg1ScanStart
            seg1IsJose = false
            segDecodeBudget = 0
          } else {
            segDecodeBudget -= seg1.length
            const hdrObj = decodeBase64UrlJsonObject(seg1)
            if (hdrObj !== null && isJoseHeaderObject(hdrObj)) {
              jwtStart = seg1ScanStart
              seg1IsJose = true
            }
          }
        }
      }
      // 2. If not matched at full start, check delimiter-prefixed starts ('-' or '_') strictly inside [seg1ScanStart, dot1 - 10]
      //    with an O(1) 16-char head precheck and shared per-segment decoded-byte budget so worst-case work stays bounded.
      if (jwtStart < 0 && segDecodeBudget > 0) {
        const limit = dot1 - 10
        for (let k = seg1ScanStart; k < limit; k++) {
          const ch = s.charCodeAt(k)
          if (ch !== 45 /* - */ && ch !== 95 /* _ */) continue
          const idx = k + 1
          let head = ''
          try {
            head = Buffer.from(s.slice(idx, Math.min(dot1, idx + 16)), 'base64url').toString('utf8').trimStart()
          } catch { continue }
          if (head.length > 0 && head[0] !== '{') continue
          const candLen = dot1 - idx
          if (candLen > segDecodeBudget) {
            jwtStart = idx
            seg1IsJose = false
            break
          }
          segDecodeBudget -= candLen
          const hdrObj = decodeBase64UrlJsonObject(s.slice(idx, dot1))
          if (hdrObj !== null && isJoseHeaderObject(hdrObj)) {
            jwtStart = idx
            seg1IsJose = true
            break
          }
        }
      }
    }
    if (jwtStart >= 0) {
      let dot2 = dot1 + 1
      while (dot2 < len && isJwtChar(s.charCodeAt(dot2))) dot2++
      const seg2Len = dot2 - (dot1 + 1)
      if (seg2Len >= 2 && dot2 < len && s.charCodeAt(dot2) === 46) {
        const seg2 = s.slice(dot1 + 1, dot2)
        const seg2Valid =
          decodeBase64UrlJsonObject(seg2) !== null ||
          (seg1IsJose && seg2.startsWith('eyJ') && seg2Len >= 8)
        if (seg2Valid) {
          let end = dot2 + 1
          while (end < len && isJwtChar(s.charCodeAt(end))) end++
          while (end < len && s.charCodeAt(end) === 61 /* = */) end++
          if (end - (dot2 + 1) >= 8 && (end === len || !isWordChar(s.charCodeAt(end)))) {
            if (!replace) return { found: true, text: s }
            if (!parts) parts = []
            parts.push(s.slice(copyFrom, jwtStart), REDACTED)
            copyFrom = end
            searchPos = end
            minBack = end
            continue
          }
        }
      }
    }
    searchPos = dot1 + 1
    minBack = dot1 + 1
  }
  if (!parts) return { found: false, text: s }
  parts.push(s.slice(copyFrom))
  return { found: true, text: parts.join('') }
}

export function shannonEntropy(s: string): number {
  if (!s.length) return 0
  const freq = new Map<string, number>()
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    freq.set(ch, (freq.get(ch) ?? 0) + 1)
  }
  let h = 0
  const len = s.length
  for (const count of freq.values()) {
    const p = count / len
    h -= p * Math.log2(p)
  }
  return h
}

// Shannon entropy thresholds (bits/char):
// - HIGH_ENTROPY_THRESHOLD (4.0): base64/alphanumeric tokens in URLs, keys, and unstructured bodies
//   (avoids false positives on 20-30 char identifiers like CustomerBillingAddress ~3.79).
// - HEX_ENTROPY_THRESHOLD (3.0): 32+ char hex tokens (max log2(16) = 4.0; random MD5/SHA hex ~3.7-3.98).
// - VAULT_TOKEN_ENTROPY_THRESHOLD (3.5): SecretVault ingestion floor for cookies/localStorage >= 16 chars.
const HIGH_ENTROPY_THRESHOLD = 4.0
const HEX_ENTROPY_THRESHOLD = 3.0
const VAULT_TOKEN_ENTROPY_THRESHOLD = 3.5
const HEX_RE = /^[0-9a-f]{32,}$/i

function isHighEntropyString(
  s: string,
  minLen: number,
  opts?: { allowHex?: boolean; requireBase64Hex?: boolean; threshold?: number },
): boolean {
  if (s.length < minLen) return false
  if (UUID_RE.test(s) || ISO_DATE_RE.test(s) || NUMERIC_RE.test(s)) return false
  if ((opts?.requireBase64Hex ?? true) && !BASE64_HEX_RE.test(s)) return false
  if (opts?.allowHex && HEX_RE.test(s) && /[a-f]/i.test(s)) {
    return shannonEntropy(s) >= HEX_ENTROPY_THRESHOLD
  }
  return shannonEntropy(s) >= (opts?.threshold ?? HIGH_ENTROPY_THRESHOLD)
}

export function isTokenShaped(value: string): boolean {
  if (typeof value !== 'string' || /^https?:\/\//i.test(value)) return false
  return isHighEntropyString(value, 16, { requireBase64Hex: false, threshold: VAULT_TOKEN_ENTROPY_THRESHOLD })
}

export function safeDecodeURIComponent(s: string): string {
  try {
    return decodeURIComponent(s)
  } catch {
    return s.replace(/%([0-9a-fA-F]{2})/g, (m, hex) => {
      const code = parseInt(hex, 16)
      return code < 128 ? String.fromCharCode(code) : m
    })
  }
}

const isAsciiUpper = (c: number) => c >= 65 && c <= 90
const isAsciiLower = (c: number) => c >= 97 && c <= 122
const isAsciiDigit = (c: number) => c >= 48 && c <= 57
const isAsciiAlnum = (c: number) => isAsciiUpper(c) || isAsciiLower(c) || isAsciiDigit(c)

function tokenizeAsciiLinear(s: string): string[] {
  const tokens: string[] = []
  const len = s.length
  let tokStart = -1
  for (let i = 0; i < len; i++) {
    const c = s.charCodeAt(i)
    if (!isAsciiAlnum(c)) {
      if (tokStart >= 0) {
        tokens.push(s.slice(tokStart, i).toLowerCase())
        tokStart = -1
      }
      continue
    }
    if (tokStart < 0) {
      tokStart = i
      continue
    }
    if (isAsciiUpper(c)) {
      const prev = s.charCodeAt(i - 1)
      if (
        isAsciiLower(prev) ||
        isAsciiDigit(prev) ||
        (isAsciiUpper(prev) && i + 1 < len && isAsciiLower(s.charCodeAt(i + 1)))
      ) {
        tokens.push(s.slice(tokStart, i).toLowerCase())
        tokStart = i
      }
    }
  }
  if (tokStart >= 0) tokens.push(s.slice(tokStart).toLowerCase())
  return tokens
}

// Single-pass identifier tokenizer: NFKC-normalize then split on non-alphanumerics and camelCase/acronym boundaries.
export function tokenizeKey(key: string): string[] {
  return tokenizeAsciiLinear(key.normalize('NFKC'))
}

function isSensitiveTokens(tokens: string[]): boolean {
  if (!tokens.length) return false
  if (tokens.length === 1 && ENTIRE_KEY_ONLY.has(tokens[0])) return true
  const last = tokens[tokens.length - 1]
  if (tokens.length >= 2 && CRED_SUFFIX.has(last) && tokens.slice(0, -1).some(t => SENSITIVE_MODIFIER.has(t))) {
    return true
  }
  const joined = tokens.join('_')
  for (const suffix of SUFFIX_COMPOUNDS) {
    if (joined === suffix || joined.endsWith('_' + suffix)) return true
  }
  return tokens.some(t => UNAMBIGUOUS_TOKENS.has(t))
}

export function isSensitiveContainerKey(key: string): boolean {
  const norm = key.normalize('NFKC')
  if (SENSITIVE_CONTAINERS.has(norm.toLowerCase())) return true
  const tokens = tokenizeAsciiLinear(norm)
  return tokens.length === 1 && SENSITIVE_CONTAINERS.has(tokens[0])
}

export function isSensitiveKey(key: string): boolean {
  const norm = key.normalize('NFKC').toLowerCase()
  let start = 0
  let end = norm.length
  while (start < end && norm.charCodeAt(start) === 95 /* _ */) start++
  while (end > start && norm.charCodeAt(end - 1) === 95 /* _ */) end--
  const trimmedUnderscore = start === 0 && end === norm.length ? norm : norm.slice(start, end)
  if (UNAMBIGUOUS_TOKENS.has(trimmedUnderscore) || ENTIRE_KEY_ONLY.has(trimmedUnderscore)) return true
  const compact = norm.replace(/[^a-z0-9]/g, '')
  if (UNAMBIGUOUS_TOKENS.has(compact)) return true
  return isSensitiveTokens(tokenizeKey(key))
}

export function isSensitiveValue(s: string): boolean {
  if (!s) return false
  if (scanJwtsLinear(s, false).found) return true
  if (hasBasicAuth(s)) return true
  for (const re of SINGLE_SECRET_PATTERNS) {
    if (re.test(s)) return true
  }
  return isHighEntropyString(s, 32)
}

export function scrubText(input: string): { text: string } {
  if (!input) return { text: input }
  let text = scanJwtsLinear(input, true).text
  text = scrubBasicAuth(text)
  for (const re of SECRET_PATTERNS) {
    re.lastIndex = 0
    text = text.replace(re, (m, g1) => (typeof g1 === 'string' && m.startsWith(g1) ? `${g1}${REDACTED}` : REDACTED))
  }
  return { text }
}

const FREE_TEXT_HEADER_LINE_RE = /(^|[\r\n])([ \t]*(?:(?:proxy-)?authorization|(?:set-)?cookie|x-api-key)[ \t]*:[ \t]*)([^\r\n]+)/gi
const FREE_TEXT_AUTH_SCHEME_RE = /\b((?:proxy-)?authorization[ \t]*:[ \t]*)(?:(?:digest|aws4-hmac-sha256)[ \t]+[^\r\n]+|(?:basic|bearer|token|negotiate|ntlm|apikey|api-key)[ \t]+[^\s"'&,;)}\]<>]+)/gi
const FREE_TEXT_URL_RE = /https?:\/\/[^\s"'<>`\\]+/gi
const FREE_TEXT_KEY_SEP_RE = /(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,63})([ \t]*[:=][ \t]*)/g
const XML_TAG_NAME_RE = /^([A-Za-z_][A-Za-z0-9_.:-]*)/

function scrubFreeTextEmbeddedUrls(s: string, depth: number): string {
  return s.replace(FREE_TEXT_URL_RE, match => {
    let openParen = 0, closeParen = 0, openBrack = 0, closeBrack = 0, openBrace = 0, closeBrace = 0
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
      if (last === ',' || last === ';' || last === '.' || last === '!' || last === '?') { end--; continue }
      if (last === ')' && closeParen > openParen) { closeParen--; end--; continue }
      if (last === ']' && closeBrack > openBrack) { closeBrack--; end--; continue }
      if (last === '}' && closeBrace > openBrace) { closeBrace--; end--; continue }
      break
    }
    if (depth >= 2) return REDACTED + match.slice(end)
    return redactAuditTarget(match.slice(0, end), depth + 1) + match.slice(end)
  })
}

function readJsonStringEndLocal(s: string, start: number): { end: number; closed: boolean } {
  let i = start + 1
  const len = s.length
  while (i < len) {
    const c = s.charCodeAt(i)
    if (c === 0x5c) { i += 2; continue }
    if (c === 0x22) return { end: i + 1, closed: true }
    if (c === 0x0a || c === 0x0d) return { end: i, closed: false }
    i++
  }
  return { end: len, closed: false }
}

function consumeJsonValueEndLocal(s: string, start: number): { end: number; closed: boolean } {
  const len = s.length
  if (start >= len) return { end: len, closed: false }
  const first = s[start]
  if (first === '"') return readJsonStringEndLocal(s, start)
  if (first === '{' || first === '[') {
    let depth = 0
    let i = start
    while (i < len) {
      const ch = s[i]
      if (ch === '"') { i = readJsonStringEndLocal(s, i).end; continue }
      if (ch === '{' || ch === '[') depth++
      else if (ch === '}' || ch === ']') {
        depth--
        if (depth <= 0) return { end: i + 1, closed: true }
      }
      i++
    }
    return { end: len, closed: false }
  }
  let i = start
  while (i < len) {
    const ch = s[i]
    if (ch === ',' || ch === '}' || ch === ']' || ch === '\r' || ch === '\n') break
    i++
  }
  const hasWs = /\s/.test(s.slice(start, i).trim())
  return { end: i, closed: !hasWs }
}

function scrubNestedJsonStringLiteral(rawValLit: string, depth: number): { replacement?: string; uncertainEnd: boolean } {
  if (rawValLit.length < 4 || !rawValLit.endsWith('"')) return { uncertainEnd: false }
  if (!rawValLit.includes('\\"') && !rawValLit.includes('<') && !rawValLit.includes('://') && !rawValLit.includes(':') && !rawValLit.includes('=')) {
    return { uncertainEnd: false }
  }
  const looksContainer = /\\?"[\s]*[{\[]/.test(rawValLit.slice(0, 64))
  if (rawValLit.length > 16_384 && looksContainer) {
    return { replacement: `"${REDACTED}"`, uncertainEnd: false }
  }
  if (depth >= 3) {
    return looksContainer || rawValLit.includes('\\"') ? { replacement: `"${REDACTED}"`, uncertainEnd: false } : { uncertainEnd: false }
  }
  if (rawValLit.length <= 16_384) {
    try {
      const inner = JSON.parse(rawValLit)
      if (typeof inner === 'string') {
        const sub = scrubFreeTextSecretsDetailed(inner, { depth: depth + 1 })
        if (sub.text !== inner) {
          return { replacement: JSON.stringify(sub.text), uncertainEnd: sub.redactedUnquotedSpan }
        }
      }
    } catch {}
  }
  return { uncertainEnd: false }
}

function scrubJsonLikeSensitiveValuesDetailed(text: string, depth = 0): { text: string; uncertainEnd: boolean } {
  if (!text.includes('"')) return { text, uncertainEnd: false }
  if (!text.includes(':') && !text.includes('\\"')) return { text, uncertainEnd: false }
  const len = text.length
  const parts: string[] = []
  let copyFrom = 0
  let i = 0
  let uncertainEnd = false
  while (i < len) {
    if (text.charCodeAt(i) !== 0x22) { i++; continue }
    const strRes = readJsonStringEndLocal(text, i)
    const strEnd = strRes.end
    let ws = strEnd
    while (ws < len) {
      const c = text.charCodeAt(ws)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) ws++
      else break
    }
    if (ws < len && text.charCodeAt(ws) === 0x3a) {
      const rawLit = text.slice(i, strEnd)
      let key = strRes.closed && rawLit.length >= 2 ? rawLit.slice(1, -1) : rawLit.slice(1)
      if (strRes.closed && rawLit.includes('\\')) {
        try {
          const parsed = JSON.parse(rawLit)
          if (typeof parsed === 'string') key = parsed
        } catch {}
      }
      const keyRedacted = isCredentialBearingKey(key, depth + 1)
      const valSensitive = isSensitiveKey(key) || isSensitiveContainerKey(key)
      let valStart = ws + 1
      while (valStart < len) {
        const c = text.charCodeAt(valStart)
        if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) valStart++
        else break
      }
      if (keyRedacted || valSensitive) {
        parts.push(text.slice(copyFrom, i))
        parts.push(keyRedacted ? `"${REDACTED}"` : rawLit)
        if (valSensitive) {
          parts.push(text.slice(strEnd, valStart))
          const valRes = consumeJsonValueEndLocal(text, valStart)
          if (!valRes.closed) uncertainEnd = true
          parts.push(`"${REDACTED}"`)
          i = valRes.end
          copyFrom = valRes.end
          continue
        }
        i = ws + 1
        copyFrom = strEnd
        continue
      }
      if (valStart < len && text.charCodeAt(valStart) === 0x22) {
        const valStr = readJsonStringEndLocal(text, valStart)
        if (valStr.closed) {
          const nested = scrubNestedJsonStringLiteral(text.slice(valStart, valStr.end), depth)
          if (nested.replacement !== undefined) {
            if (nested.uncertainEnd) uncertainEnd = true
            parts.push(text.slice(copyFrom, valStart), nested.replacement)
            copyFrom = valStr.end
            i = valStr.end
            continue
          }
        }
      }
      i = ws + 1
      continue
    }
    // Non-key JSON string literal (e.g. inside an array ["{\"password\":\"...\"}"] or standalone JSON string)
    if (strRes.closed) {
      const nested = scrubNestedJsonStringLiteral(text.slice(i, strEnd), depth)
      if (nested.replacement !== undefined) {
        if (nested.uncertainEnd) uncertainEnd = true
        parts.push(text.slice(copyFrom, i), nested.replacement)
        copyFrom = strEnd
        i = strEnd
        continue
      }
    }
    i = strEnd
  }
  if (copyFrom === 0) return { text, uncertainEnd }
  parts.push(text.slice(copyFrom))
  return { text: parts.join(''), uncertainEnd }
}

export function scrubJsonLikeSensitiveValues(text: string, depth = 0): string {
  return scrubJsonLikeSensitiveValuesDetailed(text, depth).text
}

function parseTagAttrs(text: string, start: number, end: number): Array<{ name: string; val: string; rawStart: number; rawEnd: number; quote: string }> {
  const attrs: Array<{ name: string; val: string; rawStart: number; rawEnd: number; quote: string }> = []
  let p = start
  while (p < end) {
    const iterStart = p
    while (p < end && (isHtmlAsciiWs(text[p]) || text[p] === '/')) p++
    if (p >= end) break
    const nameStart = p
    while (p < end && !isHtmlAsciiWs(text[p]) && text[p] !== '=' && text[p] !== '/' && text[p] !== '>') p++
    const attrName = text.slice(nameStart, p).toLowerCase()
    while (p < end && isHtmlAsciiWs(text[p])) p++
    if (p < end && text[p] === '=') {
      p++
      while (p < end && isHtmlAsciiWs(text[p])) p++
      if (p < end && (text[p] === '"' || text[p] === "'")) {
        const q = text[p]
        const valStart = p + 1
        p++
        while (p < end && text[p] !== q) p++
        const valEnd = p
        if (p < end && text[p] === q) p++
        attrs.push({ name: attrName, val: text.slice(valStart, valEnd), rawStart: valStart, rawEnd: valEnd, quote: q })
      } else {
        const valStart = p
        while (p < end && !isHtmlAsciiWs(text[p]) && text[p] !== '>') p++
        let valEnd = p
        if (valEnd > valStart && valEnd === end && text[valEnd - 1] === '/') valEnd--
        attrs.push({ name: attrName, val: text.slice(valStart, valEnd), rawStart: valStart, rawEnd: valEnd, quote: '' })
      }
    } else if (attrName) {
      attrs.push({ name: attrName, val: '', rawStart: p, rawEnd: p, quote: '' })
    }
    if (p <= iterStart) p = iterStart + 1
  }
  return attrs
}

function scrubXmlSensitiveTagsDetailed(text: string): { text: string; uncertainEnd: boolean } {
  if (!text.includes('<')) return { text, uncertainEnd: false }
  const len = text.length
  const parts: string[] = []
  let copyFrom = 0
  let i = 0
  let uncertainEnd = false
  while (i < len) {
    const lt = text.indexOf('<', i)
    if (lt < 0 || lt + 1 >= len) break
    const nextCh = text[lt + 1]
    if (nextCh === '/') { i = lt + 2; continue }
    if (text.startsWith('<!--', lt)) {
      const cEnd = text.indexOf('-->', lt + 4)
      i = cEnd >= 0 ? cEnd + 3 : len
      continue
    }
    if (nextCh === '?') {
      const pEnd = text.indexOf('?>', lt + 2)
      i = pEnd >= 0 ? pEnd + 2 : len
      continue
    }
    if (nextCh === '!') { i = lt + 2; continue }
    const m = XML_TAG_NAME_RE.exec(text.slice(lt + 1, lt + 129))
    if (!m) { i = lt + 1; continue }
    const tagName = m[1]
    const colon = tagName.lastIndexOf(':')
    const localName = colon >= 0 ? tagName.slice(colon + 1) : tagName
    const sensitiveTag = isSensitiveKey(localName) || isSensitiveContainerKey(localName)
    let gt = lt + 1 + tagName.length
    let quote = ''
    while (gt < len) {
      const ch = text[gt]
      if (quote) { if (ch === quote) quote = '' }
      else if (ch === '"' || ch === "'") quote = ch
      else if (ch === '>') break
      gt++
    }
    if (gt >= len) {
      if (sensitiveTag) {
        parts.push(text.slice(copyFrom, lt), `<${tagName}>${REDACTED}</${tagName}>`)
        copyFrom = len
        uncertainEnd = true
      } else {
        const attrs = parseTagAttrs(text, lt + 1 + tagName.length, len)
        const hasSensNameAttr = attrs.some(a => (a.name === 'key' || a.name === 'name' || a.name === 'id') && (() => {
          const d = decodeHtmlAttrValue(a.val)
          return d.hasUnresolvedEntity || isSensitiveKey(d.decoded) || isSensitiveContainerKey(d.decoded)
        })())
        if (hasSensNameAttr) {
          parts.push(text.slice(copyFrom, lt), `<${tagName}>${REDACTED}</${tagName}>`)
          copyFrom = len
          uncertainEnd = true
        }
      }
      break
    }
    if (!sensitiveTag) {
      // Also scrub credential-bearing <entry key="password" value="..."/> or <entry key="password">secret</entry> elements.
      const attrs = parseTagAttrs(text, lt + 1 + tagName.length, gt)
      const hasSensNameAttr = attrs.some(a => (a.name === 'key' || a.name === 'name' || a.name === 'id') && (() => {
        const d = decodeHtmlAttrValue(a.val)
        return d.hasUnresolvedEntity || isSensitiveKey(d.decoded) || isSensitiveContainerKey(d.decoded)
      })())
      if (hasSensNameAttr) {
        const valueAttrs = attrs.filter(a => (a.name === 'value' || a.name === 'val' || a.name === 'content') && a.rawEnd > a.rawStart)
        if (valueAttrs.length > 0) {
          for (const va of valueAttrs) {
            parts.push(text.slice(copyFrom, va.rawStart), REDACTED)
            copyFrom = va.rawEnd
          }
          i = gt + 1
          continue
        }
        // No value attribute: if not self-closing, fall through to scrub the element's text body!
        if (text[gt - 1] === '/') {
          i = gt + 1
          continue
        }
      } else {
        i = gt + 1
        continue
      }
    }
    const isSelfClosing = text[gt - 1] === '/'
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
      if (text.startsWith('<!--', nextLt)) {
        const commEnd = text.indexOf('-->', nextLt + 4)
        scan = commEnd >= 0 ? commEnd + 3 : len
        continue
      }
      if (text[nextLt + 1] === '?') {
        const piEnd = text.indexOf('?>', nextLt + 2)
        scan = piEnd >= 0 ? piEnd + 2 : len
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
      } else if (text[nextLt + 1] !== '!') {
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
      uncertainEnd = true
    }
  }
  if (copyFrom === 0) return { text, uncertainEnd }
  parts.push(text.slice(copyFrom))
  return { text: parts.join(''), uncertainEnd }
}

export function scrubXmlSensitiveTags(text: string): string {
  return scrubXmlSensitiveTagsDetailed(text).text
}

// HTML specification ASCII whitespace (five characters only: space, tab, LF, FF, CR).
const isHtmlAsciiWs = (ch: string): boolean =>
  ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f'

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
      if (afterName >= len || isHtmlAsciiWs(text[afterName]) || text[afterName] === '/' || text[afterName] === '>') {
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
  const decoded = val.replace(/&(?:#[xX]([0-9a-fA-F]+)|#([0-9]+)|([A-Za-z][A-Za-z0-9]{1,32}));?/g, (m, hex?: string, dec?: string, named?: string) => {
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

function scrubHtmlInputValuesDetailed(text: string): { text: string; uncertainEnd: boolean } {
  if (!text.includes('<')) return { text, uncertainEnd: false }
  const len = text.length
  const parts: string[] = []
  let copyFrom = 0
  let i = 0
  let uncertainEnd = false
  while (i < len) {
    const idx = findAsciiInputTagOpen(text, i)
    if (idx < 0) break
    const afterName = idx + 6
    let gt = afterName
    let quote = ''
    while (gt < len) {
      const ch = text[gt]
      if (quote) { if (ch === quote) quote = '' }
      else if (ch === '"' || ch === "'") quote = ch
      else if (ch === '>') break
      gt++
    }
    if (gt >= len) {
      parts.push(text.slice(copyFrom, idx), REDACTED)
      copyFrom = len
      uncertainEnd = true
      break
    }
    const attrs = parseTagAttrs(text, afterName, gt)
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
  if (copyFrom === 0) return { text, uncertainEnd }
  parts.push(text.slice(copyFrom))
  return { text: parts.join(''), uncertainEnd }
}

export function scrubHtmlInputValues(text: string): string {
  return scrubHtmlInputValuesDetailed(text).text
}

function consumeIndentedContinuations(s: string, pos: number): number {
  const len = s.length
  let i = pos
  while (i < len) {
    let nl = i
    if (s[nl] === '\r') nl++
    if (nl >= len || s[nl] !== '\n') break
    const lineStart = nl + 1
    let p = lineStart
    while (p < len && (s[p] === ' ' || s[p] === '\t')) p++
    if (p === lineStart || p >= len || s[p] === '\r' || s[p] === '\n') break
    while (p < len && s[p] !== '\r' && s[p] !== '\n') p++
    i = p
  }
  return i
}

function scrubSensitiveKvAssignments(s: string): { text: string; redactedUnquotedSpan: boolean } {
  const len = s.length
  const parts: string[] = []
  let copyFrom = 0
  let redactedUnquotedSpan = false
  FREE_TEXT_KEY_SEP_RE.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = FREE_TEXT_KEY_SEP_RE.exec(s)) !== null) {
    const key = m[1]
    const sep = m[2]
    const valStart = m.index + m[0].length
    if (!isSensitiveKey(key) && !isSensitiveContainerKey(key)) {
      // Do NOT consume the value of a non-sensitive label (e.g. "Setup: password=secret")
      continue
    }
    if (valStart >= len) break
    const ch = s[valStart]
    // Already redacted token: still consume any indented continuation lines belonging to this header/key.
    if (s.startsWith(REDACTED, valStart)) {
      const afterRed = valStart + REDACTED.length
      const contEnd = afterRed < len && (s[afterRed] === '\r' || s[afterRed] === '\n') ? consumeIndentedContinuations(s, afterRed) : afterRed
      if (contEnd > afterRed) {
        parts.push(s.slice(copyFrom, afterRed))
        copyFrom = contEnd
        redactedUnquotedSpan = true
        FREE_TEXT_KEY_SEP_RE.lastIndex = contEnd
      } else {
        FREE_TEXT_KEY_SEP_RE.lastIndex = afterRed
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      let end = valStart + 1
      let closed = false
      while (end < len) {
        if (s[end] === '\\') { end += 2; continue }
        if (s[end] === ch) { end++; closed = true; break }
        end++
      }
      if (!closed) redactedUnquotedSpan = true
      const inner = s.slice(valStart + 1, closed ? end - 1 : end)
      if (inner !== REDACTED) {
        parts.push(s.slice(copyFrom, valStart), `${ch}${REDACTED}${ch}`)
        copyFrom = end
      }
      FREE_TEXT_KEY_SEP_RE.lastIndex = end
      continue
    }
    if (ch === '\r' || ch === '\n') {
      const contEnd = consumeIndentedContinuations(s, valStart)
      if (contEnd > valStart) {
        let nl = valStart
        if (s[nl] === '\r') nl++
        if (s[nl] === '\n') nl++
        let indentEnd = nl
        while (indentEnd < contEnd && (s[indentEnd] === ' ' || s[indentEnd] === '\t')) indentEnd++
        parts.push(s.slice(copyFrom, indentEnd), REDACTED)
        copyFrom = contEnd
        redactedUnquotedSpan = true
        FREE_TEXT_KEY_SEP_RE.lastIndex = contEnd
      }
      continue
    }
    let end = valStart
    while (end < len) {
      const c = s[end]
      if (c === '\r' || c === '\n' || c === '"' || c === "'" || c === '&' || c === ';' || c === ',' || c === '}' || c === ']' || c === '>') break
      end++
    }
    // Handle punctuation-leading sensitive values (e.g. "password=&secret!", "password=]secret") in strictly O(N) without breaking empty form params ("password=&other=1") or nested closing brackets ("{{password=}}").
    if (end === valStart && (ch === '&' || ch === ';' || ch === ',' || ch === ']' || ch === '}')) {
      let tokEnd = valStart + 1
      let sawEq = false
      while (tokEnd < len) {
        const c = s[tokEnd]
        if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '&' || c === ';' || c === ',') break
        if (c === '=') { sawEq = true; break }
        tokEnd++
      }
      if (tokEnd > valStart + 1 && !sawEq && ((ch !== ']' && ch !== '}') || /[^}\]>)]/.test(s.slice(valStart + 1, tokEnd)))) {
        end = tokEnd
        redactedUnquotedSpan = true
      }
    }
    const lineVal = s.slice(valStart, end)
    const afterCont = end < len && (s[end] === '\r' || s[end] === '\n') ? consumeIndentedContinuations(s, end) : end
    if (lineVal.trim() || afterCont > end) {
      if (/\s/.test(lineVal.trim()) || afterCont > end) redactedUnquotedSpan = true
      parts.push(s.slice(copyFrom, valStart), REDACTED)
      copyFrom = afterCont
      FREE_TEXT_KEY_SEP_RE.lastIndex = afterCont
    }
  }
  if (copyFrom === 0) return { text: s, redactedUnquotedSpan: false }
  parts.push(s.slice(copyFrom))
  return { text: parts.join(''), redactedUnquotedSpan }
}

// Scrubs credentials from arbitrary prose/prompts/unstructured text: tokens, headers (Cookie/Authorization), embedded URLs,
// embedded HTML/XML/JSON-like sensitive values, and sensitive key=value / key: value assignments.
export function scrubFreeTextSecretsDetailed(
  input: string,
  opts?: { depth?: number; skipUrls?: boolean },
): { text: string; redactedUnquotedSpan: boolean } {
  if (!input) return { text: input, redactedUnquotedSpan: false }
  const depth = opts?.depth ?? 0
  let redactedUnquotedSpan = false
  if (input.includes('PRIVATE KEY') && /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(input) && !/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(input)) {
    redactedUnquotedSpan = true
  }
  let out = scrubText(input).text
  if (!opts?.skipUrls && out.includes('://')) out = scrubFreeTextEmbeddedUrls(out, depth)
  const beforeHeader = out
  out = out.replace(FREE_TEXT_HEADER_LINE_RE, (_m, lead: string, prefix: string) => `${lead}${prefix}${REDACTED}`)
  if (out !== beforeHeader) redactedUnquotedSpan = true
  out = out.replace(FREE_TEXT_AUTH_SCHEME_RE, (m, prefix: string) => {
    if (/\s/.test(m.slice(prefix.length).trim())) redactedUnquotedSpan = true
    return `${prefix}${REDACTED}`
  })
  if (out.includes('<')) {
    const htmlRes = scrubHtmlInputValuesDetailed(out)
    out = htmlRes.text
    if (htmlRes.uncertainEnd) redactedUnquotedSpan = true
    const xmlRes = scrubXmlSensitiveTagsDetailed(out)
    out = xmlRes.text
    if (xmlRes.uncertainEnd) redactedUnquotedSpan = true
  }
  if (out.includes('"') && (out.includes(':') || out.includes('\\"'))) {
    const jsonRes = scrubJsonLikeSensitiveValuesDetailed(out, depth)
    out = jsonRes.text
    if (jsonRes.uncertainEnd) redactedUnquotedSpan = true
  }
  const kv = scrubSensitiveKvAssignments(out)
  return { text: kv.text, redactedUnquotedSpan: redactedUnquotedSpan || kv.redactedUnquotedSpan }
}

export function scrubFreeTextSecrets(input: string, opts?: { depth?: number; skipUrls?: boolean }): string {
  return scrubFreeTextSecretsDetailed(input, opts).text
}

// Single-pass JSON scanner for duplicate keys within any object, honoring JSON string escapes.
export function scanJsonDuplicateKeys(text: string): boolean {
  const len = text.length
  let i = 0
  type Frame = { type: '{'; keys: Set<string>; expectKey: boolean } | { type: '[' }
  const stack: Frame[] = []

  const skipWs = () => {
    while (i < len) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++
      else break
    }
  }

  const readString = (): string | null => {
    if (text.charCodeAt(i) !== 0x22) return null
    const start = i
    i++
    let escaped = false
    while (i < len) {
      const c = text.charCodeAt(i)
      if (c === 0x5c) {
        escaped = true
        i += 2
        continue
      }
      if (c === 0x22) {
        i++
        const raw = text.slice(start, i)
        if (!escaped) return raw.slice(1, -1)
        try {
          return JSON.parse(raw)
        } catch {
          return raw.slice(1, -1)
        }
      }
      i++
    }
    return null
  }

  while (i < len) {
    skipWs()
    if (i >= len) break
    const ch = text[i]
    const top = stack[stack.length - 1]
    if (ch === '{') {
      if (top && top.type === '{') top.expectKey = false
      stack.push({ type: '{', keys: new Set(), expectKey: true })
      i++
    } else if (ch === '}') {
      stack.pop()
      i++
    } else if (ch === '[') {
      if (top && top.type === '{') top.expectKey = false
      stack.push({ type: '[' })
      i++
    } else if (ch === ']') {
      stack.pop()
      i++
    } else if (ch === ':') {
      if (top && top.type === '{') top.expectKey = false
      i++
    } else if (ch === ',') {
      if (top && top.type === '{') top.expectKey = true
      i++
    } else if (ch === '"') {
      const str = readString()
      if (str === null) return false
      if (top && top.type === '{' && top.expectKey) {
        if (top.keys.has(str)) return true
        top.keys.add(str)
        top.expectKey = false
      }
    } else {
      if (top && top.type === '{') top.expectKey = false
      while (i < len) {
        const c = text[i]
        if (c === ',' || c === '}' || c === ']' || c === ' ' || c === '\t' || c === '\r' || c === '\n') break
        i++
      }
    }
  }
  return false
}

export function parseJsonSafe(text: string): { ok: true; value: unknown; dupKeys: boolean } | { ok: false } {
  const trimmed = text.trim()
  if (!trimmed) return { ok: false }
  const first = trimmed[0]
  if (first !== '{' && first !== '[' && first !== '"' && first !== '-' && !(first >= '0' && first <= '9') && first !== 't' && first !== 'f' && first !== 'n') {
    return { ok: false }
  }
  try {
    return { ok: true, value: JSON.parse(trimmed), dupKeys: scanJsonDuplicateKeys(trimmed) }
  } catch {
    return { ok: false }
  }
}

export function isCredentialBearingKey(key: string, depth = 0): boolean {
  if (!key) return false
  if (key.length > 4096) return true
  if (isSensitiveValue(key) || scrubText(key).text !== key) return true
  if (/[?;#=:<{\[]/.test(key)) {
    if (depth >= 2) return true
    if (hasSensitiveStructuredValue(key, depth + 1)) return true
    if (redactAuditTarget(key, depth + 1) !== key) return true
    if (scrubFreeTextSecrets(key, { depth: depth + 1 }) !== key) return true
  }
  return false
}

export function isDataLikeKey(key: string): boolean {
  if (!key) return false
  if (key.length > 32) return true
  if (EMAIL_RE.test(key) || UUID_RE.test(key) || NUMERIC_RE.test(key) || isCredentialBearingKey(key)) return true
  return isHighEntropyString(key, 20)
}

export function scrubStructuralKey(k: string): string {
  return isDataLikeKey(k) ? '<key>' : k
}

const setOwnProp = (obj: Record<string, string>, key: string, value: string): void => {
  Object.defineProperty(obj, key, { value, writable: true, enumerable: true, configurable: true })
}

export function buildBodyShapeWithMeta(
  value: unknown,
  maxDepth = 6,
  maxPaths = 64,
): { shape: Record<string, string>; truncated: boolean } {
  const shape: Record<string, string> = {}
  let count = 0
  let truncated = false

  const add = (path: string, type: string) => {
    if (Object.hasOwn(shape, path)) {
      if (shape[path] !== type) setOwnProp(shape, path, 'mixed')
      return
    }
    if (count >= maxPaths) {
      truncated = true
      return
    }
    setOwnProp(shape, path, type)
    count++
  }

  const scalarType = (v: unknown): string => (v === null ? 'null' : typeof v)

  const walk = (v: unknown, prefix: string, depth: number) => {
    if (count >= maxPaths) {
      truncated = true
      return
    }
    if (v === null || typeof v !== 'object') {
      add(prefix || '$', scalarType(v))
      return
    }
    if (Array.isArray(v)) {
      const arrPath = prefix ? `${prefix}[]` : '[]'
      if (v.length === 0) {
        add(arrPath, 'empty')
        return
      }
      if (depth >= maxDepth) {
        truncated = true
        add(arrPath, 'array')
        return
      }
      if (v.length > 16) truncated = true
      let hasObj = false
      const primTypes = new Set<string>()
      for (const el of v.slice(0, 16)) {
        if (el !== null && typeof el === 'object') {
          hasObj = true
          walk(el, arrPath, depth + 1)
        } else {
          primTypes.add(scalarType(el))
        }
      }
      if (primTypes.size > 0) {
        add(arrPath, primTypes.size === 1 ? [...primTypes][0] : 'mixed')
      }
      return
    }
    const entries = Object.entries(v as Record<string, unknown>)
    if (entries.length === 0) {
      add(prefix || '$', 'object')
      return
    }
    if (depth >= maxDepth) {
      truncated = true
      add(prefix || '$', 'object')
      return
    }
    for (const [rawKey, child] of entries) {
      if (count >= maxPaths) {
        truncated = true
        break
      }
      const k = scrubStructuralKey(rawKey)
      walk(child, prefix ? `${prefix}.${k}` : k, depth + 1)
    }
  }

  walk(value, '', 0)
  return { shape, truncated }
}

export function buildBodyShape(value: unknown, maxDepth = 6, maxPaths = 64): Record<string, string> {
  return buildBodyShapeWithMeta(value, maxDepth, maxPaths).shape
}

export type FormPair = { raw: string; rawKey: string; rawVal: string; key: string; val: string; hasEq: boolean }

// Single form-urlencoded / query-string walker shared by query sanitization and form body shape.
export function* pairs(raw: string): Generator<FormPair> {
  const q = raw.startsWith('?') ? raw.slice(1) : raw
  for (const part of q.split('&')) {
    const eq = part.indexOf('=')
    if (eq < 0) {
      const key = part ? safeDecodeURIComponent(part.replace(/\+/g, ' ')) : ''
      yield { raw: part, rawKey: part, rawVal: '', key, val: '', hasEq: false }
    } else {
      const rawKey = part.slice(0, eq)
      const rawVal = part.slice(eq + 1)
      yield {
        raw: part,
        rawKey,
        rawVal,
        key: safeDecodeURIComponent(rawKey.replace(/\+/g, ' ')),
        val: safeDecodeURIComponent(rawVal.replace(/\+/g, ' ')),
        hasEq: true,
      }
    }
  }
}

export function buildFormBodyShapeWithMeta(raw: string, maxPaths = 64): { shape: Record<string, string>; truncated: boolean } {
  const shape: Record<string, string> = {}
  let count = 0
  let truncated = false
  for (const p of pairs(raw)) {
    if (!p.raw) continue
    const k = p.hasEq ? scrubStructuralKey(p.key) : '<valueless>'
    const t = p.val === '' ? 'empty' : NUMERIC_RE.test(p.val) ? 'number' : (p.val === 'true' || p.val === 'false') ? 'boolean' : 'string'
    if (Object.hasOwn(shape, k)) {
      if (shape[k] !== t) setOwnProp(shape, k, 'mixed')
    } else if (count < maxPaths) {
      setOwnProp(shape, k, t)
      count++
    } else {
      truncated = true
    }
  }
  return { shape, truncated }
}

export function buildFormBodyShape(raw: string, maxPaths = 64): Record<string, string> {
  return buildFormBodyShapeWithMeta(raw, maxPaths).shape
}

const isHighSurrogate = (code: number) => code >= 0xd800 && code <= 0xdbff
const isLowSurrogate = (code: number) => code >= 0xdc00 && code <= 0xdfff

// Strict UTF-8 byte-bounded head+tail truncation without splitting UTF-16 surrogates or %XX.
export function truncateUtf8HeadTail(str: string, maxBytes: number, headBytes?: number, tailBytes?: number): string {
  if (maxBytes <= 0) return ''
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str
  const ellipsis = '…'
  const ellipsisBytes = 3
  if (maxBytes <= ellipsisBytes) return ''
  const avail = maxBytes - ellipsisBytes
  const targetHead = Math.min(headBytes ?? Math.floor(avail * 0.75), avail)
  const targetTail = Math.min(tailBytes ?? (avail - targetHead), avail - targetHead)

  let headEnd = 0
  let hBytes = 0
  while (headEnd < str.length) {
    const cp = str.codePointAt(headEnd)!
    const cuLen = cp > 0xffff ? 2 : 1
    const bLen = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4
    if (hBytes + bLen > targetHead) break
    hBytes += bLen
    headEnd += cuLen
  }
  if (headEnd >= 1 && str[headEnd - 1] === '%') headEnd -= 1
  else if (headEnd >= 2 && str[headEnd - 2] === '%' && /[0-9a-fA-F]/.test(str[headEnd - 1])) headEnd -= 2

  let tailStart = str.length
  let tBytes = 0
  while (tailStart > headEnd) {
    let prev = tailStart - 1
    if (prev > headEnd && isLowSurrogate(str.charCodeAt(prev)) && isHighSurrogate(str.charCodeAt(prev - 1))) {
      prev--
    }
    const cp = str.codePointAt(prev)!
    const bLen = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4
    if (tBytes + bLen > targetTail) break
    tBytes += bLen
    tailStart = prev
  }
  if (tailStart >= 1 && str[tailStart - 1] === '%') tailStart = Math.min(str.length, tailStart + 2)
  else if (tailStart >= 2 && str[tailStart - 2] === '%' && /[0-9a-fA-F]/.test(str[tailStart - 1])) tailStart = Math.min(str.length, tailStart + 1)

  if (tailStart <= headEnd) return str.slice(0, headEnd)
  return `${str.slice(0, headEnd)}${ellipsis}${str.slice(tailStart)}`
}

const GRAPH_SHARE_TOKEN_RE = /(?:^|['"(])u![A-Za-z0-9+/=_-]{12,}/

const isHighEntropyPathToken = (s: string): boolean => isHighEntropyString(s, 24, { allowHex: true })

function hasSensitiveJsonValue(val: unknown, depth: number, state: { nodes: number }, urlDepth: number): boolean {
  if (depth >= 6 || state.nodes >= 256) return true
  state.nodes++
  if (typeof val === 'string') {
    if (isSensitiveValue(val) || scrubFreeTextSecrets(val, { depth: urlDepth }) !== val) return true
    const trimmed = val.trim()
    if (trimmed.length >= 2 && ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')) || (trimmed.startsWith('"') && trimmed.endsWith('"')))) {
      const nested = parseJsonSafe(trimmed)
      if (nested.ok) {
        if (nested.dupKeys) return true
        return hasSensitiveJsonValue(nested.value, depth + 1, state, urlDepth)
      }
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) return true
    }
    return false
  }
  if (val === null || typeof val !== 'object') return false
  if (Array.isArray(val)) {
    for (const item of val) {
      if (hasSensitiveJsonValue(item, depth + 1, state, urlDepth)) return true
    }
    return false
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (isSensitiveKey(k) || isSensitiveContainerKey(k) || isCredentialBearingKey(k, urlDepth + 1)) return true
    if (hasSensitiveJsonValue(v, depth + 1, state, urlDepth)) return true
  }
  return false
}

function hasSensitiveStructuredValue(raw: string, urlDepth = 0): boolean {
  const trimmed = raw.trim()
  if (!trimmed) return false
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2)) {
    if (trimmed.length > 8192) return true
    const parsed = parseJsonSafe(trimmed)
    if (parsed.ok) {
      if (parsed.dupKeys) return true
      return hasSensitiveJsonValue(parsed.value, 0, { nodes: 0 }, urlDepth)
    }
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return true
  }
  return false
}

// Linear O(N) matcher for single or compound ASP.NET cookieless modifier groups, e.g. "(S(...))" or "(X(1)S(...))".
function isCookielessSessionSegment(seg: string): boolean {
  const len = seg.length
  if (len < 16 || seg[0] !== '(' || seg[len - 1] !== ')') return false
  let i = 1
  const end = len - 1
  let hasSessionMod = false
  while (i < end) {
    const mod = seg[i]
    const mc = seg.charCodeAt(i)
    const isLetter = (mc >= 65 && mc <= 90) || (mc >= 97 && mc <= 122)
    if (!isLetter || i + 1 >= end || seg[i + 1] !== '(') return false
    const valStart = i + 2
    let p = valStart
    while (p < end && seg[p] !== ')') {
      const c = seg.charCodeAt(p)
      if (!isJwtChar(c)) return false
      p++
    }
    if (p >= end || p === valStart) return false
    const lowerMod = mod.toLowerCase()
    if ((lowerMod === 's' || lowerMod === 'a' || lowerMod === 'f' || lowerMod === 'n') && p - valStart >= 12) {
      hasSessionMod = true
    }
    i = p + 1
  }
  return hasSessionMod
}

// Single-pass O(N) matrix parameter segment sanitizer that preserves JSON container/string boundaries across literal ';' and '%3B'.
function sanitizeMatrixSegment(seg: string, urlDepth = 0): string {
  const tokens = seg.split(/(;|%3b)/i)
  const base = tokens[0]
  if (base) {
    const baseDec = safeDecodeURIComponent(base)
    if (GRAPH_SHARE_TOKEN_RE.test(baseDec) || isCookielessSessionSegment(baseDec) || isSensitiveValue(baseDec) || isHighEntropyPathToken(baseDec)) {
      return REDACTED_SEG
    }
  }
  const out = [base]
  let changed = false
  for (let i = 1; i < tokens.length; i += 2) {
    const sep = tokens[i]
    let rawParam = tokens[i + 1] ?? ''
    let decParam = safeDecodeURIComponent(rawParam)
    const eq = decParam.indexOf('=')
    if (eq < 0) {
      if (isSensitiveValue(decParam) || isHighEntropyPathToken(decParam) || isCredentialBearingKey(decParam, urlDepth + 1)) {
        out.push(sep, REDACTED)
        changed = true
      } else {
        const scrubbed = scrubText(rawParam).text
        if (scrubbed !== rawParam) changed = true
        out.push(sep, scrubbed)
      }
      continue
    }
    const k = decParam.slice(0, eq)
    let v = decParam.slice(eq + 1)
    const vTrim = v.trim()
    // Single forward scan across any literal ';' or '%3B' inside a JSON container or quoted JSON string (no repeated JSON.parse).
    if (vTrim.startsWith('{') || vTrim.startsWith('[') || vTrim.startsWith('"')) {
      const scanChunk = (chunk: string, st: { inStr: boolean; esc: boolean; depth: number; started: boolean; done: boolean }) => {
        for (let idx = 0; idx < chunk.length; idx++) {
          const ch = chunk[idx]
          if (!st.started) {
            if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') continue
            st.started = true
            if (ch === '"') { st.inStr = true; continue }
            if (ch === '{' || ch === '[') { st.depth = 1; continue }
            st.done = true
            return
          }
          if (st.inStr) {
            if (st.esc) { st.esc = false; continue }
            if (ch === '\\') { st.esc = true; continue }
            if (ch === '"') {
              st.inStr = false
              if (st.depth === 0) { st.done = true; return }
            }
            continue
          }
          if (ch === '"') { st.inStr = true; continue }
          if (ch === '{' || ch === '[') st.depth++
          else if (ch === '}' || ch === ']') {
            st.depth--
            if (st.depth <= 0) { st.done = true; return }
          }
        }
      }
      const st = { inStr: false, esc: false, depth: 0, started: false, done: false }
      scanChunk(v, st)
      let totalLen = v.length
      let exceeded = totalLen > 8192
      let mergedAny = false
      while (!st.done && !exceeded && i + 2 < tokens.length) {
        const nextSep = tokens[i + 2]
        const nextRaw = tokens[i + 3] ?? ''
        const nextDec = safeDecodeURIComponent(nextRaw)
        rawParam += nextSep + nextRaw
        mergedAny = true
        totalLen += 1 + nextDec.length
        if (totalLen > 8192) { exceeded = true; i += 2; break }
        scanChunk(';' + nextDec, st)
        i += 2
      }
      if (exceeded || (!st.done && mergedAny)) {
        const keySensitive = isSensitiveValue(k) || isHighEntropyPathToken(k) || isCredentialBearingKey(k, urlDepth + 1)
        const safeK = keySensitive ? REDACTED : k.replace(/[;/?#]/g, '')
        out.push(sep, `${safeK}=${REDACTED}`)
        changed = true
        // Skip remaining unclosed structured tail so no trailing sensitive member leaks.
        i = tokens.length
        break
      }
      decParam = safeDecodeURIComponent(rawParam)
      v = decParam.slice(eq + 1)
    }
    const keySensitive = isSensitiveValue(k) || isHighEntropyPathToken(k) || isCredentialBearingKey(k, urlDepth + 1)
    const valSensitive = isSensitiveKey(k) || isSensitiveContainerKey(k) || isSensitiveValue(v) || isHighEntropyPathToken(v) || hasSensitiveStructuredValue(v, urlDepth)
    if (keySensitive || valSensitive) {
      const safeK = keySensitive ? REDACTED : k.replace(/[;/?#]/g, '')
      out.push(sep, `${safeK}=${REDACTED}`)
      changed = true
    } else {
      const scrubbed = scrubText(rawParam).text
      if (scrubbed !== rawParam) changed = true
      out.push(sep, scrubbed)
    }
  }
  return changed ? out.join('') : seg
}

export function sanitizePath(pathname: string, urlDepth = 0): string {
  return pathname.split('/').map(seg => {
    if (!seg || seg === REDACTED_SEG || seg === REDACTED) return seg
    const dec = safeDecodeURIComponent(seg)
    if (dec.includes(';')) return sanitizeMatrixSegment(seg, urlDepth)
    if (GRAPH_SHARE_TOKEN_RE.test(dec) || isCookielessSessionSegment(dec) || isSensitiveValue(dec) || isHighEntropyPathToken(dec)) return REDACTED_SEG
    if (dec.includes('[REDACTED')) {
      const stripped = dec.replace(/\[REDACTED(?::seg)?\]/g, '').replace(/^[_-]+|[_-]+$/g, '')
      if (isHighEntropyPathToken(stripped)) return REDACTED_SEG
    }
    return seg
  }).join('/')
}

const inferQueryScalarType = (val: string): string =>
  val === '' ? '' : NUMERIC_RE.test(val) ? '<num>' : (val === 'true' || val === 'false') ? '<bool>' : '<str>'

function sanitizeQuery(rawSearch: string, mode: 'template' | 'values', depth = 0): string {
  if (!rawSearch || rawSearch === '?') return rawSearch
  const parts: string[] = []
  for (const p of pairs(rawSearch)) {
    if (!p.raw) {
      parts.push('')
      continue
    }
    const keySensitive = isSensitiveValue(p.rawKey) || isSensitiveValue(p.key)
      || isCredentialBearingKey(p.key, depth + 1)
      || (p.rawKey !== p.key && isCredentialBearingKey(p.rawKey, depth + 1))
      || (mode === 'values' && isHighEntropyPathToken(p.key))
    if (!p.hasEq) {
      if (keySensitive) parts.push(REDACTED)
      else if (mode === 'template') parts.push(isDataLikeKey(p.key) ? REDACTED : '<str>')
      else parts.push(p.rawKey)
      continue
    }
    const outK = keySensitive
      ? REDACTED
      : mode === 'template' && isDataLikeKey(p.key) ? '<key>' : p.rawKey
    const valTrim = p.val.trim()
    const isJsonContainer = valTrim.startsWith('{') || valTrim.startsWith('[') || (valTrim.startsWith('"') && valTrim.endsWith('"') && valTrim.length >= 2)
    const isExplicitUrl = mode === 'values' && !isJsonContainer && (
      /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(p.val) || p.val.startsWith('/')
    )
    const hasQuerySep = mode === 'values' && !isJsonContainer && !isExplicitUrl && p.val.includes('?') && !/\s/.test(p.val)
    const nestedUrlSecret = (isExplicitUrl || hasQuerySep) && (depth >= 2 || redactAuditTarget(p.val, depth + 1) !== p.val)
    const structuredSecret = mode === 'values' && !isExplicitUrl && (
      hasSensitiveStructuredValue(p.val, depth + 1) ||
      scrubFreeTextSecrets(p.val, { depth: depth + 1, skipUrls: hasQuerySep }) !== p.val
    )
    const valSensitive = isSensitiveKey(p.key) || isSensitiveContainerKey(p.key) || isSensitiveValue(p.val) || isSensitiveValue(p.rawVal)
      || (mode === 'values' && (isHighEntropyPathToken(p.val) || nestedUrlSecret || structuredSecret))
    if (valSensitive) {
      parts.push(`${outK}=${REDACTED}`)
    } else {
      parts.push(`${outK}=${mode === 'template' ? inferQueryScalarType(p.val) : p.rawVal}`)
    }
  }
  return '?' + parts.join('&')
}

const LOGOUT_PATH_SEG_RE = /^(?:logout|logoff|signout|sign[-_]?out|log[-_]?out)(?:\.(?:do|jsp|html?|xhtml|aspx?|php|cfm|action|cgi|pl))?$/i
const LOGOUT_ACTION_VAL_RE = /(?:^|[^a-z])(?:logout|logoff|signout|sign[-_]?out|log[-_]?out)(?:$|[^a-z])|^(?:do|jde|app|user|session|auth|sso|portal)(?:logout|logoff|signout)$/i
const LOGOUT_ACTION_KEYS = new Set([
  'action', 'act', 'cmd', 'command', 'do', 'op', 'operation', 'method', 'mode',
  'event', 'eventid', 'task', 'page', 'view', 'route', 'step', 'func', 'function', 'fn',
])
const LOGOUT_BOOL_KEYS = new Set(['logout', 'logoff', 'signout', 'sign_out', 'log_out'])
const FALSY_OR_TEMPLATE_VAL_RE = /^(?:0|false|no|off|none||<bool>|<str>|<num>|<key>|\[REDACTED\])$/i

function hasLogoutPathSegment(path: string): boolean {
  for (const rawSeg of path.split('/')) {
    if (!rawSeg) continue
    let decoded = rawSeg
    try { decoded = decodeURIComponent(rawSeg) } catch {}
    for (const part of decoded.split('/')) {
      if (!part) continue
      const base = part.split(';')[0] ?? ''
      if (LOGOUT_PATH_SEG_RE.test(base)) return true
    }
    const rawBase = rawSeg.split(/;|%3b/i)[0] ?? ''
    if (LOGOUT_PATH_SEG_RE.test(rawBase)) return true
  }
  return false
}

export function isLogoutPath(raw: string): boolean {
  const u = URL.parse(raw)
  if (!u) return false
  if (hasLogoutPathSegment(u.pathname)) return true
  if (u.hash && u.hash.length > 1) {
    const rawHash = u.hash.slice(1)
    const qIdx = rawHash.indexOf('?')
    const hashPath = qIdx >= 0 ? rawHash.slice(0, qIdx) : rawHash
    if (hasLogoutPathSegment(hashPath)) return true
  }
  return false
}

export function isLogoutUrl(raw: string): boolean {
  const u = URL.parse(raw)
  if (!u) return false
  if (hasLogoutPathSegment(u.pathname)) return true
  const checkParams = (params: URLSearchParams) => {
    for (const [k, v] of params) {
      const tokens = tokenizeKey(k)
      const joined = tokens.join('_')
      const last = tokens[tokens.length - 1] ?? ''
      const val = v.trim()
      if (LOGOUT_BOOL_KEYS.has(joined) || (tokens.length === 1 && LOGOUT_PATH_SEG_RE.test(k))) {
        if (!FALSY_OR_TEMPLATE_VAL_RE.test(val)) return true
        continue
      }
      if (LOGOUT_ACTION_KEYS.has(last) && !FALSY_OR_TEMPLATE_VAL_RE.test(val) && LOGOUT_ACTION_VAL_RE.test(val)) return true
    }
    return false
  }
  if (checkParams(u.searchParams)) return true
  if (u.hash && u.hash.length > 1) {
    const rawHash = u.hash.slice(1)
    const qIdx = rawHash.indexOf('?')
    const hashPath = qIdx >= 0 ? rawHash.slice(0, qIdx) : rawHash
    const hashQuery = qIdx >= 0 ? rawHash.slice(qIdx + 1) : ''
    if (hasLogoutPathSegment(hashPath)) return true
    if (hashQuery && checkParams(new URLSearchParams(hashQuery))) return true
  }
  return false
}

export function sanitizeQueryString(rawSearch: string): string {
  return sanitizeQuery(rawSearch, 'template')
}

function splitUrlRaw(raw: string): { prefix: string; search: string } {
  const hashIdx = raw.indexOf('#')
  const noFrag = hashIdx >= 0 ? raw.slice(0, hashIdx) : raw
  const qIdx = noFrag.indexOf('?')
  return {
    prefix: qIdx >= 0 ? noFrag.slice(0, qIdx) : noFrag,
    search: qIdx >= 0 ? noFrag.slice(qIdx) : '',
  }
}

function sanitizeUrlPrefix(rawPrefix: string, depth = 0): string {
  const schemeMatch = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.exec(rawPrefix)
  let sanitized: string
  if (schemeMatch) {
    const proto = schemeMatch[0]
    const rest = rawPrefix.slice(proto.length)
    const slashIdx = rest.search(/[\/\\]/)
    const rawAuth = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest
    const rawPath = slashIdx >= 0 ? rest.slice(slashIdx) : ''
    const atIdx = rawAuth.lastIndexOf('@')
    const cleanAuth = scrubText(atIdx >= 0 ? rawAuth.slice(atIdx + 1) : rawAuth).text
    sanitized = proto + cleanAuth + (rawPath ? sanitizePath(rawPath, depth) : '')
  } else {
    sanitized = sanitizePath(rawPrefix, depth)
  }
  return scrubText(sanitized).text
}

function sanitizeRawUrl(raw: string, queryMode: 'template' | 'values', depth = 0): string {
  const { prefix, search } = splitUrlRaw(raw)
  return sanitizeUrlPrefix(prefix, depth) + (search ? sanitizeQuery(search, queryMode, depth) : '')
}

export function redactAuditTarget(raw: string, depth = 0): string {
  return sanitizeRawUrl(raw, 'values', depth)
}

export function sanitizeUrl(
  raw: string | URL,
  opts?: { maxLen?: number },
): { url: string; path: string; authority: string; scheme: 'http' | 'https' } {
  const maxLen = opts?.maxLen ?? 2048
  const u = typeof raw === 'string' ? URL.parse(raw) : raw
  if (!u) {
    return {
      url: truncateUtf8HeadTail(sanitizeRawUrl(String(raw), 'template'), maxLen),
      path: '/',
      authority: '',
      scheme: 'http',
    }
  }
  const scheme: 'http' | 'https' = u.protocol === 'https:' ? 'https' : 'http'
  const authority = scrubText(u.host).text
  const path = sanitizePath(u.pathname)
  const search = sanitizeQueryString(u.search)
  const full = `${scheme}://${authority}${path}${search}`
  return {
    url: truncateUtf8HeadTail(full, maxLen, Math.floor(maxLen * 0.75), Math.floor(maxLen * 0.25)),
    path: truncateUtf8HeadTail(path, 1024, 768, 252),
    authority: truncateUtf8HeadTail(authority, 256),
    scheme,
  }
}
