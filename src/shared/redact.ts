export const REDACT_V = 1
export const REDACTED = '[REDACTED]'
export const REDACTED_SEG = '[REDACTED:seg]'

const ENTIRE_KEY_ONLY = new Set(['auth', 'authorization', 'key', 'session', 'pin', 'pass', 'sig', 'code'])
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
  'clientsecret', 'sessionid', 'jsessionid', 'requestdigest', 'authtoken', 'authkey', 'tempauth', 'accesskey',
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

function isLikelyBasicCredential(tok: string): boolean {
  if (tok.length < 4 || tok.length > 4096) return false
  const norm = tok.replace(/-/g, '+').replace(/_/g, '/')
  if (norm.length % 4 === 1) return false
  try {
    const buf = Buffer.from(norm, 'base64')
    if (buf.length < 3) return false
    const decoded = buf.toString('utf8')
    if (!decoded.includes(':')) return false
    for (let i = 0; i < decoded.length; i++) {
      const c = decoded.charCodeAt(i)
      if (c < 0x20 || c > 0x7e) return false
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
  if (seg.charCodeAt(0) !== 101 /* e */) return null
  const c1 = seg.charCodeAt(1)
  if (c1 !== 121 /* y */ && c1 !== 119 /* w */) return null
  try {
    const decoded = Buffer.from(seg, 'base64url').toString('utf8').trim()
    if (!decoded.startsWith('{') || !decoded.endsWith('}')) return null
    const parsed = JSON.parse(decoded)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
  } catch {}
  return null
}

// Single-pass O(N) compact JWS/JWT scanner covering delimiter-prefixed boundaries (e.g. foo-eyJ..., foo_eyJ...),
// whitespace-formatted JSON headers/claims, short claims (e.g. {"i":1}), and optional signature '=' padding.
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
    const backLimit = Math.max(minBack, dot1 - 1024)
    while (seg1ScanStart > backLimit && isJwtChar(s.charCodeAt(seg1ScanStart - 1))) seg1ScanStart--
    let jwtStart = -1
    let seg1IsEyJ = false
    if (dot1 - seg1ScanStart >= 10) {
      let p = seg1ScanStart
      while (p <= dot1 - 10) {
        const idx = s.indexOf('e', p)
        if (idx < 0 || idx > dot1 - 10) break
        const nextC = s.charCodeAt(idx + 1)
        if ((nextC === 121 /* y */ || nextC === 119 /* w */) && (idx === 0 || !isAsciiAlnum(s.charCodeAt(idx - 1)))) {
          const seg1 = s.slice(idx, dot1)
          const hdrObj = decodeBase64UrlJsonObject(seg1)
          if (hdrObj !== null) {
            jwtStart = idx
            seg1IsEyJ = seg1.startsWith('eyJ')
            break
          }
          if (seg1.startsWith('eyJ') && seg1.length >= 11) {
            jwtStart = idx
            seg1IsEyJ = true
            break
          }
        }
        p = idx + 1
      }
    }
    if (jwtStart >= 0) {
      let dot2 = dot1 + 1
      while (dot2 < len && isJwtChar(s.charCodeAt(dot2))) dot2++
      const seg2Len = dot2 - (dot1 + 1)
      if (seg2Len >= 2 && dot2 < len && s.charCodeAt(dot2) === 46) {
        const seg2 = s.slice(dot1 + 1, dot2)
        const seg2Valid = (seg1IsEyJ && seg2.startsWith('eyJ') && seg2Len >= 8) || decodeBase64UrlJsonObject(seg2) !== null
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
  const trimmedUnderscore = norm.replace(/^_+|_+$/g, '')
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
const FREE_TEXT_KV_MULTILINE_RE = /(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,63})([ \t]*[:=][ \t]*)(\r?\n)([ \t]+)([^\r\n]+(?:\r?\n\4[^\r\n]+)*)/g
const FREE_TEXT_KV_RE = /(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,63})([ \t]*[:=][ \t]*)(\[REDACTED\]|"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\r\n"'&,;)}\]<>]+)/g

function scrubFreeTextEmbeddedUrls(s: string): string {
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
    return redactAuditTarget(match.slice(0, end)) + match.slice(end)
  })
}

// Scrubs credentials from arbitrary prose/prompts/unstructured text: tokens, headers (Cookie/Authorization), embedded URLs,
// and sensitive key=value / key: value assignments (including multi-word values and indented YAML-style continuations).
export function scrubFreeTextSecrets(input: string): string {
  if (!input) return input
  let out = scrubText(input).text
  if (out.includes('://')) out = scrubFreeTextEmbeddedUrls(out)
  out = out.replace(FREE_TEXT_HEADER_LINE_RE, (_m, lead: string, prefix: string) => `${lead}${prefix}${REDACTED}`)
  out = out.replace(FREE_TEXT_AUTH_SCHEME_RE, (_m, prefix: string) => `${prefix}${REDACTED}`)
  out = out.replace(FREE_TEXT_KV_MULTILINE_RE, (m, key: string, sep: string, nl: string, indent: string) => {
    if (!isSensitiveKey(key) && !isSensitiveContainerKey(key)) return m
    return `${key}${sep}${nl}${indent}${REDACTED}`
  })
  out = out.replace(FREE_TEXT_KV_RE, (m, key: string, sep: string, val: string) => {
    if (!isSensitiveKey(key) && !isSensitiveContainerKey(key)) return m
    const trimmedVal = val.trim()
    if (!trimmedVal || trimmedVal === REDACTED || trimmedVal === `"${REDACTED}"` || trimmedVal === `'${REDACTED}'`) return m
    if (val.startsWith('"')) return `${key}${sep}"${REDACTED}"`
    if (val.startsWith("'")) return `${key}${sep}'${REDACTED}'`
    return `${key}${sep}${REDACTED}`
  })
  return out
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

export function isCredentialBearingKey(key: string): boolean {
  if (!key) return false
  if (isSensitiveValue(key) || scrubText(key).text !== key) return true
  if (/[?;#=:]/.test(key)) {
    if (redactAuditTarget(key) !== key) return true
    if (scrubFreeTextSecrets(key) !== key) return true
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

export function buildBodyShape(value: unknown, maxDepth = 6, maxPaths = 64): Record<string, string> {
  const shape: Record<string, string> = {}
  let count = 0

  const add = (path: string, type: string) => {
    if (Object.hasOwn(shape, path)) {
      if (shape[path] !== type) setOwnProp(shape, path, 'mixed')
      return
    }
    if (count >= maxPaths) return
    setOwnProp(shape, path, type)
    count++
  }

  const scalarType = (v: unknown): string => (v === null ? 'null' : typeof v)

  const walk = (v: unknown, prefix: string, depth: number) => {
    if (count >= maxPaths) return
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
        add(arrPath, 'array')
        return
      }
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
      if (primTypes.size > 0 && !hasObj) {
        add(arrPath, primTypes.size === 1 ? [...primTypes][0] : 'mixed')
      }
      return
    }
    const entries = Object.entries(v as Record<string, unknown>)
    if (entries.length === 0 || depth >= maxDepth) {
      add(prefix || '$', 'object')
      return
    }
    for (const [rawKey, child] of entries) {
      if (count >= maxPaths) break
      const k = scrubStructuralKey(rawKey)
      walk(child, prefix ? `${prefix}.${k}` : k, depth + 1)
    }
  }

  walk(value, '', 0)
  return shape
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

export function buildFormBodyShape(raw: string, maxPaths = 64): Record<string, string> {
  const shape: Record<string, string> = {}
  let count = 0
  for (const p of pairs(raw)) {
    if (!p.raw) continue
    const k = p.hasEq ? scrubStructuralKey(p.key) : '<valueless>'
    const t = p.val === '' ? 'empty' : NUMERIC_RE.test(p.val) ? 'number' : (p.val === 'true' || p.val === 'false') ? 'boolean' : 'string'
    if (Object.hasOwn(shape, k)) {
      if (shape[k] !== t) setOwnProp(shape, k, 'mixed')
    } else if (count < maxPaths) {
      setOwnProp(shape, k, t)
      count++
    }
  }
  return shape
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

function hasSensitiveJsonValue(val: unknown, depth: number, state: { nodes: number }): boolean {
  if (depth >= 6 || state.nodes >= 256) return true
  state.nodes++
  if (typeof val === 'string') {
    if (isSensitiveValue(val) || scrubFreeTextSecrets(val) !== val) return true
    const trimmed = val.trim()
    if (trimmed.length >= 2 && ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')) || (trimmed.startsWith('"') && trimmed.endsWith('"')))) {
      const nested = parseJsonSafe(trimmed)
      if (nested.ok) return hasSensitiveJsonValue(nested.value, depth + 1, state)
    }
    return false
  }
  if (val === null || typeof val !== 'object') return false
  if (Array.isArray(val)) {
    for (const item of val) {
      if (hasSensitiveJsonValue(item, depth + 1, state)) return true
    }
    return false
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (isSensitiveKey(k) || isSensitiveContainerKey(k) || isCredentialBearingKey(k)) return true
    if (hasSensitiveJsonValue(v, depth + 1, state)) return true
  }
  return false
}

function hasSensitiveStructuredValue(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed) return false
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2)) {
    if (trimmed.length > 8192) return true
    const parsed = parseJsonSafe(trimmed)
    if (parsed.ok) return hasSensitiveJsonValue(parsed.value, 0, { nodes: 0 })
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return scrubFreeTextSecrets(trimmed) !== trimmed
  }
  return false
}

function sanitizeMatrixSegment(seg: string): string {
  const tokens = seg.split(/(;|%3b)/i)
  const base = tokens[0]
  if (base) {
    const baseDec = safeDecodeURIComponent(base)
    if (GRAPH_SHARE_TOKEN_RE.test(baseDec) || isSensitiveValue(baseDec) || isHighEntropyPathToken(baseDec)) {
      return REDACTED_SEG
    }
  }
  const out = [base]
  let changed = false
  for (let i = 1; i < tokens.length; i += 2) {
    const sep = tokens[i]
    const rawParam = tokens[i + 1] ?? ''
    const decParam = safeDecodeURIComponent(rawParam)
    const eq = decParam.indexOf('=')
    if (eq < 0) {
      if (isSensitiveValue(decParam) || isHighEntropyPathToken(decParam)) {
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
    const v = decParam.slice(eq + 1)
    const keySensitive = isSensitiveValue(k) || isHighEntropyPathToken(k)
    const valSensitive = isSensitiveKey(k) || isSensitiveContainerKey(k) || isSensitiveValue(v) || isHighEntropyPathToken(v) || hasSensitiveStructuredValue(v)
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

export function sanitizePath(pathname: string): string {
  return pathname.split('/').map(seg => {
    if (!seg || seg === REDACTED_SEG || seg === REDACTED) return seg
    const dec = safeDecodeURIComponent(seg)
    if (dec.includes(';')) return sanitizeMatrixSegment(seg)
    if (GRAPH_SHARE_TOKEN_RE.test(dec) || isSensitiveValue(dec) || isHighEntropyPathToken(dec)) return REDACTED_SEG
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
    const isNestedUrlLike = mode === 'values' && (
      /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(p.val) || p.val.includes('?') || p.val.startsWith('/')
    )
    const nestedUrlSecret = isNestedUrlLike && (depth >= 2 || redactAuditTarget(p.val, depth + 1) !== p.val)
    const structuredSecret = mode === 'values' && (hasSensitiveStructuredValue(p.val) || scrubFreeTextSecrets(p.val) !== p.val)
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

function sanitizeUrlPrefix(rawPrefix: string): string {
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
    sanitized = proto + cleanAuth + (rawPath ? sanitizePath(rawPath) : '')
  } else {
    sanitized = sanitizePath(rawPrefix)
  }
  return scrubText(sanitized).text
}

function sanitizeRawUrl(raw: string, queryMode: 'template' | 'values', depth = 0): string {
  const { prefix, search } = splitUrlRaw(raw)
  return sanitizeUrlPrefix(prefix) + (search ? sanitizeQuery(search, queryMode, depth) : '')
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
