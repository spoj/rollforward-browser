import { isAuthUrl, isSensitiveKey, sanitizeUrl, type SecretVault } from './redact.ts'
import { isSensitiveContainerKey } from './shared/redact.ts'

// Include short codes attached directly to a route/label, such as otp1234
// and auth-1234, which aren't high entropy or standalone credential keys.
const AUTH_MARKER = /(?:^|[._~ -])(?:auth|login|sign[-_]?in|otp|totp|pin|session|mfa|2fa|token|password|passcode)(?=$|[._~ -]|\d)/i

// The generic audit sanitizer intentionally retains ordinary path segments
// and replaces query values with type hints. Neither a credential route nor
// a lossy template is evidence for an exact protected operation. Use the
// same boundary for proxy, referring page, CDP navigation and shot metadata.
export function guardedTarget(raw: URL | string | null, vault?: SecretVault) {
  const url = typeof raw === 'string' ? URL.parse(raw) : raw
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.search || url.hash || isAuthUrl(url) || AUTH_MARKER.test(url.hostname) || !/^\/[a-z0-9._~/-]*$/i.test(url.pathname)) return
  const parts = url.pathname.slice(1).split('/')
  for (const [i, segment] of parts.entries()) {
    if (AUTH_MARKER.test(segment) || isSensitiveKey(segment) || isSensitiveKey(segment.split('.')[0])) return
    if (i + 1 < parts.length && /(?:^|[-_.])(?:verify|verification|confirm|challenge|reset|activate|recover|magic(?:-link)?|ticket)(?:$|[-_.])/i.test(segment)) return
  }
  const safe = sanitizeUrl(url)
  if (safe.url !== url.href || safe.path !== url.pathname || safe.authority !== url.host || vault?.scrub(safe.url).count) return
  return safe
}

const FORM = 'application/x-www-form-urlencoded'
const BODY_TYPE = /^application\/(?:x-www-form-urlencoded|(?:[\w.+-]+\+)?json)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

function field(key: string, names: Set<string>) {
  const name = key.toLowerCase()
  if (!/^[a-zA-Z_][\w-]{0,127}$/.test(key) || isSensitiveKey(key) || isSensitiveContainerKey(key) ||
      ['__proto__', 'prototype', 'constructor'].includes(name) || names.has(name)) return false
  names.add(name)
  return true
}

// Restrict evidence to simple scalar strings. In particular, do not export
// embedded links (including query values), encoded subdocuments or delimiters.
function simple(text: string) {
  return /^[\p{L}\p{M}\p{N}\p{Sc} @.,_!'()+-]*$/u.test(text) && !isSensitiveKey(text) && !AUTH_MARKER.test(text)
}

// A preview is not a parser. Require the actual typed input to round-trip
// through the shared audit extractor without redaction, truncation or loss.
// The caller also requires the extractor's complete and duplicate-free flags.
export function exactPreview(bytes: Buffer, header: unknown, preview: string | undefined): boolean {
  if (!preview || typeof header !== 'string' || !BODY_TYPE.test(header.trim())) return false
  try {
    const text = utf8.decode(bytes)
    if (header.trim().toLowerCase().startsWith(FORM)) {
      const names = new Set<string>()
      const decoded: string[] = []
      for (const pair of text.split('&')) {
        const eq = pair.indexOf('=')
        const key = pair.slice(0, eq)
        if (eq < 1 || !field(key, names)) return false
        const value = decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, ' '))
        if (!simple(value) || value.includes('+')) return false
        decoded.push(key + '=' + value)
      }
      return decoded.join('&') === preview
    }

    // Node 26 exposes the original JSON primitive token. Comparing just two
    // parsed objects would silently accept a rounded ID or amount.
    let exact = true
    const parsed = JSON.parse(text, (_key: string, value: unknown, context: { source?: string }) => {
      if (typeof value === 'number') {
        if (context.source !== String(value) || !Number.isFinite(value) ||
            (Number.isInteger(value) && !Number.isSafeInteger(value))) exact = false
      } else if (typeof value === 'string') {
        if (!simple(value)) exact = false
      } else if (value && typeof value === 'object' && !Array.isArray(value)) {
        const names = new Set<string>()
        if (!Object.keys(value).every(key => field(key, names))) exact = false
      }
      return value
    })
    return exact && parsed !== null && typeof parsed === 'object' && JSON.stringify(parsed) === preview
  } catch {
    return false
  }
}
