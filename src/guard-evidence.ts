import { isAuthUrl, isSensitiveKey, sanitizeUrl, type SecretVault } from './redact.ts'

// The generic audit sanitizer intentionally retains ordinary path segments
// and replaces query values with type hints. Neither a credential route nor
// a lossy template is evidence for an exact protected operation. Use the
// same boundary for proxy, referring page, CDP navigation and shot metadata.
export function guardedTarget(raw: URL | string | null, vault?: SecretVault) {
  const url = typeof raw === 'string' ? URL.parse(raw) : raw
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.search || url.hash || isAuthUrl(url) || !/^\/[a-z0-9._~/-]*$/i.test(url.pathname)) return
  const parts = url.pathname.slice(1).split('/')
  for (const [i, segment] of parts.entries()) {
    if (isSensitiveKey(segment) || isSensitiveKey(segment.split('.')[0])) return
    if (i + 1 < parts.length && /(?:^|[-_.])(?:verify|verification|challenge|reset|activate|recover|magic-link|ticket)(?:$|[-_.])/i.test(segment)) return
  }
  const safe = sanitizeUrl(url)
  if (safe.url !== url.href || safe.path !== url.pathname || safe.authority !== url.host || vault?.scrub(safe.url).count) return
  return safe
}
