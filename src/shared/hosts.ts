import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

export type ParsedHostPattern = {
  raw: string;
  negated: boolean;
  wildcard: boolean;
  base: string;
  labels: number;
  score: number;
  canonical: string;
};

const LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const ASCII_RE = /^[\x21-\x7e]+$/;

/**
 * Normalize a hostname or IP literal for deterministic host/ceiling matching.
 * - Rejects whitespace, empty strings, leading dots, consecutive dots (`..`), or multiple trailing dots.
 * - Strips at most one trailing dot (FQDN form).
 * - Preserves valid IPv4 and bracketed IPv6 literals.
 * - Converts IDN domains to lowercase ASCII punycode unless `asciiOnly` is true (wire validation).
 */
export function normalizeHostname(raw: string, opts?: { asciiOnly?: boolean }): string | null {
  if (typeof raw !== 'string' || !raw || /\s/.test(raw)) return null;
  if (opts?.asciiOnly && !ASCII_RE.test(raw)) return null;

  if (raw.startsWith('[') || raw.endsWith(']')) {
    if (!raw.startsWith('[') || !raw.endsWith(']')) return null;
    const inner = raw.slice(1, -1).toLowerCase();
    if (isIP(inner) !== 6) return null;
    return URL.parse(`http://[${inner}]/`)?.hostname ?? null;
  }

  if (raw.startsWith('.') || raw.includes('..')) return null;
  const trimmed = raw.endsWith('.') ? raw.slice(0, -1) : raw;
  if (!trimmed || trimmed.endsWith('.')) return null;

  if (isIP(trimmed) === 4) return trimmed;
  if (trimmed.includes(':')) return null;

  const ascii = domainToASCII(trimmed).toLowerCase();
  if (!ascii || ascii.length > 253 || ascii.startsWith('.') || ascii.endsWith('.') || ascii.includes('..')) return null;
  const parts = ascii.split('.');
  if (!parts.every(label => LABEL_RE.test(label))) return null;
  return ascii;
}

/**
 * Parse a host rule:
 * - Exact host: `example.com` (score = labels * 2 + 1)
 * - Wildcard subdomain: `*.example.com` (matches strict subdomains only, never apex; score = labels * 2)
 * - Optional `!` allow-exception prefix when `allowNegated` is true (e.g. `!lfshare.sharepoint.com`, `!*.lfshare.sharepoint.com`)
 */
export function parseHostPattern(
  raw: string,
  opts?: { allowNegated?: boolean; allowIp?: boolean; asciiOnly?: boolean; requireDot?: boolean },
): ParsedHostPattern | null {
  if (typeof raw !== 'string' || !raw || /\s/.test(raw)) return null;
  let rest = raw;
  let negated = false;
  if (rest.startsWith('!')) {
    if (!opts?.allowNegated) return null;
    negated = true;
    rest = rest.slice(1);
    if (!rest || rest.startsWith('!')) return null;
  }

  let wildcard = false;
  if (rest.startsWith('*.')) {
    wildcard = true;
    rest = rest.slice(2);
    if (!rest || rest.startsWith('*') || rest.startsWith('.')) return null;
  } else if (rest.includes('*')) {
    return null;
  }

  const base = normalizeHostname(rest, { asciiOnly: opts?.asciiOnly });
  if (!base) return null;

  const isIpLiteral = base.startsWith('[') || isIP(base) !== 0;
  if (wildcard) {
    if (isIpLiteral || !base.includes('.')) return null;
  } else {
    if (isIpLiteral && !opts?.allowIp) return null;
    if (!isIpLiteral && opts?.requireDot && !base.includes('.')) return null;
  }

  const labels = isIpLiteral ? 1 : base.split('.').length;
  const score = labels * 2 + (wildcard ? 0 : 1);
  return {
    raw,
    negated,
    wildcard,
    base,
    labels,
    score,
    canonical: `${negated ? '!' : ''}${wildcard ? '*.' : ''}${base}`,
  };
}

export function isValidDisallowRule(raw: string, opts?: { asciiOnly?: boolean }): boolean {
  return parseHostPattern(raw, {
    allowNegated: true,
    allowIp: false,
    asciiOnly: opts?.asciiOnly,
    requireDot: true,
  }) !== null;
}

export function isValidBrowserHostPattern(raw: string, opts?: { asciiOnly?: boolean }): boolean {
  return parseHostPattern(raw, {
    allowNegated: false,
    allowIp: true,
    asciiOnly: opts?.asciiOnly,
  }) !== null;
}

export function matchesParsedPattern(p: ParsedHostPattern, normalizedHost: string): boolean {
  if (p.wildcard) return normalizedHost.endsWith(`.${p.base}`);
  return normalizedHost === p.base;
}

export function matchesHostPattern(pattern: string, rawHost: string): boolean {
  const host = normalizeHostname(rawHost);
  if (!host) return false;
  const parsed = parseHostPattern(pattern, { allowNegated: false, allowIp: true });
  return parsed ? matchesParsedPattern(parsed, host) : false;
}

export function matchesAnyHost(patterns: readonly string[], rawHost: string): boolean {
  if (!patterns.length) return false;
  const host = normalizeHostname(rawHost);
  if (!host) return false;
  for (const pat of patterns) {
    const parsed = parseHostPattern(pat, { allowNegated: false, allowIp: true });
    if (parsed && matchesParsedPattern(parsed, host)) return true;
  }
  return false;
}

/**
 * Evaluate deployment disallow rules against a hostname.
 * Precedence:
 * - Longest-suffix / most-specific rule wins (`score = labels * 2 + (exact ? 1 : 0)`).
 * - On an exact specificity tie between allow (`!`) and deny, deny wins (fail closed).
 * - Invalid/malformed hostnames fail closed (`true`).
 */
export function isDisallowedHost(rules: readonly string[], rawHost: string): boolean {
  if (!rules.length) return false;
  const host = normalizeHostname(rawHost);
  if (!host) return true;

  let bestScore = -1;
  let bestDeny = false;
  for (const rule of rules) {
    const parsed = parseHostPattern(rule, { allowNegated: true, allowIp: false });
    if (!parsed || !matchesParsedPattern(parsed, host)) continue;
    if (parsed.score > bestScore) {
      bestScore = parsed.score;
      bestDeny = !parsed.negated;
    } else if (parsed.score === bestScore && !parsed.negated) {
      bestDeny = true;
    }
  }
  return bestDeny;
}

/**
 * Pattern coverage check (consistent with RollForward's `covers(pattern, host)`):
 * - Exact covers exact.
 * - `*.example.com` covers `a.example.com`, `*.sub.example.com`, and `*.example.com`, never apex `example.com`.
 */
export function coversHostPattern(outer: string, inner: string): boolean {
  const a = parseHostPattern(outer, { allowNegated: false, allowIp: true });
  const b = parseHostPattern(inner, { allowNegated: false, allowIp: true });
  if (!a || !b) return false;
  if (!a.wildcard) return !b.wildcard && a.base === b.base;
  if (b.wildcard && b.base === a.base) return true;
  return b.base.endsWith(`.${a.base}`);
}
