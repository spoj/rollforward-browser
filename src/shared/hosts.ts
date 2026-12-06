import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

export const MAX_DISALLOW_RULES = 2000;

export type ParsedHostPattern = {
  raw: string;
  negated: boolean;
  wildcard: boolean;
  base: string;
  labels: number;
  score: number;
  canonical: string;
};

export type CompiledDisallowRules = {
  empty: boolean;
  exactDeny: ReadonlySet<string>;
  exactAllow: ReadonlySet<string>;
  wildcardDeny: ReadonlySet<string>;
  wildcardAllow: ReadonlySet<string>;
};

const LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const ASCII_RE = /^[\x21-\x7e]+$/;
const FORBIDDEN_HOST_CHAR_RE = /[\s\x00-\x1f\x7f/?#@\\%]/;

/**
 * Normalize a hostname or IP literal for deterministic host/ceiling matching.
 * - Rejects whitespace, control characters, URL delimiters (`/`, `?`, `#`, `@`, `\`), `%`,
 *   empty strings, leading dots, consecutive dots (`..`), or multiple trailing dots.
 * - Strips at most one trailing dot (FQDN form).
 * - Preserves valid IPv4 and bracketed IPv6 literals.
 * - Converts IDN domains to lowercase ASCII punycode unless `asciiOnly` is true (wire validation).
 */
export function normalizeHostname(raw: string, opts?: { asciiOnly?: boolean }): string | null {
  if (typeof raw !== 'string' || !raw || FORBIDDEN_HOST_CHAR_RE.test(raw)) return null;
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
  opts?: {
    allowNegated?: boolean;
    allowIp?: boolean;
    asciiOnly?: boolean;
    requireDot?: boolean;
    allowSingleLabelWildcard?: boolean;
  },
): ParsedHostPattern | null {
  if (typeof raw !== 'string' || !raw || FORBIDDEN_HOST_CHAR_RE.test(raw)) return null;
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
    if (isIpLiteral || (!opts?.allowSingleLabelWildcard && !base.includes('.'))) return null;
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

export function parseHardExceptPattern(raw: string, opts?: { asciiOnly?: boolean }): ParsedHostPattern | null {
  return parseHostPattern(raw, {
    allowNegated: false,
    allowIp: true,
    asciiOnly: opts?.asciiOnly,
    allowSingleLabelWildcard: true,
  });
}

export function validateHardExceptPattern(raw: string, opts?: { asciiOnly?: boolean }): boolean {
  return parseHardExceptPattern(raw, opts) !== null;
}

export function isValidBrowserHostPattern(raw: string, opts?: { asciiOnly?: boolean }): boolean {
  return parseHardExceptPattern(raw, opts) !== null;
}

export function matchesParsedPattern(p: ParsedHostPattern, normalizedHost: string): boolean {
  if (p.wildcard) {
    if (normalizedHost.startsWith('[') || isIP(normalizedHost) !== 0) return false;
    return normalizedHost.endsWith(`.${p.base}`);
  }
  return normalizedHost === p.base;
}

export function matchesHostPattern(pattern: string, rawHost: string): boolean {
  const host = normalizeHostname(rawHost);
  if (!host) return false;
  const parsed = parseHardExceptPattern(pattern);
  return parsed ? matchesParsedPattern(parsed, host) : false;
}

export function matchesAnyHost(patterns: readonly string[], rawHost: string): boolean {
  if (!patterns.length) return false;
  const host = normalizeHostname(rawHost);
  if (!host) return false;
  for (const pat of patterns) {
    const parsed = parseHardExceptPattern(pat);
    if (parsed && matchesParsedPattern(parsed, host)) return true;
  }
  return false;
}

export function hostMatchesHardExcept(rawHost: string, patterns: readonly string[]): boolean {
  return matchesAnyHost(patterns, rawHost);
}

/**
 * Compile deployment disallow rules once into exact and wildcard lookup sets so per-request
 * evaluation runs in O(labels) while preserving longest-suffix specificity and deny-on-tie.
 */
export function compileDisallowRules(rules: readonly string[]): CompiledDisallowRules {
  const exactDeny = new Set<string>();
  const exactAllow = new Set<string>();
  const wildcardDeny = new Set<string>();
  const wildcardAllow = new Set<string>();

  for (const rule of rules) {
    const parsed = parseHostPattern(rule, { allowNegated: true, allowIp: false, requireDot: true });
    if (!parsed) continue;
    if (parsed.wildcard) {
      if (parsed.negated) wildcardAllow.add(parsed.base);
      else wildcardDeny.add(parsed.base);
    } else {
      if (parsed.negated) exactAllow.add(parsed.base);
      else exactDeny.add(parsed.base);
    }
  }

  return {
    empty: rules.length === 0,
    exactDeny,
    exactAllow,
    wildcardDeny,
    wildcardAllow,
  };
}

/**
 * Evaluate pre-compiled deployment disallow rules against a hostname in O(labels).
 * Precedence:
 * - Exact match (`score = labels * 2 + 1`) beats every wildcard match (`<= (labels - 1) * 2`).
 * - Longest matching parent wildcard suffix wins.
 * - On an exact specificity tie between allow (`!`) and deny, deny wins (fail closed).
 * - Invalid/malformed hostnames fail closed (`true`) when rules are non-empty.
 */
export function isHostDisallowedCompiled(rawHost: string, compiled: CompiledDisallowRules): boolean {
  if (compiled.empty) return false;
  const host = normalizeHostname(rawHost);
  if (!host) return true;

  if (compiled.exactDeny.has(host)) return true;
  if (compiled.exactAllow.has(host)) return false;

  if (host.startsWith('[') || isIP(host) !== 0) return false;

  let dot = host.indexOf('.');
  while (dot !== -1) {
    const suffix = host.slice(dot + 1);
    if (!suffix.includes('.')) break;
    if (compiled.wildcardDeny.has(suffix)) return true;
    if (compiled.wildcardAllow.has(suffix)) return false;
    dot = host.indexOf('.', dot + 1);
  }

  return false;
}

const compiledDisallowCache = new WeakMap<readonly string[], CompiledDisallowRules>();

/**
 * Evaluate deployment disallow rules against a hostname.
 * Precedence:
 * - Longest-suffix / most-specific rule wins (`score = labels * 2 + (exact ? 1 : 0)`).
 * - On an exact specificity tie between allow (`!`) and deny, deny wins (fail closed).
 * - Invalid/malformed hostnames fail closed (`true`).
 */
export function isDisallowedHost(rules: readonly string[], rawHost: string): boolean {
  if (!rules.length) return false;
  let compiled: CompiledDisallowRules;
  if (Object.isFrozen(rules)) {
    const cached = compiledDisallowCache.get(rules);
    if (cached) {
      compiled = cached;
    } else {
      compiled = compileDisallowRules(rules);
      compiledDisallowCache.set(rules, compiled);
    }
  } else {
    compiled = compileDisallowRules(rules);
  }
  return isHostDisallowedCompiled(rawHost, compiled);
}

/**
 * Pattern coverage check (consistent with RollForward's `covers(pattern, host)`):
 * - Exact covers exact.
 * - `*.example.com` covers `a.example.com`, `*.sub.example.com`, and `*.example.com`, never apex `example.com`.
 */
export function coversHostPattern(outer: string, inner: string): boolean {
  const a = parseHardExceptPattern(outer);
  const b = parseHardExceptPattern(inner);
  if (!a || !b) return false;
  if (!a.wildcard) return !b.wildcard && a.base === b.base;
  if (b.base.startsWith('[') || isIP(b.base) !== 0) return false;
  if (b.wildcard && b.base === a.base) return true;
  return b.base.endsWith(`.${a.base}`);
}
