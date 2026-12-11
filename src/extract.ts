import zlib from 'node:zlib'
import {
  MAX_PREFIX_BYTES,
  extractSemanticWithBody,
  type Completeness,
  type SemanticAction,
} from './shared/classify.ts'

export {
  DESC_V,
  EXTRACTOR_V,
  MAX_PREFIX_BYTES,
  SAFE_METHODS,
  buildScrubbedBodyPreview,
  canonicalizeTargetPath,
  decodePathSegmentsStrict,
  decodeUtf8Prefix,
  effectiveAuthority,
  hasBinaryMagic,
  hasDeclaredJsonValuePrefix,
  hasJsonOrIndeterminatePrefix,
  isBinaryContentType,
  isPlainRecord,
  isStructuredBody,
  normalizeContentType,
  parseSemanticMethods,
  prepareExtractBody,
  type Completeness,
  type PreparedExtractBody,
  type SafeRequestProjection as SharedSafeRequestProjection,
  type SemanticAction,
  type SemanticMethodInfo,
} from './shared/classify.ts'

export type BodyOmittedReason =
  | 'live'
  | 'auth-url'
  | 'binary'
  | 'budget'
  | 'encoded'

export type DecompressResult = {
  ok: boolean
  buf: Buffer
  decodeComplete: boolean
  decode: 'complete' | 'truncated' | 'error' | 'none'
  truncated: boolean
  reason?: string
}

const SYNC_CODECS: Record<string, (buf: Buffer, opts: zlib.ZlibOptions | zlib.BrotliOptions) => Buffer> = Object.assign(
  Object.create(null),
  {
    gzip: zlib.gunzipSync,
    'x-gzip': zlib.gunzipSync,
    deflate: zlib.inflateSync,
    br: zlib.brotliDecompressSync,
  },
)

function extractPartialDecompressedPrefix(
  fn: (buf: Buffer, opts?: any) => Buffer,
  flush: number,
  rawBuf: Buffer,
  maxBytes: number,
): Buffer {
  let lo = 0
  let hi = rawBuf.length
  let best = Buffer.alloc(0)
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    try {
      const out = fn(rawBuf.subarray(0, mid), { maxOutputLength: maxBytes, finishFlush: flush })
      if (out.length > best.length) best = out
      if (out.length >= 4096) break
      lo = mid + 1
    } catch (err: any) {
      if (err?.code === 'ERR_BUFFER_TOO_LARGE') hi = mid - 1
      else lo = mid + 1
    }
  }
  return best
}

export function decompressPrefix(
  rawBuf: Buffer,
  contentEncoding: string | undefined,
  bodyComplete: boolean,
  maxBytes = MAX_PREFIX_BYTES,
): DecompressResult {
  if (rawBuf.length === 0) {
    return { ok: true, buf: rawBuf, decodeComplete: bodyComplete, decode: 'none', truncated: !bodyComplete }
  }
  const encodings = (contentEncoding ?? '')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(s => s && s !== 'identity')
  if (encodings.length === 0) {
    const within = rawBuf.length <= maxBytes
    return {
      ok: true,
      buf: rawBuf.subarray(0, maxBytes),
      decodeComplete: bodyComplete && within,
      decode: bodyComplete && within ? 'complete' : 'truncated',
      truncated: !bodyComplete || !within,
    }
  }
  if (encodings.length !== 1 || !Object.hasOwn(SYNC_CODECS, encodings[0])) {
    return { ok: false, buf: Buffer.alloc(0), decodeComplete: false, decode: 'error', truncated: false, reason: 'encoded' }
  }
  const enc = encodings[0]
  const fn = SYNC_CODECS[enc]
  const flush = enc === 'br' ? zlib.constants.BROTLI_OPERATION_FLUSH : zlib.constants.Z_SYNC_FLUSH
  try {
    const buf = fn(rawBuf, bodyComplete ? { maxOutputLength: maxBytes } : { maxOutputLength: maxBytes, finishFlush: flush })
    return {
      ok: true,
      buf,
      decodeComplete: bodyComplete,
      decode: bodyComplete ? 'complete' : 'truncated',
      truncated: !bodyComplete,
    }
  } catch (err: any) {
    if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
      const partial = extractPartialDecompressedPrefix(fn, flush, rawBuf, maxBytes)
      return {
        ok: true,
        buf: partial,
        decodeComplete: false,
        decode: 'truncated',
        truncated: true,
        reason: 'encoded-prefix-limit',
      }
    }
    return { ok: false, buf: Buffer.alloc(0), decodeComplete: false, decode: 'error', truncated: false, reason: 'encoded' }
  }
}

export type ExtractInput = {
  url: URL
  sanitizedPath: string
  method: string
  effectiveMethod: string
  kind: 'http' | 'upgrade'
  hdr?: Record<string, string>
  rawHeaders: Record<string, string | string[] | undefined>
  reqType?: string
  decodedBuf?: Buffer
  decodeResult?: DecompressResult
  bodyComplete: boolean
  transport: 'complete' | 'truncated' | 'not-read'
  transportReasons?: string[]
  isWrite: boolean
  isAuth: boolean
  isLive: boolean
  extraScrub?: (s: string) => string
}

export type ExtractOutput = {
  actions: SemanticAction[]
  bodyPreview?: string
  dupKeys?: true
  completeness: Completeness
  decodeComplete: boolean
  reqTrunc?: true
  reqOmitted?: BodyOmittedReason
}

export function extractSemantic(input: ExtractInput): ExtractOutput {
  const reasons: string[] = [...(input.transportReasons ?? [])]

  if (input.kind === 'upgrade') {
    return {
      actions: [{ family: 'upgrade', op: 'upgrade:websocket', resource: input.sanitizedPath, coverage: 'complete' }],
      completeness: { transport: 'not-read', decode: 'none', extract: 'complete', ...(reasons.length && { reasons }) },
      decodeComplete: true,
    }
  }

  try {
    const inputBuf = input.decodedBuf ?? Buffer.alloc(0)
    const hadBody = inputBuf.length > 0
    const omitBody = input.isLive || input.isAuth
    const rawBuf = omitBody ? Buffer.alloc(0) : inputBuf
    const decodeRes = input.decodeResult
    const decodeStatus: Completeness['decode'] = omitBody
      ? 'none'
      : (decodeRes?.decode ?? (rawBuf.length ? (input.bodyComplete ? 'complete' : 'truncated') : 'none'))
    const decodeComplete = omitBody ? true : (decodeRes ? decodeRes.decodeComplete : input.bodyComplete)

    if (decodeRes?.reason && !reasons.includes(decodeRes.reason)) reasons.push(decodeRes.reason)
    const rawEnc = typeof input.rawHeaders?.['content-encoding'] === 'string' ? input.rawHeaders['content-encoding'].trim().toLowerCase() : ''
    const hasNonIdentityEnc = Boolean(rawEnc && rawEnc !== 'identity')
    if (
      ((!omitBody && rawBuf.length === 0 && decodeRes && decodeRes.ok && decodeRes.decode === 'truncated') ||
       (hasNonIdentityEnc && input.transport === 'truncated' && inputBuf.length === 0)) &&
      !reasons.includes('encoded-prefix-uninspected')
    ) {
      reasons.push('encoded-prefix-uninspected')
    }
    if (input.isAuth && !reasons.includes('auth-url')) reasons.push('auth-url')
    if (input.isLive && !reasons.includes('live')) reasons.push('live')

    if (!omitBody && decodeRes && !decodeRes.ok) {
      const actions: SemanticAction[] = input.isWrite
        ? [{ family: 'rest', op: `rest:${input.effectiveMethod}`, resource: input.sanitizedPath, coverage: 'unknown' }]
        : []
      return {
        actions,
        completeness: { transport: input.transport, decode: 'error', extract: 'none', ...(reasons.length && { reasons }) },
        decodeComplete: false,
        reqOmitted: 'encoded',
      }
    }

    const hasBody = rawBuf.length > 0
    const effectiveBodyComplete = input.bodyComplete && decodeComplete

    const { output: shared, body } = extractSemanticWithBody({
      url: input.url,
      sanitizedPath: input.sanitizedPath,
      method: input.method,
      effectiveMethod: input.effectiveMethod,
      kind: input.kind,
      surface: 'browser',
      hdr: input.hdr,
      rawHeaders: input.rawHeaders,
      reqType: input.reqType,
      decodedBuf: rawBuf,
      bodyComplete: effectiveBodyComplete,
      transport: input.transport,
      transportReasons: reasons,
      isWrite: input.isWrite,
      isLive: input.isLive,
      includePreview: !omitBody,
      previewMaxBytes: 2048,
      extraScrub: input.extraScrub,
    })

    let reqTrunc: true | undefined
    let reqOmitted: BodyOmittedReason | undefined
    if (input.isWrite && (hadBody || input.isLive || input.isAuth)) {
      if (input.isLive) reqOmitted = 'live'
      else if (input.isAuth) reqOmitted = 'auth-url'
      else if (body.isBinary) reqOmitted = 'binary'
    }
    if (!omitBody && (!input.bodyComplete || !decodeComplete) && (hasBody || input.transport === 'truncated')) {
      reqTrunc = true
    }

    const outReasons = shared.completeness.reasons ?? []

    return {
      actions: shared.actions,
      ...(!omitBody && shared.bodyPreview !== undefined && { bodyPreview: shared.bodyPreview }),
      ...(shared.dupKeys && { dupKeys: true as const }),
      completeness: {
        transport: input.transport,
        decode: decodeStatus,
        extract: shared.completeness.extract,
        ...(outReasons.length > 0 && { reasons: outReasons }),
      },
      decodeComplete,
      ...(reqTrunc && { reqTrunc }),
      ...(reqOmitted && { reqOmitted }),
    }
  } catch {
    return {
      actions: input.isWrite
        ? [{ family: 'rest', op: `rest:${input.effectiveMethod}`, resource: input.sanitizedPath, coverage: 'unknown' }]
        : [],
      completeness: {
        transport: input.transport,
        decode: input.decodeResult?.decode ?? 'none',
        extract: 'none',
        reasons: [...reasons, 'extractor-error'],
      },
      decodeComplete: false,
    }
  }
}
