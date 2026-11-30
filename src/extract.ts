import zlib from 'node:zlib'
import {
  isDataLikeKey,
  isSensitiveValue,
  parseJsonSafe,
  scrubStructuralKey,
  scrubText,
  truncateUtf8HeadTail,
} from './shared/redact.ts'
import {
  E1_MUTATING_FORM_COMMANDS,
  MAX_PREFIX_BYTES,
  computeTargetDigest,
  decodeUtf8Prefix,
  extractSemantic as sharedExtractSemantic,
  type Completeness,
  type SemanticAction,
} from './shared/classify.ts'

export {
  DESC_V,
  E1_MUTATING_FORM_COMMANDS,
  EXTRACTOR_V,
  MAX_PREFIX_BYTES,
  SAFE_METHODS,
  canonicalSqlPayload,
  canonicalTargetPayload,
  classifySqlStatement,
  computeSqlContextDigest,
  computeTargetDigest,
  decodePathSegmentsStrict,
  decodeUtf8Prefix,
  extractSharePointRestSubpath,
  hasBinaryMagic,
  hasIfNoneMatchStar,
  hasStrongIfMatch,
  isBinaryContentType,
  normalizeContentType,
  parseSemanticMethods,
  validateSharePointDeleteIds,
  type Completeness,
  type SafeRequestProjection as SharedSafeRequestProjection,
  type SemanticAction,
  type SemanticMethodInfo,
  type SqlClassification,
} from './shared/classify.ts'

export type BodyOmittedReason =
  | 'live'
  | 'auth-url'
  | 'binary'
  | 'budget'
  | 'encoded'
  | 'timeout'
  | 'policy-profile'

export type GraphqlOp = 'query' | 'mutation' | 'subscription' | 'mixed' | 'persisted'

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
  } catch {
    return { ok: false, buf: Buffer.alloc(0), decodeComplete: false, decode: 'error', truncated: false, reason: 'encoded' }
  }
}

const GQL_STRIP_RE = /"""(?:\\"""|[\s\S])*?"""|"(?:\\.|[^"\\])*"|#[^\r\n]*/g
const GQL_TOP_HEADER_RE = /\b(?:(fragment)\b|(query|mutation|subscription)(?:\s+([A-Za-z_]\w*))?)/g

export function classifyGraphqlQuery(
  query: string,
  operationName?: string,
): { op: GraphqlOp; opNames: string[]; opKinds: string[] } {
  const stripped = query.replace(GQL_STRIP_RE, ' ')
  const ops: Array<{ kind: 'query' | 'mutation' | 'subscription'; name?: string }> = []
  let depth = 0
  let pDepth = 0
  let headerStart = 0

  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i]
    if (ch === '(') { pDepth++; continue }
    if (ch === ')') { if (pDepth > 0) pDepth--; continue }
    if (pDepth > 0) continue
    if (ch === '{') {
      if (depth === 0) {
        const hdr = stripped.slice(headerStart, i)
        let match: RegExpExecArray | null
        let isFrag = false
        let kind: 'query' | 'mutation' | 'subscription' = 'query'
        let name: string | undefined
        GQL_TOP_HEADER_RE.lastIndex = 0
        while ((match = GQL_TOP_HEADER_RE.exec(hdr))) {
          if (match[1]) { isFrag = true; break }
          if (match[2]) {
            kind = match[2] as 'query' | 'mutation' | 'subscription'
            name = match[3]
            break
          }
        }
        if (!isFrag) ops.push({ kind, name })
      }
      depth++
    } else if (ch === '}') {
      if (depth > 0) depth--
      if (depth === 0) headerStart = i + 1
    }
  }

  const opNames = ops.map(o => o.name ?? '<anonymous>')
  const opKinds = ops.map(o => o.kind)
  if (ops.length === 0) return { op: 'mixed', opNames, opKinds }
  if (operationName) {
    const matches = ops.filter(o => o.name === operationName)
    return { op: matches.length === 1 ? matches[0].kind : 'mixed', opNames, opKinds }
  }
  return { op: ops.length === 1 ? ops[0].kind : 'mixed', opNames, opKinds }
}

const SOAP_BODY_OPEN_RE = /<(?:[\w.-]+:)?Body(?:\s[^<>]*)?>/i
const SOAP_BODY_CHILD_RE = /<([\w.:-]+)/y

export function extractSoapBodyRoot(xml: string): string | undefined {
  const open = SOAP_BODY_OPEN_RE.exec(xml)
  if (!open) return undefined
  let pos = open.index + open[0].length
  const len = xml.length
  while (pos < len) {
    const ch = xml.charCodeAt(pos)
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      pos++
      continue
    }
    if (xml.startsWith('<!--', pos)) {
      const end = xml.indexOf('-->', pos + 4)
      if (end === -1) return undefined
      pos = end + 3
      continue
    }
    break
  }
  SOAP_BODY_CHILD_RE.lastIndex = pos
  return SOAP_BODY_CHILD_RE.exec(xml)?.[1]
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
}

export type ExtractOutput = {
  actions: SemanticAction[]
  bodyShape?: Record<string, string>
  graphqlOp?: GraphqlOp
  dupKeys?: true
  completeness: Completeness
  decodeComplete: boolean
  reqTrunc?: true
  reqOmitted?: BodyOmittedReason
}

const STRUCT_IDENT_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,47}$/
const E1_CONTROL_ID_RE = /^[A-Za-z0-9_.-]{1,32}$/
const GQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]{0,47}$/

function validateStructuralIdent(val: unknown, pattern: RegExp, allowNumeric = false): string | undefined {
  if (typeof val !== 'string' || !val) return undefined
  if (!pattern.test(val) || isSensitiveValue(val)) return undefined
  if (!allowNumeric && isDataLikeKey(val)) return undefined
  return val
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v))
}

function hasNestedE1FormName(node: Record<string, unknown>, depth = 0): boolean {
  if (typeof node.formName === 'string') return true
  if (depth >= 4) return false
  return (
    (isPlainRecord(node.formRequest) && hasNestedE1FormName(node.formRequest, depth + 1)) ||
    (isPlainRecord(node.actionRequest) && hasNestedE1FormName(node.actionRequest, depth + 1))
  )
}

function classifyBrowserE1BodyShape(
  obj: Record<string, unknown>,
  input: ExtractInput,
  defaultCov: SemanticAction['coverage'],
): SemanticAction {
  const details: Record<string, unknown> = {}
  const containers: Record<string, unknown>[] = []
  let malformedE1Action = false
  const collectContainers = (node: Record<string, unknown>, depth: number) => {
    containers.push(node)
    for (const subKey of ['actionRequest', 'formRequest'] as const) {
      if (subKey in node && node[subKey] !== undefined) {
        if (depth < 4 && isPlainRecord(node[subKey])) {
          collectContainers(node[subKey] as Record<string, unknown>, depth + 1)
        } else {
          malformedE1Action = true
        }
      }
    }
  }
  collectContainers(obj, 0)

  const formNames: string[] = []
  const scalarActions: string[] = []
  const allRawActions: unknown[] = []
  let sawFormActions = false
  let verIdent: string | undefined
  let targetTypeIdent: string | undefined
  let dsTypeIdent: string | undefined

  for (const c of containers) {
    for (const fk of ['formName', 'targetName'] as const) {
      if (fk in c && c[fk] !== undefined && c[fk] !== null) {
        if (typeof c[fk] === 'string' && (c[fk] as string).trim()) {
          const ident = validateStructuralIdent(c[fk], STRUCT_IDENT_RE)
          if (ident) formNames.push(ident)
          else malformedE1Action = true
        } else {
          malformedE1Action = true
        }
      }
    }
    if (!verIdent) verIdent = validateStructuralIdent(c.version, STRUCT_IDENT_RE)
    if (!targetTypeIdent) targetTypeIdent = validateStructuralIdent(c.targetType, STRUCT_IDENT_RE)
    if (!dsTypeIdent) dsTypeIdent = validateStructuralIdent(c.dataServiceType, STRUCT_IDENT_RE)

    for (const ak of ['action', 'formServiceAction'] as const) {
      if (ak in c && c[ak] !== undefined && c[ak] !== null) {
        if (typeof c[ak] === 'string' && (c[ak] as string).trim()) {
          scalarActions.push((c[ak] as string).trim())
        } else {
          malformedE1Action = true
        }
      }
    }

    if ('formActions' in c && c.formActions !== undefined) {
      sawFormActions = true
      if (Array.isArray(c.formActions)) {
        for (const a of c.formActions) allRawActions.push(a)
      } else {
        malformedE1Action = true
      }
    }
  }

  const uniqueForms = [...new Set(formNames)]
  if (uniqueForms.length > 1) malformedE1Action = true
  const formIdent = uniqueForms.length === 1 ? uniqueForms[0] : undefined
  if (formIdent) details.formName = formIdent
  if (verIdent) details.version = verIdent

  const conflictingActions = new Set(scalarActions.map(s => s.toUpperCase())).size > 1
  const rawAction = scalarActions[0]
  const actIdent = validateStructuralIdent(rawAction, /^[A-Za-z][A-Za-z0-9_-]{0,23}$/)
  if (rawAction && !actIdent) malformedE1Action = true
  if (actIdent) details.action = actIdent
  if (targetTypeIdent) details.targetType = targetTypeIdent
  if (dsTypeIdent) details.dataServiceType = dsTypeIdent

  let hasMutatingFormAction = false
  if (sawFormActions) {
    const emitted: Array<Record<string, string>> = []
    for (let i = 0; i < allRawActions.length; i++) {
      const a = allRawActions[i]
      if (!isPlainRecord(a)) {
        malformedE1Action = true
        if (i < 32) emitted.push({ command: 'unknown' })
        continue
      }
      const item: Record<string, string> = {}
      const rawCmd = a.command
      if (typeof rawCmd !== 'string' || !rawCmd.trim()) {
        malformedE1Action = true
      } else {
        const trimmedCmd = rawCmd.trim()
        if (rawCmd !== trimmedCmd) malformedE1Action = true
        if (E1_MUTATING_FORM_COMMANDS.has(trimmedCmd.toLowerCase())) hasMutatingFormAction = true
        const cmd = validateStructuralIdent(trimmedCmd, STRUCT_IDENT_RE)
        if (cmd) item.command = cmd
        else malformedE1Action = true
      }
      const cid = validateStructuralIdent(a.controlID, E1_CONTROL_ID_RE, true)
      if (cid) item.controlID = cid
      if (i < 32) emitted.push(item)
    }
    details.formActions = emitted
    if (hasMutatingFormAction) details.hasMutatingFormAction = true
    if (allRawActions.length > 32) details.formActionsTruncated = true
  }

  const mutates = hasMutatingFormAction || scalarActions.some(a => ['W', 'C', 'U', 'D'].includes(a.toUpperCase()))
  let unattributedMutation = false
  if (mutates) {
    if (formIdent) details.mutatingForms = [formIdent]
    else unattributedMutation = true
  }
  if (malformedE1Action) details.malformedE1Action = true
  if (conflictingActions) details.conflictingActions = true
  if (unattributedMutation) details.unattributedMutation = true

  if (input.isWrite) {
    details.targetDigest = computeTargetDigest({
      surface: 'browser',
      host: input.url.hostname,
      port: input.url.port,
      scheme: input.url.protocol.replace(/:$/, ''),
      rawPathname: input.url.pathname,
      rawSearch: input.url.search,
      resourceId: formIdent,
    })
  }

  return {
    family: 'e1-ais',
    op: actIdent ? `ais:${actIdent}` : `ais:${input.effectiveMethod}`,
    resource: formIdent ?? input.sanitizedPath,
    ...(Object.keys(details).length && { details }),
    coverage: defaultCov,
  }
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

    // Delegate shared core classification (ambiguous path encoding, SharePoint, /jderest/ E1 AIS,
    // binary/UTF-8/JSON parsing, bodyShape, dupKeys, REST fallback).
    const shared = sharedExtractSemantic({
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
    })

    const sharedReasons = shared.completeness.reasons ?? []
    const isBinary = sharedReasons.includes('binary') || sharedReasons.includes('multipart') || sharedReasons.includes('invalid-utf8')
    const dupKeys = shared.dupKeys === true
    const fullyIntact = effectiveBodyComplete && !dupKeys
    const defaultCov: SemanticAction['coverage'] = fullyIntact ? 'complete' : 'partial'

    let actions = shared.actions
    let extractStatus = shared.completeness.extract
    let graphqlOp: GraphqlOp | undefined
    const outReasons = [...sharedReasons]

    // Browser-only classifiers run only when shared fell through to generic REST or empty actions.
    const isGenericFallback =
      actions.length === 0 ||
      (actions.length === 1 && actions[0].family === 'rest' && actions[0].op !== 'ambiguous_path_encoding')

    if (isGenericFallback && !omitBody) {
      const decodedText = hasBody && !isBinary ? decodeUtf8Prefix(rawBuf, !effectiveBodyComplete) ?? undefined : undefined
      const parsed = decodedText !== undefined ? parseJsonSafe(decodedText) : undefined
      const parsedJson = parsed?.ok ? parsed.value : undefined
      const obj = parsed?.ok && parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)
        ? (parsedJson as Record<string, unknown>)
        : undefined
      const lowerPath = input.url.pathname.toLowerCase()

      // 1. Body-shape E1 AIS detection (non-/jderest/ paths)
      const isE1Shape = Boolean(
        obj &&
        hasNestedE1FormName(obj) &&
        (Array.isArray(obj.formActions) || typeof obj.formServiceAction === 'string' || 'actionRequest' in obj || 'formRequest' in obj),
      )

      if (isE1Shape && obj) {
        actions = [classifyBrowserE1BodyShape(obj, input, defaultCov)]
        extractStatus = fullyIntact ? 'complete' : 'partial'
      }

      // 2. GraphQL
      else if (
        lowerPath.includes('/graphql') ||
        (obj && (typeof obj.query === 'string' || (obj.extensions && typeof obj.extensions === 'object' && 'persistedQuery' in (obj.extensions as Record<string, unknown>)))) ||
        (Array.isArray(parsedJson) && parsedJson.length > 0 && parsedJson.every(item => isPlainRecord(item) && ('query' in item || 'extensions' in item)))
      ) {
        const allItems = Array.isArray(parsedJson) ? parsedJson : obj ? [obj] : []
        const batchTruncated = allItems.length > 16
        if (batchTruncated) outReasons.push('batch-truncated')
        const gqlActions: SemanticAction[] = []
        const opsSeen: GraphqlOp[] = []

        for (let idx = 0; idx < allItems.length; idx++) {
          const rawItem = allItems[idx]
          if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
            opsSeen.push('mixed')
            if (idx < 16) {
              gqlActions.push({ family: 'graphql', op: 'graphql:mixed', resource: input.sanitizedPath, coverage: 'unknown' })
            }
            continue
          }
          const rec = rawItem as Record<string, unknown>
          const qStr = typeof rec.query === 'string' ? rec.query : undefined
          const opNameRaw = typeof rec.operationName === 'string' ? rec.operationName : undefined
          const hasPersisted = Boolean(rec.extensions && typeof rec.extensions === 'object' && 'persistedQuery' in (rec.extensions as Record<string, unknown>))
          const safeOpName = validateStructuralIdent(opNameRaw, GQL_IDENT_RE)

          let varKeys: string[] | undefined
          if (idx < 16 && rec.variables && typeof rec.variables === 'object' && !Array.isArray(rec.variables)) {
            varKeys = Object.keys(rec.variables as Record<string, unknown>).slice(0, 32).map(k => scrubStructuralKey(k))
          }

          if (!qStr && hasPersisted) {
            opsSeen.push('persisted')
            if (idx < 16) {
              gqlActions.push({
                family: 'graphql',
                op: 'graphql:persisted',
                resource: safeOpName ?? input.sanitizedPath,
                details: { ...(varKeys && { variableKeys: varKeys }) },
                coverage: 'persisted-query-unknown',
              })
            }
            continue
          }
          if (qStr) {
            const res = classifyGraphqlQuery(qStr, opNameRaw)
            const itemOp: GraphqlOp = dupKeys ? 'mixed' : res.op
            opsSeen.push(itemOp)
            if (idx < 16) {
              const safeNames = res.opNames.slice(0, 16).map(n => n === '<anonymous>' ? n : (validateStructuralIdent(n, GQL_IDENT_RE) ?? '<redacted>'))
              const resource = safeOpName ?? (safeNames.length === 1 && safeNames[0] !== '<anonymous>' && safeNames[0] !== '<redacted>' ? safeNames[0] : input.sanitizedPath)
              gqlActions.push({
                family: 'graphql',
                op: `graphql:${itemOp}`,
                resource,
                details: {
                  opNames: safeNames,
                  opKinds: res.opKinds.slice(0, 16),
                  ...(varKeys && { variableKeys: varKeys }),
                },
                coverage: !fullyIntact || itemOp === 'mixed' || batchTruncated ? 'partial' : 'complete',
              })
            }
          } else {
            opsSeen.push('mixed')
            if (idx < 16) {
              gqlActions.push({ family: 'graphql', op: 'graphql:mixed', resource: input.sanitizedPath, coverage: 'unknown' })
            }
          }
        }

        actions = gqlActions
        if (opsSeen.length === 0) {
          graphqlOp = 'mixed'
          extractStatus = 'opaque'
        } else if (opsSeen.includes('persisted')) {
          graphqlOp = opsSeen.every(o => o === 'persisted') ? 'persisted' : 'mixed'
          extractStatus = 'opaque'
        } else if (opsSeen.every(o => o === 'query') && fullyIntact && !batchTruncated) {
          graphqlOp = 'query'
          extractStatus = 'complete'
        } else if (opsSeen.every(o => o === 'mutation')) {
          graphqlOp = 'mutation'
          extractStatus = fullyIntact && !batchTruncated ? 'complete' : 'partial'
        } else if (opsSeen.every(o => o === 'subscription')) {
          graphqlOp = 'subscription'
          extractStatus = fullyIntact && !batchTruncated ? 'complete' : 'partial'
        } else {
          graphqlOp = 'mixed'
          extractStatus = 'partial'
        }
      }

      // 3. SOAP
      else if (
        input.hdr?.soapaction ||
        ((input.reqType === 'text/xml' || input.reqType === 'application/soap+xml' || input.reqType === 'application/xml') &&
          decodedText !== undefined &&
          /<(?:[A-Za-z_][\w.-]*:)?Envelope[\s>]/i.test(decodedText))
      ) {
        const claimedRaw = input.hdr?.soapaction?.replace(/^"(.*)"$/, '$1')
        const bodyRootRaw = decodedText ? extractSoapBodyRoot(decodedText) : undefined
        let soapAction: string | undefined
        if (claimedRaw && !isSensitiveValue(claimedRaw)) {
          const s = truncateUtf8HeadTail(scrubText(claimedRaw).text, 128)
          if (!isSensitiveValue(s)) soapAction = s
        }
        const bodyRoot = validateStructuralIdent(bodyRootRaw, /^[A-Za-z_][\w.-]{0,47}(?::[A-Za-z_][\w.-]{0,47})?$/)
        const rootLocal = bodyRoot?.includes(':') ? bodyRoot.split(':')[1] : bodyRoot
        const actionMismatch = Boolean(soapAction && rootLocal && !soapAction.toLowerCase().includes(rootLocal.toLowerCase()))
        actions = [{
          family: 'soap',
          op: `soap:${bodyRoot || soapAction || 'unknown'}`,
          resource: input.sanitizedPath,
          details: {
            ...(soapAction && { soapAction }),
            ...(bodyRoot && { bodyRootQName: bodyRoot }),
            ...(actionMismatch && { actionMismatch: true }),
          },
          coverage: defaultCov,
        }]
        extractStatus = bodyRoot || soapAction ? (fullyIntact ? 'complete' : 'partial') : 'opaque'
      }
    }

    let reqTrunc: true | undefined
    let reqOmitted: BodyOmittedReason | undefined
    if (input.isWrite && (hadBody || input.isLive || input.isAuth)) {
      if (input.isLive) reqOmitted = 'live'
      else if (input.isAuth) reqOmitted = 'auth-url'
      else if (isBinary) reqOmitted = 'binary'
      else reqOmitted = 'policy-profile'
    }
    if (!omitBody && (!input.bodyComplete || !decodeComplete) && (hasBody || input.transport === 'truncated')) {
      reqTrunc = true
    }

    return {
      actions,
      ...(!omitBody && shared.bodyShape && Object.keys(shared.bodyShape).length > 0 && { bodyShape: shared.bodyShape }),
      ...(graphqlOp && { graphqlOp }),
      ...(dupKeys && { dupKeys: true as const }),
      completeness: {
        transport: input.transport,
        decode: decodeStatus,
        extract: extractStatus,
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
