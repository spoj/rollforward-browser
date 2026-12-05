import { test } from 'node:test'
import assert from 'node:assert/strict'
import zlib from 'node:zlib'
import {
  buildScrubbedBodyPreview,
  decodePathSegmentsStrict,
  decompressPrefix,
  extractSemantic,
  isBinaryContentType,
  isStructuredBody,
  normalizeContentType,
} from '../src/extract.ts'

test('extractSemantic emits pure HTTP transport descriptors for JSON, form, XML, and upgrade requests without app extractors or bodyPreview', () => {
  const jsonPayload = JSON.stringify({
    formName: 'P0411_W0411A',
    version: 'ZJDE0001',
    formServiceAction: 'U',
    formActions: [
      { command: 'SetControlValue', controlID: '18', value: 'ACME Corp Secret Vendor Note' },
      { command: 'DoAction', controlID: '12' },
    ],
  })
  const jsonRes = extractSemantic({
    url: new URL('https://app.example/jderest/v2/formservice'),
    sanitizedPath: '/jderest/v2/formservice',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(jsonPayload),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(jsonRes.actions, [
    { family: 'rest', op: 'rest:POST', resource: '/jderest/v2/formservice', coverage: 'complete' },
  ])
  assert.equal(jsonRes.reqOmitted, undefined)
  assert.equal(jsonRes.reqTrunc, undefined)
  assert.equal(jsonRes.decodeComplete, true)
  assert.deepEqual(jsonRes.completeness, { transport: 'complete', decode: 'complete', extract: 'complete' })
  assert.equal(jsonRes.bodyShape?.['formName'], 'string')
  assert.equal(jsonRes.bodyShape?.['formActions[].value'], 'string')
  assert.ok(!JSON.stringify(jsonRes).includes('ACME Corp'))
  assert.equal('bodyPreview' in jsonRes, false, 'browser ExtractOutput must never carry bodyPreview')
  assert.equal('graphqlOp' in jsonRes, false)

  // Method-override effectiveMethod flows cleanly into rest:<effectiveMethod>
  const delRes = extractSemantic({
    url: new URL("https://tenant.example/_api/web/lists/getbytitle('Invoices')/items(42)"),
    sanitizedPath: "/_api/web/lists/getbytitle('Invoices')/items(42)",
    method: 'POST',
    effectiveMethod: 'DELETE',
    kind: 'http',
    hdr: { 'x-http-method': 'DELETE' },
    rawHeaders: { 'if-match': '"etag-1"' },
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ id: 42 })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(delRes.actions, [
    { family: 'rest', op: 'rest:DELETE', resource: "/_api/web/lists/getbytitle('Invoices')/items(42)", coverage: 'complete' },
  ])
  assert.equal(delRes.reqOmitted, undefined)
  assert.deepEqual(delRes.bodyShape, { id: 'number' })

  // GraphQL-shaped JSON POST is treated as pure HTTP transport
  const gqlRes = extractSemantic({
    url: new URL('https://app.example/graphql'),
    sanitizedPath: '/graphql',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ operationName: 'ApprovePO', query: 'mutation ApprovePO { ok }', variables: { id: 1 } })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(gqlRes.actions, [
    { family: 'rest', op: 'rest:POST', resource: '/graphql', coverage: 'complete' },
  ])
  assert.equal('graphqlOp' in gqlRes, false)
  assert.equal(gqlRes.reqOmitted, undefined)
  assert.deepEqual(gqlRes.bodyShape, { operationName: 'string', query: 'string', 'variables.id': 'number' })

  // XML / SOAP-shaped POST is treated as pure HTTP transport (no SOAP extractor)
  const xmlRes = extractSemantic({
    url: new URL('https://app.example/VoucherManager'),
    sanitizedPath: '/VoucherManager',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { soapaction: '"ApproveVoucher"' },
    reqType: 'text/xml',
    decodedBuf: Buffer.from('<soapenv:Envelope><soapenv:Body><ns:ApproveVoucher><id>42</id></ns:ApproveVoucher></soapenv:Body></soapenv:Envelope>'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(xmlRes.actions, [
    { family: 'rest', op: 'rest:POST', resource: '/VoucherManager', coverage: 'complete' },
  ])
  assert.equal(xmlRes.bodyShape, undefined)
  assert.equal(xmlRes.reqOmitted, undefined)

  // Form-urlencoded body produces form bodyShape without leaking values
  const formRes = extractSemantic({
    url: new URL('https://app.example/submit'),
    sanitizedPath: '/submit',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/x-www-form-urlencoded',
    decodedBuf: Buffer.from('amount=42.5&approved=true&note=Confidential'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(formRes.bodyShape, { amount: 'number', approved: 'boolean', note: 'string' })
  assert.ok(!JSON.stringify(formRes).includes('Confidential'))
  assert.equal(formRes.reqOmitted, undefined)

  // Read request (isWrite: false) emits no actions and extract: 'none'
  const readRes = extractSemantic({
    url: new URL('https://app.example/items'),
    sanitizedPath: '/items',
    method: 'GET',
    effectiveMethod: 'GET',
    kind: 'http',
    rawHeaders: {},
    bodyComplete: true,
    transport: 'not-read',
    isWrite: false,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(readRes.actions, [])
  assert.deepEqual(readRes.completeness, { transport: 'not-read', decode: 'none', extract: 'none' })
  assert.equal(readRes.reqOmitted, undefined)

  // WebSocket upgrade emits upgrade:websocket
  const wsRes = extractSemantic({
    url: new URL('https://app.example/ws'),
    sanitizedPath: '/ws',
    method: 'GET',
    effectiveMethod: 'GET',
    kind: 'upgrade',
    rawHeaders: {},
    bodyComplete: false,
    transport: 'not-read',
    isWrite: false,
    isAuth: false,
    isLive: false,
  })
  assert.deepEqual(wsRes.actions, [
    { family: 'upgrade', op: 'upgrade:websocket', resource: '/ws', coverage: 'complete' },
  ])
  assert.deepEqual(wsRes.completeness, { transport: 'not-read', decode: 'none', extract: 'complete' })
  assert.equal(wsRes.decodeComplete, true)
})

test('extractSemantic emits reqOmitted only on actual omission (live|auth-url|binary|encoded) and sets reqTrunc on truncation', () => {
  // live omits bodyShape and records reqOmitted: 'live'
  const liveRes = extractSemantic({
    url: new URL('https://app.example/update'),
    sanitizedPath: '/update',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ secret: 'live-human-data' })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: true,
  })
  assert.equal(liveRes.reqOmitted, 'live')
  assert.equal(liveRes.bodyShape, undefined)
  assert.ok(liveRes.completeness.reasons?.includes('live'))
  assert.ok(!JSON.stringify(liveRes).includes('live-human-data'))

  // auth-url omits bodyShape and records reqOmitted: 'auth-url' (B-17)
  const authRes = extractSemantic({
    url: new URL('https://app.example/login'),
    sanitizedPath: '/login',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/x-www-form-urlencoded',
    decodedBuf: Buffer.from('MyRawSecretPass!2026&user=alice'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: true,
    isLive: false,
  })
  assert.equal(authRes.bodyShape, undefined)
  assert.equal(authRes.reqOmitted, 'auth-url')
  assert.ok(authRes.completeness.reasons?.includes('auth-url'))
  assert.ok(!JSON.stringify(authRes).includes('MyRawSecretPass'))

  // binary PNG and multipart payloads omit bodyShape and record reqOmitted: 'binary'
  for (const [label, reqType, buf, reason] of [
    ['png magic', 'application/octet-stream', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), 'binary'],
    ['multipart', 'multipart/mixed', Buffer.from('--batch_123\r\nDELETE /items/1'), 'multipart'],
    ['invalid utf-8', 'text/plain', Buffer.from([0xff, 0xfe, 0xfd]), 'invalid-utf8'],
  ] as const) {
    const binRes = extractSemantic({
      url: new URL('https://app.example/upload'),
      sanitizedPath: '/upload',
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      rawHeaders: {},
      reqType,
      decodedBuf: buf,
      bodyComplete: true,
      transport: 'complete',
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.equal(binRes.reqOmitted, 'binary', label)
    assert.equal(binRes.bodyShape, undefined, label)
    assert.equal(binRes.completeness.extract, 'opaque', label)
    assert.ok(binRes.completeness.reasons?.includes(reason), label)
    assert.equal(binRes.actions[0].family, 'rest', label)
    assert.equal(binRes.actions[0].coverage, 'partial', label)
  }

  // Failed decompression records reqOmitted: 'encoded'
  const badDecode = decompressPrefix(Buffer.from('not-gzip'), 'gzip', true)
  const encRes = extractSemantic({
    url: new URL('https://app.example/submit'),
    sanitizedPath: '/submit',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-encoding': 'gzip' },
    reqType: 'application/json',
    decodedBuf: badDecode.buf,
    decodeResult: badDecode,
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(encRes.reqOmitted, 'encoded')
  assert.equal(encRes.decodeComplete, false)
  assert.equal(encRes.completeness.decode, 'error')
  assert.equal(encRes.completeness.extract, 'none')
  assert.deepEqual(encRes.actions, [
    { family: 'rest', op: 'rest:POST', resource: '/submit', coverage: 'unknown' },
  ])

  // Truncated JSON prefix sets reqTrunc: true, coverage: 'partial', json-like-prefix + json-parse-failed
  const truncRes = extractSemantic({
    url: new URL('https://app.example/bulk'),
    sanitizedPath: '/bulk',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from('{"items":[{"id":1'),
    bodyComplete: false,
    transport: 'truncated',
    transportReasons: ['>64KiB'],
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(truncRes.reqTrunc, true)
  assert.equal(truncRes.reqOmitted, undefined)
  assert.equal(truncRes.actions[0].coverage, 'partial')
  assert.equal(truncRes.completeness.extract, 'opaque')
  assert.ok(truncRes.completeness.reasons?.includes('>64KiB'))
  assert.ok(truncRes.completeness.reasons?.includes('json-like-prefix'))
  assert.ok(truncRes.completeness.reasons?.includes('json-parse-failed'))
})

test('extractSemantic handles dupKeys, malformed JSON, octet-stream JSON sniffing, and ambiguous path encoding', () => {
  // Duplicate JSON keys mark dupKeys: true and downgrade coverage to partial
  const dupRes = extractSemantic({
    url: new URL('https://app.example/api'),
    sanitizedPath: '/api',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from('{"action":"read","action":"delete"}'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(dupRes.dupKeys, true)
  assert.equal(dupRes.reqOmitted, undefined)
  assert.equal(dupRes.actions[0].family, 'rest')
  assert.equal(dupRes.actions[0].op, 'rest:POST')
  assert.equal(dupRes.actions[0].coverage, 'partial')
  assert.equal(dupRes.completeness.extract, 'partial')
  assert.ok(dupRes.completeness.reasons?.includes('dupKeys'))
  assert.deepEqual(dupRes.bodyShape, { action: 'string' })

  // Malformed JSON on application/json marks extract: 'opaque' without throwing extractor-error
  const badJson = extractSemantic({
    url: new URL('https://app.example/api'),
    sanitizedPath: '/api',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from('{"broken":'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(badJson.completeness.extract, 'opaque')
  assert.ok(badJson.completeness.reasons?.includes('json-parse-failed'))
  assert.ok(!badJson.completeness.reasons?.includes('extractor-error'))
  assert.equal(badJson.actions[0].op, 'rest:POST')
  assert.equal(badJson.actions[0].coverage, 'partial')

  // Complete JSON object labeled application/octet-stream still parses bodyShape cleanly
  const octetJson = extractSemantic({
    url: new URL('https://app.example/custom'),
    sanitizedPath: '/custom',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.from(JSON.stringify({ payload: { version: 1, ok: true } })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(octetJson.reqOmitted, undefined)
  assert.deepEqual(octetJson.bodyShape, { 'payload.version': 'number', 'payload.ok': 'boolean' })
  assert.equal(octetJson.actions[0].op, 'rest:POST')
  assert.equal(octetJson.actions[0].coverage, 'complete')

  // Ambiguous path encoding (encoded slash/backslash, double-encoding, malformed %, raw dot-segment) fails closed
  assert.equal(decodePathSegmentsStrict('/api/%2e%2e/admin').invalidEncoding, true)
  for (const rawPath of ['/api/items%2Fdelete', '/api/%252e%252e/admin', '/api/%5cadmin', '/api/%zz']) {
    const ambig = extractSemantic({
      url: new URL(`https://app.example${rawPath}`),
      sanitizedPath: rawPath,
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      rawHeaders: {},
      bodyComplete: true,
      transport: 'complete',
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.deepEqual(ambig.actions, [
      { family: 'rest', op: 'ambiguous_path_encoding', resource: rawPath, coverage: 'unknown' },
    ], rawPath)
    assert.equal(ambig.completeness.extract, 'opaque', rawPath)
    assert.ok(ambig.completeness.reasons?.includes('ambiguous-path-encoding'), rawPath)
  }
})

test('sync decompressPrefix decodes gzip/deflate/br within 64 KiB and omits oversized, corrupt, or unsupported encodings as encoded', () => {
  const small = Buffer.from(JSON.stringify({ ok: true, id: 7 }))
  for (const [enc, compressed] of [
    ['gzip', zlib.gzipSync(small)],
    ['deflate', zlib.deflateSync(small)],
    ['br', zlib.brotliCompressSync(small)],
  ] as const) {
    const res = decompressPrefix(compressed, enc, true)
    assert.equal(res.ok, true, enc)
    assert.equal(res.decodeComplete, true, enc)
    assert.equal(res.buf.toString(), small.toString(), enc)
  }

  // >64 KiB decompressed output distinguishes bounded prefix limit from corrupt encoding
  const big = Buffer.from('x'.repeat(100_000))
  const over = decompressPrefix(zlib.gzipSync(big), 'gzip', true)
  assert.equal(over.ok, true)
  assert.equal(over.decode, 'truncated')
  assert.equal(over.decodeComplete, false)
  assert.equal(over.reason, 'encoded-prefix-limit')

  // Corrupt, unsupported, or prototype-chain encodings fail closed with reason: 'encoded' (B-35)
  assert.equal(decompressPrefix(Buffer.from('not-gzip'), 'gzip', true).reason, 'encoded')
  assert.equal(decompressPrefix(small, 'zstd', true).reason, 'encoded')
  for (const protoEnc of ['constructor', 'toString', '__proto__', 'valueOf']) {
    const protoRes = decompressPrefix(small, protoEnc, true)
    assert.equal(protoRes.ok, false, protoEnc)
    assert.equal(protoRes.decode, 'error', protoEnc)
    assert.equal(protoRes.reason, 'encoded', protoEnc)
  }

  // Truncated complete gzip trailer fails strict EOF
  const gz = zlib.gzipSync(small)
  assert.equal(decompressPrefix(gz.subarray(0, gz.length - 4), 'gzip', true).ok, false)

  // normalizeContentType delegates to hardened shared implementation (B-18)
  assert.equal(normalizeContentType('application/json; charset=utf-8'), 'application/json')
  assert.equal(normalizeContentType('x-custom/secret-subtype'), 'application/x-unknown')
  assert.equal(normalizeContentType('application/sk-proj1234567890abcdefghijklmnop'), 'application/<redacted>')
  assert.equal(normalizeContentType('application/ghp_1234567890abcdefghij123456'), 'application/<redacted>')
  assert.equal(isBinaryContentType('image/svg+xml'), false)
  assert.equal(isBinaryContentType('application/x-unknown'), false)
  assert.equal(isStructuredBody(Buffer.from('<svg/>'), 'image/svg+xml'), true)

  // Decompression overflow retains a bounded decoded prefix for gzip/deflate/br
  const bigJson = Buffer.from(JSON.stringify({ description: 'quarterly report '.repeat(4600) }))
  for (const [enc, comp] of [['gzip', zlib.gzipSync(bigJson)], ['deflate', zlib.deflateSync(bigJson)], ['br', zlib.brotliCompressSync(bigJson)]] as const) {
    const ov = decompressPrefix(comp, enc, true)
    assert.equal(ov.ok, true, enc)
    assert.equal(ov.decode, 'truncated', enc)
    assert.equal(ov.reason, 'encoded-prefix-limit', enc)
    assert.ok(ov.buf.length > 0 && ov.buf.length <= 65536, `${enc} retained bounded prefix (${ov.buf.length})`)
    const sem = extractSemantic({
      url: new URL('https://ex.test/upload'),
      sanitizedPath: '/upload',
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      rawHeaders: { 'content-type': 'application/octet-stream' },
      reqType: 'application/octet-stream',
      decodedBuf: ov.buf,
      decodeResult: ov,
      bodyComplete: true,
      transport: 'complete',
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.ok(sem.completeness.reasons?.includes('json-like-prefix'), `${enc} JSON-as-octet-stream detected`)
  }
})

test('buildScrubbedBodyPreview scrubs secrets across JSON, dup-key JSON, form, XML, and plain text while returning undefined for binary/empty', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890'
  const ghp = 'ghp_1234567890abcdefghij123456'

  // JSON: preserves ordinary fields, redacts sensitive keys/containers, embedded URL creds, and secret tokens
  const jsonPreview = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({
      action: 'approve',
      amount: 125.5,
      password: 'top-secret-password-999',
      credentials: { user: 'svc', pin: '1234' },
      callback: `https://alice:hunter2@hook.example/cb?code=999111&ok=1#frag-secret`,
      note: `Authorization: Bearer ${jwt} and ${ghp}`,
    })),
    'application/json',
  )
  assert.ok(jsonPreview)
  const parsedJson = JSON.parse(jsonPreview)
  assert.equal(parsedJson.action, 'approve')
  assert.equal(parsedJson.amount, 125.5)
  assert.equal(parsedJson.password, '[REDACTED]')
  assert.equal(parsedJson.credentials, '[REDACTED]')
  assert.ok(!jsonPreview.includes('top-secret-password-999'))
  assert.ok(!jsonPreview.includes('hunter2'))
  assert.ok(!jsonPreview.includes('999111'))
  assert.ok(!jsonPreview.includes('frag-secret'))
  assert.ok(!jsonPreview.includes(jwt))
  assert.ok(!jsonPreview.includes(ghp))

  // Duplicate-key JSON falls back to raw text scrubbing so earlier duplicate secret keys are still redacted
  const dupPreview = buildScrubbedBodyPreview(
    Buffer.from('{"password":"first-dup-secret","password":"second-dup-secret","item":"ok"}'),
    'application/json',
  )
  assert.ok(dupPreview)
  assert.ok(dupPreview.includes('"item":"ok"'))
  assert.ok(!dupPreview.includes('first-dup-secret'))
  assert.ok(!dupPreview.includes('second-dup-secret'))

  // Truncated JSON prefix scrubs sensitive values via JSON-like scanner
  const truncJsonPreview = buildScrubbedBodyPreview(
    Buffer.from('{"item":"keep","apiKey":"sk_live_truncated_secret_value'),
    'application/json',
    4096,
    { truncated: true },
  )
  assert.ok(truncJsonPreview)
  assert.ok(truncJsonPreview.includes('"item":"keep"'))
  assert.ok(!truncJsonPreview.includes('sk_live_truncated_secret_value'))

  // application/x-www-form-urlencoded scrubs sensitive keys and tokens while keeping business params
  const formPreview = buildScrubbedBodyPreview(
    Buffer.from(`apiKey=secret-api-key-123&item=invoice-42&sig=ABCDEF0123456789abcdef0123456789`),
    'application/x-www-form-urlencoded',
  )
  assert.ok(formPreview)
  assert.ok(formPreview.includes('item=invoice-42'))
  assert.ok(formPreview.includes('apiKey=[REDACTED]'))
  assert.ok(formPreview.includes('sig=[REDACTED]'))
  assert.ok(!formPreview.includes('secret-api-key-123'))

  // XML scrubs sensitive tag values including namespace-prefixed tags
  const xmlPreview = buildScrubbedBodyPreview(
    Buffer.from('<env><wsse:Password>xml-secret-pw</wsse:Password><orderId>42</orderId></env>'),
    'application/xml',
  )
  assert.ok(xmlPreview)
  assert.ok(xmlPreview.includes('<orderId>42</orderId>'))
  assert.ok(xmlPreview.includes('<wsse:Password>[REDACTED]</wsse:Password>'))
  assert.ok(!xmlPreview.includes('xml-secret-pw'))

  // Plain text scrubs inline headers, kv secrets, and PEM private keys
  const textPreview = buildScrubbedBodyPreview(
    Buffer.from('status=ok\nAuthorization: Basic dXNlcjpwYXNz\n-----BEGIN PRIVATE KEY-----\nMIIE_FAKE_KEY\n-----END PRIVATE KEY-----\nclient_secret=plain-secret'),
    'text/plain',
  )
  assert.ok(textPreview)
  assert.ok(textPreview.includes('status=ok'))
  assert.ok(!textPreview.includes('dXNlcjpwYXNz'))
  assert.ok(!textPreview.includes('MIIE_FAKE_KEY'))
  assert.ok(!textPreview.includes('plain-secret'))

  // Respects maxBytes bound
  const bounded = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ text: 'a'.repeat(5000) })),
    'application/json',
    512,
  )
  assert.ok(bounded)
  assert.ok(Buffer.byteLength(bounded, 'utf8') <= 512)

  // Binary, multipart, invalid UTF-8, empty, whitespace, and non-positive maxBytes return undefined
  assert.equal(buildScrubbedBodyPreview(undefined, 'application/json'), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.alloc(0), 'application/json'), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.from('   \n\t '), 'text/plain'), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.from('{"a":1}'), 'application/json', 0), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.from('--b\r\nhello'), 'multipart/form-data'), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.from('raw'), 'application/octet-stream'), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00]), 'text/plain'), undefined)
  assert.equal(buildScrubbedBodyPreview(Buffer.from([0xff, 0xfe, 0xfd]), 'text/plain'), undefined)
})

test('preview redaction closes embedded JSON/form/HTML leaks, runs linearly on 64 KiB URL delimiters, and preserves ambiguous-path integrity', () => {
  // Embedded KV secret inside JSON string leaf (S1-01)
  const kvInJson = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ note: 'Server=db.local;Password=InlineDbPass99;User=sa', keep: 'invoice-42' })),
    'application/json',
  )
  assert.ok(kvInJson && kvInJson.includes('invoice-42'))
  assert.equal(kvInJson!.includes('InlineDbPass99'), false)

  // Serialized JSON inside form field and JSON string leaf (S3-07)
  const formJson = buildScrubbedBodyPreview(
    Buffer.from('context=' + encodeURIComponent(JSON.stringify({ password: 'FormInnerPw77', item: 'ok' }))),
    'application/x-www-form-urlencoded',
  )
  assert.ok(formJson && formJson.includes('ok'))
  assert.equal(formJson!.includes('FormInnerPw77'), false)

  const jsonInJson = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ blob: JSON.stringify({ password: 'NestedJsonPw88', label: 'safe' }) })),
    'application/json',
  )
  assert.ok(jsonInJson && jsonInJson.includes('safe'))
  assert.equal(jsonInJson!.includes('NestedJsonPw88'), false)

  // HTML bodies suppressed & <input type=password|hidden> inside JSON string leaves redacted independent of attribute order (S3-06)
  assert.equal(
    buildScrubbedBodyPreview(Buffer.from('<form><input type="password" value="HtmlBodyPw55"></form>'), 'text/html'),
    undefined,
  )
  const htmlInJson = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({
      html: '<form><input value="RevOrderPw11" type="password"><input type="hidden" name="__RequestVerificationToken" value="CsrfTok22"><input type="text" name="memo" value="KeepMe"></form>',
    })),
    'application/json',
  )
  assert.ok(htmlInJson && htmlInJson.includes('KeepMe'))
  assert.equal(htmlInJson!.includes('RevOrderPw11'), false)
  assert.equal(htmlInJson!.includes('CsrfTok22'), false)

  // Linear-time embedded URL delimiter stripping (S1-02 / S2-11 / S3-16)
  const nasty = `see https://ex.test/p${')'.repeat(60_000)}`
  const t0 = performance.now()
  const out = buildScrubbedBodyPreview(Buffer.from(nasty), 'text/plain')
  assert.ok(out && performance.now() - t0 < 200, `linear URL scrub took ${(performance.now() - t0).toFixed(1)}ms`)

  // Ambiguous path preserves rawDupKeys and decodeError (S1-10) and inspects decoded JSON for dupKeys (R2-S1-02)
  const ambDup = extractSemantic({
    url: new URL('https://ex.test/a/%252f/b'),
    sanitizedPath: '/a/%252f/b',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/json' },
    reqType: 'application/json',
    decodedBuf: Buffer.from('{"count":1,"count":2}'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(ambDup.dupKeys, true)
  assert.ok(ambDup.completeness.reasons?.includes('ambiguous-path-encoding'))

  // Round 2 preview hardening: form feed termination, Turkish İ index safety, HTML char refs, double-JSON, XML attrs, multi-word/multiline KV, oversized XML tail
  const ffHtml = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ h: 'İstanbul İli <input\ftype="&#x70;assword"\fvalue="EntityPw99">' })),
    'application/json',
  )
  assert.ok(ffHtml)
  assert.equal(ffHtml!.includes('EntityPw99'), false)

  const dblJson = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ note: JSON.stringify(JSON.stringify({ password: 'DoubleJsonPw77', ok: 1 })) })),
    'application/json',
  )
  assert.ok(dblJson)
  assert.equal(dblJson!.includes('DoubleJsonPw77'), false)

  const xmlAttrs = buildScrubbedBodyPreview(
    Buffer.from('<env><Password value="SelfClosePw1"/><wsse:Password attr="OpenAttrPw2">BodyPw3</wsse:Password></env>'),
    'text/xml',
  )
  assert.ok(xmlAttrs)
  assert.equal(xmlAttrs!.includes('SelfClosePw1'), false)
  assert.equal(xmlAttrs!.includes('OpenAttrPw2'), false)
  assert.equal(xmlAttrs!.includes('BodyPw3'), false)

  const multiWord = buildScrubbedBodyPreview(
    Buffer.from('password=demo peach pie\nstatus=ok\nsecret:\n  indented secret line'),
    'text/plain',
  )
  assert.ok(multiWord && multiWord.includes('status=ok'))
  assert.equal(multiWord!.includes('peach'), false)
  assert.equal(multiWord!.includes('indented secret'), false)

  const bigXmlTail = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ note: `<Password>${'x'.repeat(70_000)}TailSecretEnd99</Password>` })),
    'application/json',
  )
  assert.ok(bigXmlTail)
  assert.equal(bigXmlTail!.includes('TailSecretEnd99'), false)

  const amb = extractSemantic({
    url: new URL('https://ex.test/a/%252f/b'),
    sanitizedPath: '/a/%252f/b',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/json' },
    reqType: 'application/json',
    decodedBuf: Buffer.from('{"a":1,"a":2}'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
    decodeResult: { ok: false, buf: Buffer.alloc(0), decodeComplete: false, decode: 'error', truncated: false, reason: 'encoded' },
  })
  assert.equal(amb.completeness.decode, 'error')

  // Plain CSV is not classified as a structured API RPC body (Sol S1-05)
  assert.equal(isStructuredBody(Buffer.from('id,amount\n1,100\n'), 'text/csv'), false)
  assert.equal(isStructuredBody(Buffer.from('{"a":1}'), 'text/plain'), true)
})

test('Round 3 extract hardening: codec-header 0-byte uninspected, binary {+NUL, +xml MIME preservation, truncated octet dupKeys, shape-truncated, oversized JSON leaf, form keys, HTML/XML edge cases', () => {
  // Codec header truncated mid-header -> 0 decoded bytes must emit encoded-prefix-uninspected
  for (const [enc, partial] of [
    ['gzip', Buffer.from([0x1f, 0x8b, 0x08])],
    ['deflate', Buffer.from([0x78])],
    ['br', Buffer.from([0x1b])],
  ] as const) {
    const dec = decompressPrefix(partial, enc, false)
    assert.equal(dec.buf.length, 0)
    assert.equal(dec.decode, 'truncated')
    const ext = extractSemantic({
      url: new URL('https://ex.test/upload'),
      sanitizedPath: '/upload',
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      rawHeaders: { 'content-encoding': enc, 'content-type': 'application/octet-stream' },
      reqType: 'application/octet-stream',
      decodedBuf: dec.buf,
      decodeResult: dec,
      bodyComplete: false,
      transport: 'truncated',
      transportReasons: ['prefix-timeout'],
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.ok(ext.completeness.reasons?.includes('encoded-prefix-uninspected'), `${enc} should emit encoded-prefix-uninspected`)
  }

  // Confirmed binary starting with '{' + NUL bytes must NOT emit json-like-prefix
  const binWithBrace = Buffer.concat([Buffer.from('{'), Buffer.from([0x00, 0x00, 0x01, 0x02, 0x00, 0xff])])
  const binExt = extractSemantic({
    url: new URL('https://ex.test/bin'),
    sanitizedPath: '/bin',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/octet-stream' },
    reqType: 'application/octet-stream',
    decodedBuf: binWithBrace,
    bodyComplete: false,
    transport: 'truncated',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.ok(binExt.completeness.reasons?.includes('binary'))
  assert.equal(binExt.completeness.reasons?.includes('json-like-prefix'), false)

  // Long vendor +xml / +json MIME subtypes preserve +xml/+json after redaction
  assert.equal(normalizeContentType('application/vnd.openxmlformats-officedocument.theme+xml'), 'application/<redacted>+xml')
  assert.equal(normalizeContentType('application/vnd.openxmlformats-officedocument.presentationml.presentation+xml'), 'application/<redacted>+xml')
  assert.equal(normalizeContentType('application/vnd.very-long-custom-vendor-api-payload-format+json'), 'application/<redacted>+json')

  // Truncated octet-stream JSON on ambiguous path still detects visible duplicate keys
  const ambOctetDup = extractSemantic({
    url: new URL('https://ex.test/a/%252f/b'),
    sanitizedPath: '/a/%252f/b',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/octet-stream' },
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.from('{"count":1,"count":2,"unfinished":'),
    bodyComplete: false,
    transport: 'truncated',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(ambOctetDup.dupKeys, true)

  // >64-field JSON and form bodies mark shape-truncated and extract: 'partial'
  const manyFields: Record<string, number> = {}
  for (let i = 0; i < 70; i++) manyFields[`f${i}`] = i
  const bigShape = extractSemantic({
    url: new URL('https://ex.test/many'),
    sanitizedPath: '/many',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/json' },
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify(manyFields)),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(bigShape.completeness.extract, 'partial')
  assert.ok(bigShape.completeness.reasons?.includes('shape-truncated'))

  const manyForm = Array.from({ length: 70 }, (_, i) => `k${i}=v${i}`).join('&')
  const bigForm = extractSemantic({
    url: new URL('https://ex.test/form'),
    sanitizedPath: '/form',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    reqType: 'application/x-www-form-urlencoded',
    decodedBuf: Buffer.from(manyForm),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(bigForm.completeness.extract, 'partial')
  assert.ok(bigForm.completeness.reasons?.includes('shape-truncated'))

  // Oversized serialized JSON string leaf is redacted instead of falling back to escaped text
  const oversizedLeaf = JSON.stringify({ password: 'OversizedLeafPw88', pad: 'a'.repeat(70_000) })
  const prevOversized = buildScrubbedBodyPreview(Buffer.from(JSON.stringify({ payload: oversizedLeaf })), 'application/json')
  assert.ok(prevOversized)
  assert.equal(prevOversized!.includes('OversizedLeafPw88'), false)

  // Form preview redacts credential-bearing field names
  const formPrev = buildScrubbedBodyPreview(
    Buffer.from(`${encodeURIComponent('/doc?token=FormKeyTok42')}=ok&normal=yes`),
    'application/x-www-form-urlencoded',
  )
  assert.ok(formPrev && formPrev.includes('normal=yes'))
  assert.equal(formPrev!.includes('FormKeyTok42'), false)

  // HTML uppercase &#X, leading zeros, and NBSP inside unquoted value (embedded in JSON/text preview)
  const htmlPrev = buildScrubbedBodyPreview(
    Buffer.from(JSON.stringify({ html: '<input type="&#X0070;assword" value=Nbsp\u00a0SecretPw99><input type="text" value="KeepTxt">' })),
    'application/json',
  )
  assert.ok(htmlPrev && htmlPrev.includes('KeepTxt'))
  assert.equal(htmlPrev!.includes('SecretPw99'), false)
  assert.equal(htmlPrev!.includes('Nbsp'), false)

  // XML unterminated sensitive opening tag & XML comment inside sensitive element
  const xmlUnclosed = buildScrubbedBodyPreview(
    Buffer.from(`<Password value="UnclosedAttrPw77" pad="${'x'.repeat(20_000)}`),
    'text/xml',
  )
  assert.ok(xmlUnclosed)
  assert.equal(xmlUnclosed!.includes('UnclosedAttrPw77'), false)

  const xmlComment = buildScrubbedBodyPreview(
    Buffer.from('<Password><!-- </Password> -->RealSecretAfterComment88</Password><ok>keep</ok>'),
    'text/xml',
  )
  assert.ok(xmlComment && xmlComment.includes('<ok>keep</ok>'))
  assert.equal(xmlComment!.includes('RealSecretAfterComment88'), false)

  // Round 4: idempotent vendor +xml/+json MIME normalization, invalid trailing UTF-8 0xff binary, and 0-byte truncated encoded body
  const onceXml = normalizeContentType('application/vnd.openxmlformats-officedocument.theme+xml')!
  assert.equal(onceXml, 'application/<redacted>+xml')
  assert.equal(normalizeContentType(onceXml), 'application/<redacted>+xml')
  assert.equal(isStructuredBody(undefined, onceXml), true)

  const brace0xff = extractSemantic({
    url: new URL('https://ex.test/bin2'),
    sanitizedPath: '/bin2',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-type': 'application/octet-stream' },
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.from([0x7b, 0xff]),
    bodyComplete: false,
    transport: 'truncated',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(brace0xff.completeness.reasons?.includes('json-like-prefix'), false)

  const zeroByteEncoded = extractSemantic({
    url: new URL('https://ex.test/zero-enc'),
    sanitizedPath: '/zero-enc',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-encoding': 'gzip', 'content-type': 'application/octet-stream' },
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.alloc(0),
    bodyComplete: false,
    transport: 'truncated',
    transportReasons: ['prefix-timeout'],
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.ok(zeroByteEncoded.completeness.reasons?.includes('encoded-prefix-uninspected'))

  // Round 5: live zero-byte truncated encoded write still emits encoded-prefix-uninspected without inspecting body
  const liveZeroByteEncoded = extractSemantic({
    url: new URL('https://ex.test/live-zero-enc'),
    sanitizedPath: '/live-zero-enc',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'content-encoding': 'gzip', 'content-type': 'application/octet-stream' },
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.alloc(0),
    bodyComplete: false,
    transport: 'truncated',
    transportReasons: ['budget'],
    isWrite: true,
    isAuth: false,
    isLive: true,
  })
  assert.ok(liveZeroByteEncoded.completeness.reasons?.includes('encoded-prefix-uninspected'))
})
