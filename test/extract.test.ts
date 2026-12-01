import { test } from 'node:test'
import assert from 'node:assert/strict'
import zlib from 'node:zlib'
import {
  classifyGraphqlQuery,
  decompressPrefix,
  extractSemantic,
  extractSoapBodyRoot,
  normalizeContentType,
} from '../src/extract.ts'

test('E1 AIS extractor captures formName, action, and formActions controlIDs without leaking free-text values', () => {
  const payload = JSON.stringify({
    formName: 'P0411_W0411A',
    version: 'ZJDE0001',
    formServiceAction: 'U',
    formActions: [
      { command: 'SetControlValue', controlID: '18', value: 'ACME Corp Secret Vendor Note' },
      { command: 'DoAction', controlID: '12' },
    ],
  })
  const res = extractSemantic({
    url: new URL('https://e1.example/jderest/v2/formservice'),
    sanitizedPath: '/jderest/v2/formservice',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(payload),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(res.actions.length, 1)
  assert.equal(res.actions[0].family, 'e1-ais')
  assert.equal(res.actions[0].op, 'formservice:U')
  assert.equal(res.actions[0].resource, 'P0411_W0411A')
  assert.deepEqual(res.actions[0].details?.formActions, [
    { command: 'SetControlValue', controlID: '18' },
    { command: 'DoAction', controlID: '12' },
  ])
  assert.equal(res.reqOmitted, 'policy-profile')
  assert.ok(!JSON.stringify(res.actions).includes('ACME Corp'))
  assert.equal(res.bodyShape?.['formActions[].value'], 'string')

  // Browser-only body-shape E1 detection still works on non-/jderest/ paths
  const byShape = extractSemantic({
    url: new URL('https://e1.example/custom/endpoint'),
    sanitizedPath: '/custom/endpoint',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(payload),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(byShape.actions[0].family, 'e1-ais')
  assert.equal(byShape.actions[0].op, 'ais:U')
  assert.equal(byShape.actions[0].resource, 'P0411_W0411A')
})

test('SharePoint extractor handles overrides, sanitizedPath offsets, strong If-Match, and marks $batch opaque', () => {
  const item = extractSemantic({
    url: new URL("https://tenant.sharepoint.com/sites/aB3dE9fG2hJ5kL8mN1pQ4rS7tU0vW/_api/web/lists/getbytitle('Invoices')/items(42)"),
    sanitizedPath: "/sites/[REDACTED:seg]/_api/web/lists/getbytitle('Invoices')/items(42)",
    method: 'POST',
    effectiveMethod: 'DELETE',
    kind: 'http',
    hdr: { 'x-http-method': 'DELETE' },
    rawHeaders: { 'if-match': '"etag-1"', 'x-requestdigest': 'tok' },
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ __metadata: { type: 'SP.Data.InvoicesListItem' } })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(item.actions[0].family, 'sharepoint')
  assert.equal(item.actions[0].op, 'sharepoint:DELETE')
  assert.equal(item.actions[0].resource, "/_api/web/lists/getbytitle('Invoices')/items(42)")
  assert.equal(item.actions[0].details?.override, 'DELETE')
  assert.equal(item.actions[0].details?.hasIfMatch, true)
  assert.equal(item.actions[0].details?.metadataType, 'SP.Data.InvoicesListItem')

  const wildcard = extractSemantic({
    url: new URL("https://tenant.sharepoint.com/_api/web/lists/getbytitle('Invoices')/items(42)"),
    sanitizedPath: "/_api/web/lists/getbytitle('Invoices')/items(42)",
    method: 'POST',
    effectiveMethod: 'DELETE',
    kind: 'http',
    hdr: { 'x-http-method': 'DELETE' },
    rawHeaders: { 'if-match': '*', 'x-requestdigest': 'tok' },
    reqType: 'application/json',
    decodedBuf: Buffer.from('{}'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(wildcard.actions[0].details?.hasIfMatch, false)

  const batch = extractSemantic({
    url: new URL('https://tenant.sharepoint.com/_api/$batch'),
    sanitizedPath: '/_api/$batch',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: { 'x-requestdigest': 'tok' },
    reqType: 'multipart/mixed',
    decodedBuf: Buffer.from('--batch_123\r\nDELETE /_api/web/items(1)'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(batch.actions[0].coverage, 'opaque-batch')
  assert.equal(batch.completeness.extract, 'opaque')
})

test('GraphQL classifier handles comments, strings, fragments, duplicate ops, persisted queries, and >16 batch late mutation', () => {
  assert.equal(classifyGraphqlQuery('# mutation Fake {}\nquery GetUser { user(note: "mutation {}") { id } }', 'GetUser').op, 'query')
  assert.equal(classifyGraphqlQuery('fragment F on User { id }\nmutation DeleteInvoice($id: ID!) { deleteInvoice(id: $id) }', 'DeleteInvoice').op, 'mutation')
  assert.equal(classifyGraphqlQuery('{ viewer { login } }').op, 'query')
  assert.equal(classifyGraphqlQuery('query X { a } mutation X { b }', 'X').op, 'mixed')
  assert.equal(classifyGraphqlQuery('query A { a } mutation B { b }').op, 'mixed')

  const persisted = extractSemantic({
    url: new URL('https://app.example/graphql'),
    sanitizedPath: '/graphql',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ operationName: 'ApprovePO', extensions: { persistedQuery: { sha256Hash: 'abc' } } })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(persisted.graphqlOp, 'persisted')
  assert.equal(persisted.actions[0].coverage, 'persisted-query-unknown')

  const batch = Array.from({ length: 18 }, (_, i) => ({
    query: i === 17 ? 'mutation LateWrite { doWrite }' : `query Q${i} { ok }`,
  }))
  const gql = extractSemantic({
    url: new URL('https://app.example/graphql'),
    sanitizedPath: '/graphql',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify(batch)),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(gql.graphqlOp, 'mixed')
  assert.equal(gql.actions.length, 16)
})

test('SOAP extractor parses Body root QName, flags SOAPAction mismatch, and stays linear on adversarial input', () => {
  const xml = `<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><!-- comment --><soapenv:Body><ns:ApproveVoucher><id>42</id></ns:ApproveVoucher></soapenv:Body></soapenv:Envelope>`
  const res = extractSemantic({
    url: new URL('https://bssv.example/VoucherManager'),
    sanitizedPath: '/VoucherManager',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    hdr: { soapaction: '"ReadVoucher"' },
    rawHeaders: {},
    reqType: 'text/xml',
    decodedBuf: Buffer.from(xml),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(res.actions[0].family, 'soap')
  assert.equal(res.actions[0].op, 'soap:ns:ApproveVoucher')
  assert.equal(res.actions[0].details?.actionMismatch, true)

  for (const adversarial of ['<Body '.repeat(10_922), '<!--'.repeat(16_384)]) {
    const t0 = performance.now()
    extractSemantic({
      url: new URL('https://bssv.example/VoucherManager'),
      sanitizedPath: '/VoucherManager',
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      hdr: { soapaction: '"TestAction"' },
      rawHeaders: {},
      reqType: 'text/xml',
      decodedBuf: Buffer.from(adversarial),
      bodyComplete: true,
      transport: 'complete',
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.ok(performance.now() - t0 < 20)
  }

  // Valid SOAP Body forms: prefixes, attributes, case-insensitivity, whitespace, comments
  assert.equal(
    extractSoapBodyRoot('<soapenv:Body id="b1" xmlns:ns="urn:x">\r\n  <!-- c1 --><!---->\t<!-- c2 -->\n  <ns:SubmitOrder><x/></ns:SubmitOrder></soapenv:Body>'),
    'ns:SubmitOrder',
  )
  assert.equal(extractSoapBodyRoot('<BODY><Approve_1.2-3/></BODY>'), 'Approve_1.2-3')
  assert.equal(extractSoapBodyRoot('<soap:Body><!-- unclosed <Op/>'), undefined)
  assert.equal(extractSoapBodyRoot('<soap:Body><!--><Op/>'), undefined)
  assert.equal(extractSoapBodyRoot('<soap:Body>  </soap:Body>'), undefined)

  // Exponential ReDoS regression: repeated comments after <soap:Body> with no root tag
  for (const redosInput of [
    '<soap:Body>' + '<!-- --> '.repeat(40),
    '<soap:Body>' + '<!-- --> '.repeat(40) + '</soap:Body>',
  ]) {
    const t0 = performance.now()
    assert.equal(extractSoapBodyRoot(redosInput), undefined)
    assert.ok(performance.now() - t0 < 50, 'extractSoapBodyRoot must run in linear time')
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

  // >64 KiB decompressed output fails closed with reason: 'encoded'
  const big = Buffer.from('x'.repeat(100_000))
  const over = decompressPrefix(zlib.gzipSync(big), 'gzip', true)
  assert.equal(over.ok, false)
  assert.equal(over.reason, 'encoded')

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
  assert.equal(normalizeContentType('x-custom/secret-subtype'), 'application/octet-stream')
  assert.equal(normalizeContentType('application/sk-proj1234567890abcdefghijklmnop'), 'application/<redacted>')
  assert.equal(normalizeContentType('application/ghp_1234567890abcdefghij123456'), 'application/<redacted>')
})

test('extractSemantic handles malformed /graphql batch elements without extractor-error (B-39)', () => {
  for (const body of ['[null]', '[123]', '[{"query":"query Q { ok }"}, null, ["nested"]]']) {
    const res = extractSemantic({
      url: new URL('https://app.example/graphql'),
      sanitizedPath: '/graphql',
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      rawHeaders: {},
      reqType: 'application/json',
      decodedBuf: Buffer.from(body),
      bodyComplete: true,
      transport: 'complete',
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.equal(res.graphqlOp, 'mixed', body)
    assert.equal(res.decodeComplete, true, body)
    assert.ok(!res.completeness.reasons?.includes('extractor-error'), `unexpected extractor-error for ${body}`)
    assert.ok(res.actions.some(a => a.family === 'graphql' && a.op === 'graphql:mixed'), body)
  }
})

test('browser E1 body-shape classifier aggregates nested formActions past empty root [], handles whitespace-padded commands (B-05)', () => {
  const shadowed = extractSemantic({
    url: new URL('https://e1.example/custom/ais'),
    sanitizedPath: '/custom/ais',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({
      formName: 'P0411_W0411A',
      formServiceAction: 'R',
      formActions: [],
      formRequest: {
        actionRequest: {
          formActions: [{ command: ' DoAction ', controlID: '12' }],
        },
      },
    })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(shadowed.actions.length, 1)
  assert.equal(shadowed.actions[0].family, 'e1-ais')
  assert.equal(shadowed.actions[0].details?.hasMutatingFormAction, true)
  assert.equal(shadowed.actions[0].details?.malformedE1Action, true)
  assert.deepEqual(shadowed.actions[0].details?.mutatingForms, ['P0411_W0411A'])
  assert.deepEqual(shadowed.actions[0].details?.formActions, [{ command: 'DoAction', controlID: '12' }])
})

test('SOAPAction evaluates secrets before truncation (B-16) and isAuth omits bodyShape/body extraction (B-17)', () => {
  const longJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlY3JldFVzZXIiLCJhZG1pbiI6dHJ1ZSwiaWF0IjoxNTE2MjM5MDIyfQ.' + 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
  assert.ok(longJwt.length > 128)
  const soapRes = extractSemantic({
    url: new URL('https://bssv.example/VoucherManager'),
    sanitizedPath: '/VoucherManager',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    hdr: { soapaction: `"${longJwt}"` },
    rawHeaders: {},
    reqType: 'text/xml',
    decodedBuf: Buffer.from('<soap:Envelope><soap:Body><ReadVoucher/></soap:Body></soap:Envelope>'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(soapRes.actions[0].details?.soapAction, undefined)
  assert.ok(!JSON.stringify(soapRes).includes('eyJhbGci'))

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
  assert.ok(!JSON.stringify(authRes).includes('MyRawSecretPass'))
})

test('unified shared E1 body-shape handles formRequests batches, mutating scalar precedence, and data-service payloads on non-/jderest/ paths', () => {
  const batchRes = extractSemantic({
    url: new URL('https://e1.example/custom/batch'),
    sanitizedPath: '/custom/batch',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({
      formRequests: [
        { formName: 'P01012_W01012B', formServiceAction: 'R' },
        {
          formName: 'P0411_W0411A',
          version: 'ZJDE0001',
          formServiceAction: 'U',
          formActions: [{ command: 'DoAction', controlID: '12' }],
        },
      ],
    })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(batchRes.actions.length, 1)
  assert.equal(batchRes.actions[0].family, 'e1-ais')
  assert.equal(batchRes.actions[0].op, 'ais:U')
  assert.equal(batchRes.actions[0].details?.action, 'U')
  assert.equal(batchRes.actions[0].details?.version, 'ZJDE0001')
  assert.equal(batchRes.actions[0].details?.hasMutatingFormAction, true)
  assert.deepEqual(batchRes.actions[0].details?.mutatingForms, ['P0411_W0411A'])
  assert.ok(typeof batchRes.actions[0].details?.targetDigest === 'string')

  const conflictRes = extractSemantic({
    url: new URL('https://e1.example/custom/form'),
    sanitizedPath: '/custom/form',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({
      formName: 'P0411_W0411A',
      formServiceAction: 'R',
      actionRequest: { action: 'U' },
    })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(conflictRes.actions[0].family, 'e1-ais')
  assert.equal(conflictRes.actions[0].op, 'ais:U')
  assert.equal(conflictRes.actions[0].details?.action, 'U')
  assert.equal(conflictRes.actions[0].details?.conflictingActions, true)
  assert.deepEqual(conflictRes.actions[0].details?.mutatingForms, ['P0411_W0411A'])

  const dsRes = extractSemantic({
    url: new URL('https://e1.example/custom/data'),
    sanitizedPath: '/custom/data',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({
      targetName: 'F0101',
      targetType: 'table',
      dataServiceType: 'BROWSE',
    })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(dsRes.actions[0].family, 'e1-ais')
  assert.equal(dsRes.actions[0].resource, 'F0101')
  assert.equal(dsRes.actions[0].details?.targetType, 'table')
  assert.equal(dsRes.actions[0].details?.dataServiceType, 'BROWSE')
})

test('single-pass GraphQL/SOAP fallbacks preserve dupKeys, binary reqOmitted, and bodyShape', () => {
  const dupGql = extractSemantic({
    url: new URL('https://app.example/api'),
    sanitizedPath: '/api',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from('{"query":"query A { ok }","query":"mutation B { ok }"}'),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(dupGql.dupKeys, true)
  assert.equal(dupGql.graphqlOp, 'mixed')
  assert.equal(dupGql.actions[0].family, 'graphql')
  assert.equal(dupGql.actions[0].op, 'graphql:mixed')
  assert.ok(dupGql.completeness.reasons?.includes('dupKeys'))
  assert.equal(dupGql.bodyShape?.query, 'string')

  const binSoap = extractSemantic({
    url: new URL('https://bssv.example/VoucherManager'),
    sanitizedPath: '/VoucherManager',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    hdr: { soapaction: '"SubmitOrder"' },
    rawHeaders: {},
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(binSoap.reqOmitted, 'binary')
  assert.equal(binSoap.bodyShape, undefined)
  assert.equal(binSoap.actions[0].family, 'soap')
  assert.equal(binSoap.actions[0].details?.soapAction, 'SubmitOrder')
  assert.equal(binSoap.actions[0].details?.bodyRootQName, undefined)
})

test('R6-5: browser GraphQL audit uses shared in-place scanner (linear on unterminated quotes, fail-closed on malformed docs)', () => {
  const t0 = performance.now()
  const unterminated = extractSemantic({
    url: new URL('https://app.example/graphql'),
    sanitizedPath: '/graphql',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ query: 'query Q { a(x: "' + '\\"'.repeat(20_000) })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.ok(performance.now() - t0 < 200, 'browser GraphQL scanner must stay linear on unterminated escaped quotes')
  assert.equal(unterminated.graphqlOp, 'mixed')

  const malformed = extractSemantic({
    url: new URL('https://app.example/graphql'),
    sanitizedPath: '/graphql',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/json',
    decodedBuf: Buffer.from(JSON.stringify({ query: 'query Q { id' })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(malformed.graphqlOp, 'mixed')
  assert.equal(malformed.actions[0].op, 'graphql:mixed')

  // R7-8 / Neon-2: non-JSON, empty-array, scalar, malformed JSON, and percent-encoded /graphql POSTs must emit a graphql:mixed action (never actions: [])
  for (const [label, path, reqType, raw] of [
    ['raw application/graphql', '/graphql', 'application/graphql', 'mutation { deleteAllUsers }'],
    ['percent-encoded /%67raphql', '/%67raphql', 'application/graphql', 'mutation { deleteAllUsers }'],
    ['empty JSON array', '/graphql', 'application/json', '[]'],
    ['JSON scalar', '/graphql', 'application/json', '123'],
    ['malformed JSON', '/graphql', 'application/json', '{"query":'],
  ] as const) {
    const res = extractSemantic({
      url: new URL(`https://app.example${path}`),
      sanitizedPath: path,
      method: 'POST',
      effectiveMethod: 'POST',
      kind: 'http',
      rawHeaders: {},
      reqType,
      decodedBuf: Buffer.from(raw),
      bodyComplete: true,
      transport: 'complete',
      isWrite: true,
      isAuth: false,
      isLive: false,
    })
    assert.equal(res.graphqlOp, 'mixed', label)
    assert.equal(res.actions.length, 1, label)
    assert.equal(res.actions[0].family, 'graphql', label)
    assert.equal(res.actions[0].op, 'graphql:mixed', label)
    assert.equal(res.actions[0].coverage, 'unknown', label)
  }

  // R8-8: DELETE /graphql must remain rest:DELETE (never preempted by graphql:mixed)
  const delGql = extractSemantic({
    url: new URL('https://app.example/graphql'),
    sanitizedPath: '/graphql',
    method: 'DELETE',
    effectiveMethod: 'DELETE',
    kind: 'http',
    rawHeaders: {},
    reqType: undefined,
    decodedBuf: Buffer.alloc(0),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(delGql.graphqlOp, undefined)
  assert.equal(delGql.actions[0].family, 'rest')
  assert.equal(delGql.actions[0].op, 'rest:DELETE')

  // R8-1: complete JSON object labeled application/octet-stream still parses persistedQuery
  const octetGql = extractSemantic({
    url: new URL('https://app.example/custom'),
    sanitizedPath: '/custom',
    method: 'POST',
    effectiveMethod: 'POST',
    kind: 'http',
    rawHeaders: {},
    reqType: 'application/octet-stream',
    decodedBuf: Buffer.from(JSON.stringify({ extensions: { persistedQuery: { version: 1, sha256Hash: 'abc' } } })),
    bodyComplete: true,
    transport: 'complete',
    isWrite: true,
    isAuth: false,
    isLive: false,
  })
  assert.equal(octetGql.graphqlOp, 'persisted')
  assert.equal(octetGql.actions[0].op, 'graphql:persisted')
})
