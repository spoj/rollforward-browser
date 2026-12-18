import { test } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { CdpSessionTap, WsFrameParser, sanitizeNavUrl, type CdpEntry } from '../src/cdp-tap.ts'
import { SecretVault } from '../src/redact.ts'

function encodeWsFrame(payload: Buffer, opts: { fin?: boolean; opcode?: number; mask?: boolean; rsv?: number } = {}): Buffer {
  const fin = opts.fin ?? true
  const opcode = opts.opcode ?? 0x1
  const mask = opts.mask ?? true
  const rsv = opts.rsv ?? 0
  const b0 = (fin ? 0x80 : 0) | (rsv & 0x70) | (opcode & 0x0f)
  const len = payload.length
  let header: Buffer
  if (len < 126) {
    header = Buffer.from([b0, (mask ? 0x80 : 0) | len])
  } else if (len < 65536) {
    header = Buffer.alloc(4)
    header[0] = b0
    header[1] = (mask ? 0x80 : 0) | 126
    header.writeUInt16BE(len, 2)
  } else {
    header = Buffer.alloc(10)
    header[0] = b0
    header[1] = (mask ? 0x80 : 0) | 127
    header.writeBigUInt64BE(BigInt(len), 2)
  }
  if (!mask) return Buffer.concat([header, payload])
  const key = crypto.randomBytes(4)
  const masked = Buffer.allocUnsafe(len)
  for (let i = 0; i < len; i++) masked[i] = payload[i] ^ key[i & 3]
  return Buffer.concat([header, key, masked])
}

test('WsFrameParser handles 1-byte splits, FIN=0 fragmentation with interleaved Ping, >64 KiB head-only unmask, and never mutates input', () => {
  const msgs: any[] = []
  const errors: string[] = []
  const parser = new WsFrameParser(m => msgs.push(m), e => errors.push(e))

  const f1 = encodeWsFrame(Buffer.from('{"id":1,"method":"Page.na'), { fin: false, opcode: 0x1 })
  const ping = encodeWsFrame(Buffer.from('hi'), { fin: true, opcode: 0x9 })
  const f2 = encodeWsFrame(Buffer.from('vigate","params":{"url":"https://a.example/"}}'), { fin: true, opcode: 0x0 })
  const big = encodeWsFrame(Buffer.from(JSON.stringify({ id: 2, method: 'Runtime.evaluate', params: { expression: 'x'.repeat(70_000) } })))

  const wire = Buffer.concat([f1, ping, f2, big])
  const snapshot = Buffer.from(wire)
  for (let i = 0; i < wire.length; i++) parser.feed(wire.subarray(i, i + 1))

  assert.ok(wire.equals(snapshot))
  assert.equal(errors.length, 0)
  assert.equal(msgs.length, 2)
  assert.equal(msgs[0].head.toString(), '{"id":1,"method":"Page.navigate","params":{"url":"https://a.example/"}}')
  assert.equal(msgs[1].truncated, true)
  assert.equal(msgs[1].head.length, 65_536)
})

test('driver heartbeat reads split masked pong without disturbing commands or splicing into screen data', () => {
  const pongs: Buffer[] = []
  const nonce = crypto.randomBytes(16)
  const client = new WsFrameParser(m => assert.equal(m.head.toString(), 'ab'), assert.fail)
  client.onPong = payload => pongs.push(payload)
  const data = Buffer.concat([
    encodeWsFrame(Buffer.from('a'), { fin: false }),
    encodeWsFrame(nonce, { opcode: 0xa }),
    encodeWsFrame(Buffer.from('b'), { opcode: 0x0 }),
  ])
  for (const byte of data) client.feed(Buffer.from([byte]))
  assert.deepEqual(pongs, [nonce])

  const upstream = new WsFrameParser(m => assert.equal(m.head.length, 0), assert.fail, 0, true)
  for (const size of [50, 255, 100_000]) {
    const frame = encodeWsFrame(Buffer.alloc(size), { mask: false })
    upstream.feed(frame.subarray(0, 1))
    assert.equal(upstream.atBoundary, false)
    upstream.feed(frame.subarray(1, -1))
    assert.equal(upstream.atBoundary, false)
    upstream.feed(frame.subarray(-1))
    assert.equal(upstream.atBoundary, true)
  }
})

test('CDP tap fails closed via onError on protocol violations and bounds oversized frames uniformly', () => {
  const tap = new CdpSessionTap({ isLive: () => false })
  const errors: string[] = []

  const c1 = tap.attachConnection({ onError: r => errors.push(r) })
  const bigPayload = Buffer.from(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: 'y'.repeat(70_000) } }))
  c1.feed(encodeWsFrame(bigPayload))

  const c2 = tap.attachConnection({ onError: r => errors.push(r) })
  c2.feed(encodeWsFrame(Buffer.from('{"method":"Page.reload"}'), { rsv: 0x40 }))

  const c3 = tap.attachConnection({ onError: r => errors.push(r) })
  c3.feed(encodeWsFrame(Buffer.from('{"method":"Page.reload"}'), { mask: false }))

  tap.seal()
  assert.equal(errors.length, 2, 'non-zero RSV and unmasked frame both fail closed via onError')
  const entries = tap.entries.filter((e): e is CdpEntry => e.rec !== '_tap.summary')
  assert.ok(entries.some(e => e.method === '_tap.oversized' && e.bytes === bigPayload.length && e.innerMethod === 'Runtime.evaluate'))
  assert.ok(!entries.some(e => e.method === '_tap.disabled'), 'no _tap.disabled passthrough')
})

test('CdpSessionTap emits uniform bounded records with bytes/sha256 on eval/script, files on upload, sanitized nav URL, and bounded Target.sendMessageToTarget unwrap', () => {
  let uploadTriggered = 0
  const tap = new CdpSessionTap({
    isLive: () => false,
    onFileUpload: () => { uploadTriggered++ },
  })
  const conn = tap.attachConnection()
  const send = (obj: unknown) => conn.feed(encodeWsFrame(Buffer.from(JSON.stringify(obj))))

  const fnDecl = '(u, ...a) => u.evaluate(...a)'
  const evalExpr = '1 + 1'
  send({
    id: 1, sessionId: 'a1', method: 'Runtime.callFunctionOn',
    params: { functionDeclaration: fnDecl, arguments: [{ value: 1 }, { value: 'secret' }] },
  })
  send({ id: 2, sessionId: 'a1', method: 'Runtime.evaluate', params: { expression: evalExpr } })
  send({ id: 3, sessionId: 'a1', method: 'Input.insertText', params: { text: 'TopSecretPassword' } })
  send({ id: 4, sessionId: 'a1', method: 'DOM.setFileInputFiles', params: { files: ['/tmp/invoice.pdf'] } })
  send({ id: 5, sessionId: 'a1', method: 'Network.setExtraHTTPHeaders', params: { headers: { Authorization: 'Bearer secret123', 'X-Trace': '1' } } })
  send({ id: 6, sessionId: 'a1', method: 'DOMStorage.setDOMStorageItem', params: { key: 'auth_state', value: 'raw-token-value' } })
  send({ id: 7, sessionId: 'a1', method: 'Page.navigate', params: { url: 'javascript:alert(1)' } })

  const inner = JSON.stringify({ id: 8, method: 'Page.reload' })
  send({ id: 9, method: 'Target.sendMessageToTarget', params: { sessionId: 'beef01', message: inner } })
  const deep3 = JSON.stringify({ method: 'Target.sendMessageToTarget', params: { message: JSON.stringify({ method: 'Target.sendMessageToTarget', params: { message: inner } }) } })
  send({ id: 10, method: 'Target.sendMessageToTarget', params: { message: deep3 } })

  for (let i = 0; i < 3; i++) {
    send({ id: 20 + i, sessionId: 'a1', method: 'Input.dispatchMouseEvent', params: { type: 'mousePressed', button: 'left', x: 100, y: 200 } })
  }
  send({ id: 30, sessionId: 'opaque-secret-sid', method: 'Page.reload' })
  tap.seal()

  assert.equal(uploadTriggered, 1)
  const entries = tap.entries.filter((e): e is CdpEntry => e.rec !== '_tap.summary')

  const callFn = entries.find(e => e.method === 'Runtime.callFunctionOn')!
  assert.equal(callFn.bytes, Buffer.byteLength(fnDecl, 'utf8'))
  assert.equal(callFn.sha256, crypto.createHash('sha256').update(fnDecl).digest('hex'))
  assert.equal(callFn.cdpSession, 'a1')
  assert.ok(!JSON.stringify(callFn).includes('secret'))

  const evalRec = entries.find(e => e.method === 'Runtime.evaluate')!
  assert.equal(evalRec.bytes, Buffer.byteLength(evalExpr, 'utf8'))
  assert.equal(evalRec.sha256, crypto.createHash('sha256').update(evalExpr).digest('hex'))

  const ins = entries.find(e => e.method === 'Input.insertText')!
  assert.equal(ins.method, 'Input.insertText')
  assert.equal(ins.cdpSession, 'a1')
  assert.ok(!JSON.stringify(ins).includes('TopSecretPassword'))

  const upload = entries.find(e => e.method === 'DOM.setFileInputFiles')!
  assert.deepEqual(upload.files, ['/tmp/invoice.pdf'])

  const hdrs = entries.find(e => e.method === 'Network.setExtraHTTPHeaders')!
  assert.ok(!JSON.stringify(hdrs).includes('secret123'))

  const domSt = entries.find(e => e.method === 'DOMStorage.setDOMStorageItem')!
  assert.ok(!JSON.stringify(domSt).includes('raw-token-value'))

  const nav = entries.find(e => e.method === 'Page.navigate')!
  assert.equal(nav.url, 'javascript:[REDACTED]')

  assert.ok(entries.some(e => e.method === 'Page.reload' && e.cdpSession === 'beef01'))
  assert.ok(entries.some(e => e.method === 'Page.reload' && e.cdpSession?.startsWith('sid:')))
  assert.ok(!JSON.stringify(entries).includes('opaque-secret-sid'))
  assert.ok(entries.some(e => e.method === 'Target.sendMessageToTarget' && e.depthLimited === true))
  assert.equal(entries.filter(e => e.method === 'Input.dispatchMouseEvent').length, 3)

  const summary = tap.entries.find(e => e.rec === '_tap.summary') as any
  assert.equal(summary.depthLimited, 1)
})

test('drive tap records commands in CDP log with live: true AND populates SecretVault without leaking typed secrets', () => {
  const vault = new SecretVault()
  const tap = new CdpSessionTap({ vault, isLive: () => false })
  const drive1 = tap.attachConnection({ live: true, driveVault: true })
  drive1.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 1, method: 'Input.insertText', params: { text: '654321' } }))))
  drive1.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 2, method: 'Page.navigate', params: { url: 'https://app.example/pay?code=654321' } }))))
  drive1.close()

  // Second concurrent/separate drive connection keeps its own isolated DriveInputBuffer
  const drive2 = tap.attachConnection({ live: true, driveVault: true })
  drive2.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 1, method: 'Input.insertText', params: { text: 'AlphaPass' } }))))
  drive2.close()

  tap.seal()
  const entries = tap.entries.filter((e): e is CdpEntry => e.rec !== '_tap.summary')
  assert.equal(entries.length, 3)
  assert.ok(entries.every(e => e.live === true), 'every /view/drive entry carries live: true')
  assert.ok(!JSON.stringify(entries).includes('654321'), 'typed secret never appears in CDP log')
  assert.ok(!JSON.stringify(entries).includes('AlphaPass'), 'second drive secret never appears in CDP log')
  assert.equal(vault.scrub('code=654321 pw=AlphaPass').text, 'code=[REDACTED:vault] pw=[REDACTED:vault]')
})

test('nav URL sanitization and method/entry bounds prevent secret leaks and memory growth', () => {
  const vault = new SecretVault()
  vault.addTrustedDrive('MixedTenant99')
  vault.addTrustedDrive('MyMimeSec')
  vault.addTrustedDrive('MySecScheme')

  const tap = new CdpSessionTap({ vault, isLive: () => false, maxEntries: 50 })
  const conn = tap.attachConnection()

  const navInputs = [
    '\u0001java\tscript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'data:application/vnd.MyMimeSec+xml,abc',
    'https://MixedTenant99.example/secret?token=abc',
    'MySecScheme:payload',
    'blob:https://MixedTenant99.example/uuid',
  ]
  for (const [i, u] of navInputs.entries()) {
    conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: i + 1, method: 'Page.navigate', params: { url: u } }))))
  }
  conn.feed(encodeWsFrame(Buffer.from('not-valid-json{{{')))
  for (let i = 0; i < 300; i++) {
    conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 100 + i, method: `Custom.Method${i}` }))))
  }
  conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 900, method: '__proto__' }))))
  tap.seal()

  const json = JSON.stringify(tap.entries).toLowerCase()
  for (const secret of ['mixedtenant99', 'mymimesec', 'mysecscheme', '<script>']) {
    assert.ok(!json.includes(secret), `CDP log leaked ${secret}`)
  }
  assert.ok(tap.entries.length <= 51, 'entries bounded by maxEntries + _tap.summary')
  const summary = tap.entries.find(e => e.rec === '_tap.summary') as any
  assert.ok(Object.keys(summary.methodCounts).length <= 257)
  assert.equal(summary.methodCounts._unparsed, 1)
  assert.ok(summary.droppedCdp > 0)
})

test('CdpSessionTap buckets secret/data-like method names (B-36) and unwraps Target.sendMessageToTarget cleanly (B-37)', () => {
  const tap = new CdpSessionTap({ isLive: () => false })
  const conn = tap.attachConnection()

  // B-36: pattern secret and high-entropy data-like method names must never appear in methodCounts or entries
  const pat = 'ghp_1234567890abcdefghij123456'
  const highEnt = 'aB3dE9fG2hJ5kL8mN1pQ4rS7'
  conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 1, method: pat }))))
  conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 2, method: highEnt }))))

  // B-37: large Runtime.callFunctionOn wrapped in Target.sendMessageToTarget never logs arguments
  const fnDecl = '() => 1'
  const largeInner = JSON.stringify({
    id: 3,
    method: 'Runtime.callFunctionOn',
    params: { functionDeclaration: fnDecl, arguments: [{ value: 'A'.repeat(20_000) }] },
  })
  conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({
    id: 4,
    method: 'Target.sendMessageToTarget',
    params: { sessionId: 'deadbeef01', message: largeInner },
  }))))

  tap.seal()

  const summary = tap.entries.find(e => e.rec === '_tap.summary') as any
  assert.equal(summary.methodCounts[pat], undefined)
  assert.equal(summary.methodCounts[highEnt], undefined)
  assert.ok((summary.methodCounts._unknown_other ?? 0) >= 2)
  assert.ok(!JSON.stringify(tap.entries).includes(pat))
  assert.ok(!JSON.stringify(tap.entries).includes(highEnt))
  assert.ok(!JSON.stringify(tap.entries).includes('AAAA'))

  const entries = tap.entries.filter((e): e is CdpEntry => e.rec !== '_tap.summary')
  const bigCall = entries.find(e => e.method === 'Runtime.callFunctionOn' && e.cdpSession === 'deadbeef01')
  assert.ok(bigCall, 'expected wrapped Runtime.callFunctionOn entry')
  assert.equal(bigCall.bytes, Buffer.byteLength(fnDecl, 'utf8'))
  assert.equal(bigCall.sha256, crypto.createHash('sha256').update(fnDecl).digest('hex'))
})

test('CDP tap preserves real Chromium methods, caps custom schemes, and excludes routine drive chatter from detailed cap', () => {
  const tap = new CdpSessionTap({ isLive: () => false, maxEntries: 10 })
  const drive = tap.attachConnection({ live: true, driveVault: true })
  const agent = tap.attachConnection()

  // Routine high-frequency drive chatter must not consume detailed entry slots (S3-12 / S2-10)
  for (let i = 0; i < 50; i++) {
    drive.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: i + 1, method: 'Page.screencastFrameAck', params: { sessionId: i } }))))
    drive.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 100 + i, method: 'Input.dispatchMouseEvent', params: { type: 'mouseMoved', x: i, y: i } }))))
  }
  // Real Chromium method names longer/higher-entropy than data-key heuristic stay intact (S3-11)
  agent.feed(encodeWsFrame(Buffer.from(JSON.stringify({
    id: 200,
    method: 'Page.addScriptToEvaluateOnNewDocument',
    params: { source: 'window.__x = 1' },
  }))))
  agent.feed(encodeWsFrame(Buffer.from(JSON.stringify({
    id: 201,
    method: 'DOM.pushNodesByBackendIdsToFrontend',
    params: { backendNodeIds: [1] },
  }))))
  // Unbounded custom non-HTTP scheme emits fixed marker without leaking scheme text (Sol S3-04)
  agent.feed(encodeWsFrame(Buffer.from(JSON.stringify({
    id: 202,
    method: 'Page.navigate',
    params: { url: `customsecretscheme${'x'.repeat(200)}:payload` },
  }))))
  tap.seal()

  const entries = tap.entries.filter((e): e is CdpEntry => e.rec !== '_tap.summary')
  assert.equal(entries.length, 3, 'drive chatter left detailed slots open for agent commands')
  assert.ok(entries.some(e => e.method === 'Page.addScriptToEvaluateOnNewDocument' && typeof e.sha256 === 'string'))
  assert.ok(entries.some(e => e.method === 'DOM.pushNodesByBackendIdsToFrontend'))
  const nav = entries.find(e => e.method === 'Page.navigate')!
  assert.equal(nav.url, '_custom:[REDACTED]')
  const summary = tap.entries.find(e => e.rec === '_tap.summary') as any
  assert.equal(summary.methodCounts['Page.screencastFrameAck'], 50)
  assert.equal(summary.methodCounts['Input.dispatchMouseEvent'], 50)
  assert.equal(summary.droppedCdp, 0)
})

test('CdpSessionTap respects record:false (cdp:false) while still feeding SecretVault, and sanitizeNavUrl redacts data: payloads', () => {
  const vault = new SecretVault()
  const tap = new CdpSessionTap({ vault, isLive: () => true, record: false })
  const conn = tap.attachConnection({ live: true, driveVault: true })
  conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 1, method: 'Page.navigate', params: { url: 'https://portal.test/home' } }))))
  conn.feed(encodeWsFrame(Buffer.from(JSON.stringify({ id: 2, method: 'Input.insertText', params: { text: 'DriveVaultSecret998877' } }))))
  conn.close()
  const sealed = tap.seal()
  assert.equal(sealed.cdpCursor, 0)
  assert.deepEqual(tap.getPage(7), { oldestCursor: 0, nextCursor: 0, hasMore: false, dropped: 0, entries: [] })
  assert.equal(tap.getPage(0).entries.length, 0)
  assert.equal(vault.scrub('val=DriveVaultSecret998877').text, 'val=[REDACTED:vault]')
  assert.equal(sanitizeNavUrl('data:text/html,<!--TopSecretHtmlComment-->', vault), 'data:[REDACTED]')
})
