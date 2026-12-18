import { test } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import { Duplex } from 'node:stream'
import tls from 'node:tls'
import { BrowserSession } from '../src/browser.ts'
import { loadBlocklists } from '../src/blocklists.ts'
import {
  ByteBudget,
  startProxy,
  type LogRecord,
  type ProxyV2Options,
  type Site,
  type V2Entry,
} from '../src/proxy.ts'
import { SecretVault } from '../src/redact.ts'
import { Guard } from '../src/guard.ts'

const pem = execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=test', '-keyout', '-', '-out', '-'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString()
const tlsKey = { key: pem.slice(0, pem.indexOf('-----BEGIN CERTIFICATE')), cert: pem.slice(pem.indexOf('-----BEGIN CERTIFICATE')) }

async function setupHarness(t: any, proxyOpts?: ProxyV2Options, siteOverrides?: Partial<Site>) {
  const upstreamHits: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders; body: Buffer }> = []
  let upstreamHandler: ((req: http.IncomingMessage, res: http.ServerResponse, body: Buffer) => void) | undefined
  const upstream = http.createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const body = Buffer.concat(chunks)
      upstreamHits.push({ method: req.method!, url: req.url!, headers: req.headers, body })
      if (upstreamHandler) return upstreamHandler(req, res, body)
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, len: body.length }))
    })
  })
  upstream.on('upgrade', (req, socket) => {
    upstreamHits.push({ method: req.method!, url: req.url!, headers: req.headers, body: Buffer.alloc(0) })
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: ${accept}\r\n\r\n`)
    socket.end()
  })
  upstream.listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const upPort = (upstream.address() as net.AddressInfo).port

  const connects: string[] = []
  const viaProxy = http.createServer()
  viaProxy.on('connect', (_req, socket, head) => {
    connects.push(_req.url!)
    const target = net.connect(upPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      target.write(head)
      socket.pipe(target).pipe(socket)
    })
    socket.on('error', () => target.destroy())
    target.on('error', () => socket.destroy())
  })
  viaProxy.listen(0, '127.0.0.1')
  await once(viaProxy, 'listening')
  const viaPort = (viaProxy.address() as net.AddressInfo).port

  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-proxy-v2-`)
  const sockPath = `${dir}/proxy.sock`
  const log: LogRecord[] = []
  const site: Site = {
    hosts: ['t.example'],
    via: { url: `http://127.0.0.1:${viaPort}`, token: 'via-tok', hosts: ['t.example'] },
    ...siteOverrides,
  }
  const proxy = startProxy(sockPath, site, tlsKey, () => false, log, undefined, undefined, {
    siteName: 'erp',
    ...proxyOpts,
  })
  await once(proxy, 'listening')

  t.after(() => {
    proxy.controller.stopAdmission()
    viaProxy.close()
    viaProxy.closeAllConnections()
    upstream.close()
    upstream.closeAllConnections()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  const sendReq = (method: string, path: string, headers: Record<string, string> = {}, body?: Buffer | string, host = 't.example') =>
    new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
      const req = http.request({
        socketPath: sockPath,
        method,
        path: `http://${host}:${upPort}${path}`,
        headers: { host: `${host}:${upPort}`, ...headers },
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(c))
        res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks).toString() }))
      })
      req.on('error', reject)
      if (body !== undefined) req.end(body)
      else req.end()
    })

  return {
    sockPath,
    upPort,
    viaPort,
    connects,
    site,
    log,
    proxy,
    upstreamHits,
    sendReq,
    setHandler: (fn: typeof upstreamHandler) => { upstreamHandler = fn },
  }
}

const nextOffer = async (guard: Guard) => {
  const batch = await guard.poll(AbortSignal.timeout(1500))
  assert.equal(batch.requests.length, 1)
  const offer = batch.requests[0]
  assert.match(offer.id, /^[a-f0-9]{32}$/)
  assert.ok(offer.remainingMs > 0 && offer.remainingMs <= 2000)
  return offer
}

test('guard holds every method before CONNECT, sends only scrubbed evidence and releases the exact request once', async t => {
  const guard = new Guard('enforce')
  const vault = new SecretVault()
  vault.addTrustedHeader('pinpoint')
  const { sendReq, connects, upstreamHits, log } = await setupHarness(t, { guard, vault }, { siteName: 'catalog' })
  const body = '{ "action":"save", "qty":17 }'
  const send = () => sendReq('POST', '/update', {
    'content-type': 'application/json', authorization: 'Bearer nopublish', cookie: 'a=neither',
    referer: 'https://t.example/previous?msg=onlyhere',
  }, body)
  const pending = send()
  const { request, id } = await nextOffer(guard)
  assert.equal(connects.length, 0)
  assert.equal(request.seq, 1)
  assert.equal(request.bodyComplete, true)
  assert.deepEqual(request.target, { site: 'catalog' })
  assert.match(request.bodyPreview!, /qty.*17/)
  assert.doesNotMatch(JSON.stringify(request), /pinpoint|forgotten|hidevalue|nopublish|neither|onlyhere|status/)
  assert.equal(guard.answer(id, 'allow'), true)
  assert.equal(guard.answer(id, 'allow'), false)
  assert.equal((await pending).status, 200)
  assert.equal(upstreamHits[0].url, '/update')
  assert.equal(upstreamHits[0].body.toString(), body)
  assert.equal(upstreamHits[0].headers.authorization, 'Bearer nopublish')
  for (const method of ['POST', 'GET', 'HEAD', 'OPTIONS']) {
    const attempt = method === 'POST' ? send() : sendReq(method, '/possibly-action')
    const offer = await nextOffer(guard)
    assert.notEqual(offer.id, id)
    assert.equal(offer.request.method, method)
    assert.equal(guard.answer(id, 'allow'), false)
    assert.equal(guard.answer(offer.id, 'deny'), true)
    assert.equal((await attempt).status, 403)
  }
  assert.equal(upstreamHits.length, 1)
  const entries = log as V2Entry[]
  assert.equal(entries[0].guard?.id, id)
  assert.equal(entries[0].guard?.result, 'allow')
  assert.equal(entries[0].dispatch, 'dispatched')
  assert.ok(entries.slice(1).every(e => e.dispatch === 'not_dispatched' && e.guard?.result === 'deny' && e.blocked))
  assert.doesNotMatch(JSON.stringify(log), /pinpoint|forgotten|hidevalue|nopublish|neither|onlyhere/)
})

test('only exact typed form and JSON bodies qualify as protected evidence', async t => {
  const form = 'application/x-www-form-urlencoded'
  const json = 'application/json'
  const rejected: [string, string, Record<string, string>?][] = [
    [json, '{"id":9007199254740993}'], [json, '{"id":9007199254740992}'],
    [json, '{"id":0.9999999999999999999}'], [json, '{"id":1e600}'],
    [json, '{"id":-0}'], [json, '{"total":100.00}'], [json, '{"id":20,"id":55}'],
    [json, '{"name":"no","Name":"yes"}'], [json, '{"password":"forgotten","qty":17}'],
    [json, '{"card":"pinpoint"}'], [json, '{"echo":"nopublish neither"}'],
    [json, '{"payload":"https://site.test/otp/123456?item=private"}'], [json, '{"payload":"abc?qty=10"}'],
    [json, '{"payload":"%252Fcredential%253Dhidden"}'], [json, '[{"id":12345678987654321}]'],
    [form, 'action=save%26currency%3DCNY'], [form, 'item=A%2BB'], [form, 'a=b=c'],
    [form, 'item=1&ITEM=2'], [form, 'item=1&i%74em=2'], [form, 'item[]=1'],
    [form, 'item=1%2526other%253D2'], [form, 'item=%ZZ'], [form, 'item=%FF'],
    [form, '?action=save'], [form, 'a=1&&b=2'], [form, 'a=one;a=two'],
    [form, 'url=https%3A%2F%2Fother.test%2Faccount%3Fname%3Ddemo'],
    [form, 'next=%2Fotp%2F654321'], [form, 'item=%7B%22id%22%3A9007199254740993%7D'],
    ['', 'private-body'], ['text/plain', '{"act":"private-body"}'], ['text/xml', '<v>private-body</v>'],
    ['application/unknown', 'private-body'], [form + '; charset=iso-8859-1', 'item=private-body'],
    [form, 'item=private-body', { 'content-encoding': 'unrecognized' }],
    [form, 'item=private-body', { 'transfer-encoding': 'chunked' }],
  ]
  for (const mode of ['observe', 'enforce'] as const) {
    const guard = new Guard(mode)
    const vault = new SecretVault()
    vault.addTrustedHeader('pinpoint')
    const { sendReq, log, upstreamHits } = await setupHarness(t, { guard, vault })
    for (const [type, body, extra] of rejected) {
      const res = await sendReq('POST', '/write', {
        ...(type && { 'content-type': type }), cookie: 'a=neither', authorization: 'Bearer nopublish', ...extra,
      }, body)
      assert.equal(res.status, mode === 'observe' ? 200 : 403)
      const row = log.at(-1) as V2Entry
      assert.equal(row.guard?.result, 'unsupported', body)
      assert.equal(row.bodyPreview, undefined, body)
    }
    assert.equal(upstreamHits.length, mode === 'observe' ? rejected.length : 0)
    assert.doesNotMatch(JSON.stringify(log), /pinpoint|forgotten|nopublish|neither|private-body|654321/)
    for (const [type, body, preview] of [
      [form + ';charset=UTF-8', 'action=Save&name=North+Co&total=100.00', 'action=Save&name=North Co&total=100.00'],
      [form, 'currency=%55SD&label=%E4%BA%8C', 'currency=USD&label=二'],
      [json, '{ "items":[{"id":"9007199254740993","qty":10.25}], "ok":true }', '{"items":[{"id":"9007199254740993","qty":10.25}],"ok":true}'],
    ]) {
      const pending = sendReq('POST', '/write', { 'content-type': type }, body)
      const offer = await nextOffer(guard)
      assert.equal(offer.request.bodyPreview, preview)
      assert.equal(guard.answer(offer.id, 'allow'), true)
      assert.equal((await pending).status, 200)
      assert.equal(upstreamHits.at(-1)!.body.toString(), body)
    }
  }
})

test('guarded URLs and referrers never export credentials or opaque query and path data', async t => {
  for (const mode of ['observe', 'enforce'] as const) {
    const guard = new Guard(mode)
    const { sendReq, log, upstreamHits } = await setupHarness(t, { guard })
    const canary = '947165'
    const paths = [
      '/otp/' + canary, '/OTP' + canary, '/auth-' + canary, '/confirm/' + canary, '/session/' + canary, '/verify/' + canary, '/login;key=' + canary,
      '/%6Ftp/' + canary, '/item%2Fotp%2F' + canary, '/asset%253Ftoken%253D' + canary,
      '/normal?value=' + canary, '/normal?otp%3D' + canary + '=x', '/item;id=' + canary,
    ]
    for (const path of paths) {
      const res = await sendReq('GET', path)
      assert.equal(res.status, mode === 'observe' ? 200 : 403)
    }
    const next = sendReq('GET', '/asset/37', { referer: 'https://t.example/otp/' + canary })
    const offer = await nextOffer(guard)
    assert.equal(offer.request.path, '/asset/37')
    assert.equal(offer.request.from, undefined)
    assert.equal(guard.answer(offer.id, 'allow'), true)
    assert.equal((await next).status, 200)
    assert.equal(upstreamHits.length, mode === 'observe' ? paths.length + 1 : 1)
    assert.ok(!JSON.stringify([offer, log]).includes(canary))
    assert.ok((log as V2Entry[]).slice(0, -1).every(e => e.guard?.result === 'unsupported' && !e.actions.length))
  }
})

test('guard rejects unsupported messages and preserves hard controls, including after release', async t => {
  const guard = new Guard('enforce')
  const { sendReq, connects, log, site } = await setupHarness(t, { guard }, { hardExcept: ['bad.example'] })
  const json = { 'content-type': 'application/json' }
  const attempts = [
    sendReq('POST', '/binary', { 'content-type': 'application/octet-stream' }, 'opaque'),
    sendReq('POST', '/unknown', { 'content-type': 'application/x-protobuf' }, 'opaque'),
    sendReq('POST', '/large-preview', { 'content-type': 'text/plain' }, 'check item '.repeat(300)),
    sendReq('POST', '/stream', { 'transfer-encoding': 'chunked' }, 'text'),
    sendReq('POST', '/dup', json, '{"v":1,"v":2}'),
    sendReq('POST', '/bad', json, '{"v":1'),
    sendReq('POST', '/auth', json, '{"x":"do-not-persist"}'),
    sendReq('POST', '/huge', {}, 'x'.repeat(65537)),
    sendReq('GET', '/override', { 'x-http-method-override': 'privatevalue' }),
    sendReq('GET', '/', {}, '', 'bad.example'),
    sendReq('GET', '/socket', { connection: 'upgrade', upgrade: 'websocket' }),
  ]
  for (const res of await Promise.all(attempts)) assert.equal(res.status, 403)
  assert.doesNotMatch(JSON.stringify(log), /do-not-persist|privatevalue/i)
  assert.ok((log as V2Entry[]).every(e => e.dispatch === 'not_dispatched'))
  assert.ok((log as V2Entry[]).some(e => e.kind === 'upgrade' && e.guard?.result === 'unsupported'))
  const allowed = sendReq('GET', '/change')
  const { id } = await nextOffer(guard)
  site.hosts.length = 0
  assert.equal(guard.answer(id, 'allow'), false)
  assert.equal((await allowed).status, 403)
  assert.equal(connects.length, 0)
  assert.match((log.at(-1) as V2Entry).blocked!, /host/)
})

test('enforced GET reserves an audit outcome before an allow, and capacity is rechecked on release', async t => {
  const guard = new Guard('enforce')
  const small = await setupHarness(t, { guard, maxLogBytes: 12 * 1024 })
  const pending = small.sendReq('GET', '/effect')
  const { id } = await nextOffer(guard)
  const second = await small.sendReq('GET', '/another')
  assert.equal(second.status, 403)
  assert.match(second.body, /audit log full/)
  assert.equal(guard.answer(id, 'allow'), true)
  assert.equal((await pending).status, 200)
  assert.equal((small.log[0] as V2Entry).guard?.id, id)
  assert.equal((small.log[0] as V2Entry).dispatch, 'dispatched')
  assert.equal((await small.sendReq('HEAD', '/more')).status, 403)
  assert.equal(small.upstreamHits.length, 1)

  const other = new Guard('enforce')
  const limited = await setupHarness(t, { guard: other, maxUpstreams: 1 })
  let release!: () => void
  limited.setHandler((_req, res) => { release = () => res.end() })
  const a = limited.sendReq('GET', '/a')
  const first = await nextOffer(other)
  const b = limited.sendReq('GET', '/b')
  const last = await nextOffer(other)
  assert.equal(other.answer(first.id, 'allow'), true)
  await t.waitFor(() => assert.ok(release))
  assert.equal(other.answer(last.id, 'allow'), false)
  assert.equal((await b).status, 403)
  release()
  assert.equal((await a).status, 200)
  assert.equal(limited.upstreamHits.length, 1)
})

test('guarded upgrades without any origin response log an unknown outcome', async t => {
  const reject = http.createServer().listen(0, '127.0.0.1')
  reject.on('connect', (_req, sock) => sock.end('HTTP/1.1 403 Forbidden\r\n\r\n'))
  await once(reject, 'listening')
  t.after(() => reject.close())
  const via = { url: 'http://127.0.0.1:' + (reject.address() as net.AddressInfo).port, token: 'tunnel', hosts: ['t.example'] }
  for (const mode of ['observe', 'enforce'] as const) {
    const guard = new Guard(mode)
    if (mode === 'enforce') guard.takeover()
    const { sendReq, log } = await setupHarness(t, { guard }, { via })
    assert.equal((await sendReq('GET', '/socket', { connection: 'upgrade', upgrade: 'websocket' })).status, 502)
    assert.equal((log[0] as V2Entry).dispatch, 'unknown')
  }
})

test('guard polls are bounded, single-delivery and session-local; poll abort frees the waiter', async t => {
  const guard = new Guard('enforce')
  const other = new Guard('enforce')
  const { sendReq } = await setupHarness(t, { guard })
  const ctl = new AbortController()
  const first = guard.poll(ctl.signal)
  await assert.rejects(guard.poll(), { status: 409 })
  ctl.abort()
  assert.deepEqual(await first, { requests: [] })
  const pending = sendReq('GET', '/seed')
  const { request, id } = await nextOffer(guard)
  assert.equal(other.answer(id, 'allow'), false)
  assert.equal(guard.answer(id, 'deny'), true)
  assert.equal((await pending).status, 403)
  const ids = new Set()
  for (let i = 0; i < 64; i++) {
    const slot = guard.begin(performance.now())!
    assert.equal(slot.offer({ ...request, seq: i + 2 }), true)
    assert.equal(guard.answer(slot.id, 'allow'), false)
    ids.add(slot.id)
  }
  assert.equal(ids.size, 64)
  assert.equal(guard.begin(performance.now()), undefined)
  assert.equal((await sendReq('GET', '/overflow')).status, 403)
  for (let i = 0; i < 8; i++) {
    const { requests } = await guard.poll()
    assert.equal(requests.length, 8)
    for (const item of requests) assert.equal(ids.delete(item.id), true)
  }
  assert.equal(ids.size, 0)
  const waiter = guard.poll()
  guard.stop()
  assert.deepEqual(await waiter, { requests: [] })
})

test('guard deadline covers capture and polling, even when timers cannot run before the answer', async t => {
  const guard = new Guard('enforce')
  const byteBudget = new ByteBudget(100)
  const { sockPath, sendReq, connects, log } = await setupHarness(t, { guard, byteBudget })
  const pending = sendReq('GET', '/unanswered')
  const { id } = await nextOffer(guard)
  const now = performance.now()
  const clock = t.mock.method(performance, 'now', () => now + 2001)
  assert.equal(guard.answer(id, 'allow'), false)
  clock.mock.restore()
  assert.equal((await pending).status, 403)

  const slow = http.request({ socketPath: sockPath, method: 'POST', path: 'http://t.example/slow', headers: { 'content-length': '4' } })
  slow.write('x')
  const noReply = sendReq('GET', '/lost')
  const lost = await nextOffer(guard)
  const [res] = await once(slow, 'response')
  res.resume()
  slow.destroy()
  assert.equal(res.statusCode, 403)
  assert.equal((await noReply).status, 403)
  assert.equal(guard.answer(lost.id, 'allow'), false)
  assert.equal(byteBudget.getUsedBytes(), 0)
  assert.ok((log as V2Entry[]).every(e => e.guard?.result === 'timeout' && e.dispatch === 'not_dispatched'))
  assert.equal(connects.length, 0)
})

test('session and manual lease expiry fence the proxy even before delayed timer callbacks', async t => {
  const guard = new Guard('enforce')
  const { sendReq, connects } = await setupHarness(t, { guard })
  guard.setLifetime(1_000)
  const pending = sendReq('GET', '/ttl')
  const { id } = await nextOffer(guard)
  const drive = new Guard('enforce')
  const manual = await setupHarness(t, { guard: drive })
  drive.takeover()
  const now = performance.now()
  const clock = t.mock.method(performance, 'now', () => now + 1_100)
  assert.equal(guard.answer(id, 'allow'), false)
  assert.equal((await pending).status, 403)
  clock.mock.mockImplementation(() => now + 5_100)
  assert.equal(drive.renewDriver(), false)
  assert.equal((await manual.sendReq('GET', '/background')).status, 503)
  clock.mock.restore()
  assert.equal(connects.length + manual.connects.length, 0)
})

test('guard discards captures and outstanding offers on handover; manual remains private and bounded to the site', async t => {
  const guard = new Guard('enforce')
  const { sendReq, sockPath, log, upstreamHits, proxy } = await setupHarness(t, { guard })
  const slow = http.request({ socketPath: sockPath, method: 'POST', path: 'http://t.example/before', headers: { 'content-length': '5' } })
  slow.write('xy')
  const pending = sendReq('POST', '/pending', { 'content-type': 'application/json' }, '{"do":"act"}')
  const { id } = await nextOffer(guard)
  const slowResponse = once(slow, 'response')
  guard.takeover()
  assert.equal(guard.answer(id, 'allow'), false)
  assert.equal((await pending).status, 403)
  const [res] = await slowResponse
  res.resume()
  slow.destroy()
  assert.equal(res.statusCode, 403)
  const typed = 'manually-typed'
  assert.equal((await sendReq('POST', '/' + typed, { referer: 'https://t.example/' + typed }, typed)).status, 200)
  assert.equal((await sendReq('GET', '/' + typed, {}, '', 'blocked.example')).status, 403)
  assert.equal((await guard.poll()).requests.length, 0)
  assert.equal(upstreamHits.length, 1)
  assert.equal((log[2] as V2Entry).guard?.result, 'manual')
  assert.doesNotMatch(JSON.stringify(log), /manually-typed/)
  proxy.controller.finalizeAtSeal()
  assert.equal(guard.stopped, true)
  assert.throws(() => guard.takeover())
})

test('guard client abort, policy change, stopAdmission and seal cannot be answered', async t => {
  for (const why of ['abort', 'cancel', 'stop', 'seal']) {
    const guard = new Guard('enforce')
    const { sockPath, connects, proxy, log } = await setupHarness(t, { guard })
    const req = http.get({ socketPath: sockPath, path: 'http://t.example/abort' }, r => r.resume())
    req.on('error', () => {})
    const { id } = await nextOffer(guard)
    if (why === 'abort') {
      req.destroy()
      await t.waitFor(() => assert.equal(log.length, 1))
    } else if (why === 'cancel') guard.cancelAll()
    else if (why === 'stop') proxy.controller.stopAdmission()
    else proxy.controller.finalizeAtSeal()
    assert.equal(guard.answer(id, 'allow'), false)
    assert.equal(connects.length, 0)
    assert.equal((log[0] as V2Entry).guard?.result, 'cancelled')
    assert.equal((log[0] as V2Entry).dispatch, 'not_dispatched')
  }
})

test('observe sends upload evidence before response, does not wait for or obey the hypothetical verdict', async t => {
  const guard = new Guard('observe')
  const { sendReq, setHandler, log, upstreamHits } = await setupHarness(t, { guard })
  let respond!: () => void
  setHandler((_req, res) => { respond = () => res.writeHead(202).end() })
  const pending = sendReq('POST', '/create', { 'content-type': 'application/json' }, '{"count":1}')
  const { id, request } = await nextOffer(guard)
  assert.match(request.bodyPreview!, /count/)
  assert.ok(!('status' in request))
  await t.waitFor(() => assert.equal(upstreamHits.length, 1))
  assert.equal(guard.answer(id, 'deny'), true)
  respond()
  assert.equal((await pending).status, 202)
  assert.equal((log[0] as V2Entry).guard?.result, 'observe')
  assert.equal((log[0] as V2Entry).guard?.id, id)
  setHandler(undefined)
  assert.equal((await sendReq('GET', '/next')).status, 200)
  assert.equal((await nextOffer(guard)).request.path, '/next')
})

test('method override escalation only: POST+Override:GET stays write; override or body on safe verb forces isWrite', async t => {
  const { sendReq, log } = await setupHarness(t)

  await sendReq('POST', '/a', { 'x-http-method-override': 'GET', 'content-type': 'application/json' }, '{"x":1}')
  await sendReq('GET', '/b', { 'x-http-method-override': 'delete' })
  await sendReq('GET', '/c', { 'x-http-method-override': 'GET, DELETE' })
  await sendReq('GET', '/d', { 'x-http-method-override': 'bad!verb' })
  await sendReq('OPTIONS', '/e', { 'content-type': 'application/json', 'content-length': '7' }, '{"a":1}')

  const entries = log.filter((e): e is V2Entry => !e.rec)
  assert.equal(entries.length, 5)
  assert.equal(entries[0].isWrite, true)
  assert.equal(entries[0].effectiveMethod, 'POST')
  assert.equal(entries[1].isWrite, true)
  assert.equal(entries[1].effectiveMethod, 'DELETE')
  assert.equal(entries[2].isWrite, true)
  assert.equal(entries[3].isWrite, true)
  assert.equal(entries[4].isWrite, true)
})

test('Expect: 100-continue forwards body and strips expect upstream; unsupported Expect returns 417 without reaching upstream', async t => {
  const { sendReq, upstreamHits, log } = await setupHarness(t)

  const r1 = await sendReq('POST', '/continue', { expect: '100-continue', 'content-type': 'application/json' }, '{"hello":"world"}')
  assert.equal(r1.status, 200)
  assert.equal(upstreamHits.length, 1)
  assert.equal(upstreamHits[0].headers['expect'], undefined)
  assert.equal(upstreamHits[0].body.toString(), '{"hello":"world"}')

  const r2 = await sendReq('POST', '/bad-expect', { expect: '999-unknown' }, 'abc')
  assert.equal(r2.status, 417)
  assert.equal(upstreamHits.length, 1)
  assert.ok(log.some(e => !e.rec && e.status === 417 && e.blocked === 'expectation failed'))
})

test('long-lived stream emits immutable incomplete entry at streamTimeoutMs and separate http_end on completion', async t => {
  const { sendReq, setHandler, log } = await setupHarness(t, { streamTimeoutMs: 60 })
  setHandler((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/event-stream' })
    res.write('data: hello\n\n')
    setTimeout(() => res.end('data: bye\n\n'), 160)
  })
  const r = await sendReq('GET', '/events')
  assert.equal(r.status, 200)
  const first = log.find((e): e is V2Entry => !e.rec && e.incomplete === true)
  const late = log.find(e => e.rec === 'http_end')
  assert.ok(first)
  assert.ok(late && late.ref === first.n && (late.resBytes ?? 0) > 0)
})

test('log-full 403 refusal is scoped strictly to writes to site.hosts; non-site writes count-and-drop and non-write upgrades pass', async t => {
  const { sendReq, sockPath, upPort, log, proxy, site } = await setupHarness(t, { maxLogBytes: 14 * 1024 })
  // Allow other.example through via too, while NOT in site.hosts (simulating an open/telemetry host)
  site.via!.hosts.push('cdn.example')

  // Fill the log with site.hosts writes until the next site.hosts write gets 403 audit log full
  let got403 = false
  for (let i = 0; i < 40; i++) {
    const r = await sendReq('POST', `/write/${i}`, { 'content-type': 'application/json' }, JSON.stringify({ n: i }))
    if (r.status === 403 && r.body.includes('audit log full')) {
      got403 = true
      break
    }
  }
  assert.equal(got403, true, 'write to site.hosts refused 403 audit log full')

  // Non-write WebSocket upgrade MUST still succeed (101) when log is full
  const wsRes = await new Promise<string>(resolve => {
    const s = net.connect(sockPath)
    s.write(`GET http://t.example:${upPort}/ws HTTP/1.1\r\nhost: t.example:${upPort}\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n`)
    const chunks: Buffer[] = []
    s.on('data', c => chunks.push(c))
    s.on('end', () => resolve(Buffer.concat(chunks).toString()))
  })
  assert.match(wsRes, /^HTTP\/1\.1 101/, 'non-write upgrade passes even when log is full')

  // Non-site-host write in an open session is NOT refused 403 when log is full; it dispatches and counts as dropped
  const blSrv = http.createServer((_req, res) => res.end('evil.example\n')).listen(0, '127.0.0.1')
  await once(blSrv, 'listening')
  t.after(() => blSrv.close())
  const prevBl = process.env.BROWSER_BLOCKLISTS
  process.env.BROWSER_BLOCKLISTS = `http://127.0.0.1:${(blSrv.address() as net.AddressInfo).port}/`
  await loadBlocklists()
  if (prevBl === undefined) delete process.env.BROWSER_BLOCKLISTS
  else process.env.BROWSER_BLOCKLISTS = prevBl

  const hOpen = await setupHarness(t, { maxLogBytes: 100 }, { hosts: ['erp.example'], open: true })
  hOpen.site.via!.hosts = ['erp.example', 'other.example']

  const sendHttps = (sPath: string, host: string, reqPath: string) => new Promise<string>((resolve, reject) => {
    const raw = net.connect(sPath)
    raw.once('error', reject)
    raw.write(`CONNECT ${host}:443 HTTP/1.1\r\nhost: ${host}:443\r\n\r\n`)
    raw.once('data', () => {
      const sock = tls.connect({ socket: raw, rejectUnauthorized: false, servername: host })
      sock.once('error', reject)
      const chunks: Buffer[] = []
      sock.on('data', c => chunks.push(c))
      sock.on('end', () => resolve(Buffer.concat(chunks).toString()))
      sock.write(`POST ${reqPath} HTTP/1.1\r\nhost: ${host}\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}`)
    })
  })

  // Write to site.hosts (erp.example) refused 403 audit log full
  const erpFull = await sendHttps(hOpen.sockPath, 'erp.example', '/pay')
  assert.match(erpFull, /^HTTP\/1\.1 403/)
  assert.match(erpFull, /audit log full/)

  // Write to non-site host (other.example) is NOT refused 403 audit log full; it counts as dropped
  const otherFull = await sendHttps(hOpen.sockPath, 'other.example', '/beacon')
  assert.doesNotMatch(otherFull, /^HTTP\/1\.1 403/, 'non-site-host write must not be refused 403 when log is full')
  const openSnap = hOpen.proxy.controller.finalizeAtSeal()
  assert.equal(openSnap.refusedFull, 1)
  assert.ok(openSnap.droppedGets >= 1)

  // GET to t.example still succeeds (200) even when site writes are refused 403
  const getWhenFull = await sendReq('GET', '/still-works')
  assert.equal(getWhenFull.status, 200)

  const snap = proxy.controller.finalizeAtSeal()
  assert.ok(snap.refusedFull >= 1)
  assert.ok(log.some(e => e.rec === '_summary'))
})

test('internalHosts refuses private/internal IPs for all hosts not in internalHosts', async t => {
  const { sendReq } = await setupHarness(t, undefined, {
    hosts: ['10.1.2.3', '192.168.1.5'],
    internalHosts: ['10.1.2.3'],
    via: undefined,
  })
  // 192.168.1.5 is exact-listed in site.hosts, NOT in internalHosts -> refused 403 internal address!
  const blocked = await sendReq('GET', '/', {}, undefined, '192.168.1.5')
  assert.equal(blocked.status, 403)
  assert.match(blocked.body, /internal address/)

  // Empty internalHosts: [] refuses private IP even if exact-listed in site.hosts
  const h2 = await setupHarness(t, undefined, {
    hosts: ['10.1.2.3'],
    internalHosts: [],
    via: undefined,
  })
  const blocked2 = await h2.sendReq('GET', '/', {}, undefined, '10.1.2.3')
  assert.equal(blocked2.status, 403)
  assert.match(blocked2.body, /internal address/)
})

test('exit scrubDeep scrubs vault secrets from URLs, Referers, bodyPreview, and errors', async t => {
  const vault = new SecretVault()
  vault.addTrustedDrive('TopSecretRef99')
  const { sendReq, log } = await setupHarness(t, { vault })
  await sendReq('POST', '/check/TopSecretRef99?q=TopSecretRef99', {
    referer: 'https://t.example/page/TopSecretRef99',
    'content-type': 'application/json',
  }, JSON.stringify({ TopSecretRef99: 'x', ok: 1 }))
  const json = JSON.stringify(log)
  assert.ok(!json.includes('TopSecretRef99'), 'vault secret never appears anywhere in proxy log')
  assert.ok(json.includes('[REDACTED:vault]'))
})

test('finalizeAtSeal records in-flight POST as dispatch: unknown, preserves bodyPreview, and releases ByteBudget to 0', async t => {
  const byteBudget = new ByteBudget()
  const { sockPath, upPort, setHandler, proxy, log } = await setupHarness(t, { byteBudget })
  let reqArrivedResolve!: () => void
  const reqArrived = new Promise<void>(r => { reqArrivedResolve = r })
  setHandler((_req, _res) => { reqArrivedResolve() })

  const req = http.request({
    socketPath: sockPath,
    method: 'POST',
    path: `http://t.example:${upPort}/hang`,
    headers: { host: `t.example:${upPort}`, 'content-type': 'application/json' },
  })
  req.on('error', () => {})
  req.end('{"pending":true,"amount":42}')
  await reqArrived

  assert.ok(byteBudget.getUsedBytes() > 0)
  proxy.controller.finalizeAtSeal()
  assert.equal(byteBudget.getUsedBytes(), 0)

  const entry = log.find((e): e is V2Entry => !e.rec && e.path === '/hang')
  const summary = log.find(e => e.rec === '_summary')
  assert.ok(entry)
  assert.equal(entry.dispatch, 'unknown')
  assert.equal(entry.incomplete, true)
  assert.equal(entry.bodyPreview, '{"pending":true,"amount":42}')
  assert.equal(summary?.incompleteAtSeal, 1)
})

test('seal() times out hanging storageState() and pw.close() and resolves promptly with state: null', async () => {
  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-seal-timeout-`)
  const s = new BrowserSession('seal-to-test', dir, 'test-label', { hosts: [] }, false, { sealTimeoutMs: 50 })
  s.pw = {
    isConnected: () => true,
    contexts: () => [{ storageState: () => new Promise(() => {}) }],
    close: () => new Promise(() => {}),
  } as any

  const t0 = performance.now()
  const snap = await s.seal()
  const elapsed = performance.now() - t0
  assert.equal(snap.sealed, true)
  assert.equal(snap.state, null)
  assert.ok(elapsed < 1000, `seal() should not hang (took ${elapsed.toFixed(0)}ms)`)
})

test('CONNECT after stopAdmission/finalizeAtSeal attaches socket error handler before 503 flush', async t => {
  for (const mode of ['stopAdmission', 'finalizeAtSeal'] as const) {
    const { proxy } = await setupHarness(t)
    proxy.controller[mode]()

    const written: Buffer[] = []
    const sock = new Duplex({
      read() {},
      write(chunk, _enc, cb) {
        written.push(Buffer.from(chunk))
        cb(Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' }))
      },
    })

    assert.doesNotThrow(() => {
      proxy.emit('connect', { url: 't.example:443' } as http.IncomingMessage, sock as unknown as net.Socket, Buffer.alloc(0))
    })
    await new Promise(r => setImmediate(r))
    assert.match(Buffer.concat(written).toString(), /^HTTP\/1\.1 503 Service Unavailable/)
    assert.equal(sock.listenerCount('error') > 0, true, `${mode}: error listener attached`)
    assert.equal(sock.destroyed, true, `${mode}: socket destroyed on RST`)
  }
})

test('A2-02: vault secrets equal to fixed V2Entry keys or site hostname never crash proxy or corrupt schema keys', async t => {
  const vault = new SecretVault()
  vault.addTrustedHeader('authority')
  vault.addTrustedDrive('method')
  vault.addTrustedDrive('status')
  vault.addTrustedDrive('t.example')

  const { sendReq, log } = await setupHarness(t, { vault })
  const r = await sendReq(
    'POST',
    '/submit',
    { 'content-type': 'application/json' },
    JSON.stringify({ authority: 'secret-val', normal: 1 }),
  )
  assert.equal(r.status, 200)
  const entry = log.find((e): e is V2Entry => !e.rec && e.path === '/submit')
  assert.ok(entry, 'V2Entry must be recorded with intact top-level keys')
  assert.equal(entry.method, 'POST')
  assert.equal(entry.status, 200)
  assert.equal(entry.isWrite, true)
  assert.equal(typeof entry.authority, 'string')
  assert.ok(entry.authority.includes('[REDACTED:vault]'), 'authority value still scrubbed')
  assert.ok(entry.bodyPreview?.includes('[REDACTED:vault]'), 'vault secret scrubbed inside bodyPreview')
  assert.ok(entry.bodyPreview?.includes('"normal":1'))
  assert.equal(entry.bodyPreview?.includes('secret-val'), true)
})

test('a late guarded outcome confirms dispatch only if the origin supplied response headers', async t => {
  const guard = new Guard('enforce')
  const { sendReq, setHandler, log } = await setupHarness(t, { guard, streamTimeoutMs: 25 }, { siteName: 'catalog' })
  for (const headers of [true, false]) {
    setHandler((_req, res) => { setTimeout(() => {
      if (headers) res.writeHead(201).end('created')
      else res.destroy()
    }, 80) })
    const path = headers ? '/confirmed' : '/lost'
    const pending = sendReq('POST', path, { 'content-type': 'application/json' }, '{"action":"save"}')
    const { id } = await nextOffer(guard)
    assert.equal(guard.answer(id, 'allow'), true)
    assert.equal((await pending).status, headers ? 201 : 502)
    const first = log.find((e): e is V2Entry => !e.rec && e.guard?.id === id)
    assert.equal(first?.dispatch, 'unknown')
    assert.equal(first?.incomplete, true)
    const end = log.find(e => e.rec === 'http_end' && e.ref === first?.n)
    assert.ok(end && end.rec === 'http_end')
    assert.equal(end.status, headers ? 201 : 502)
    assert.equal(end.dispatch, headers ? 'dispatched' : 'unknown')
  }
})

test('A2-19: slow request whose headers arrive after streamTimeoutMs reports final HTTP status in http_end', async t => {
  const { sendReq, setHandler, log } = await setupHarness(t, { streamTimeoutMs: 50 })
  setHandler((_req, res) => {
    setTimeout(() => {
      res.writeHead(201, { 'content-type': 'application/json' }).end('{"created":true}')
    }, 130)
  })
  const r = await sendReq('POST', '/slow-create', { 'content-type': 'application/json' }, '{"a":1}')
  assert.equal(r.status, 201)

  const initial = log.find((e): e is V2Entry => !e.rec && e.path === '/slow-create')
  const late = log.find(e => e.rec === 'http_end' && e.ref === initial?.n)
  assert.ok(initial)
  assert.equal(initial.status, 0)
  assert.equal(initial.incomplete, true)
  assert.ok(late && late.rec === 'http_end')
  assert.equal(late.status, 201)
  assert.equal(late.incomplete, undefined)
  assert.ok((late.resBytes ?? 0) > 0)
})

test('proxy V2 entries emit double-scrubbed <=2 KiB bodyPreview (omitted on auth/live/binary/multipart/HTML) with 256 KiB session budget', async t => {
  const vault = new SecretVault()
  vault.addTrustedHeader('LiveCookieSecret88')
  const { sendReq, log } = await setupHarness(t, { vault })

  await sendReq('POST', '/graphql', { 'content-type': 'application/json' }, JSON.stringify({ query: 'mutation M { ok }', variables: { id: 7 }, password: 'InlinePw1', note: 'tok=LiveCookieSecret88' }))
  await sendReq('POST', '/soap', { 'content-type': 'text/xml', soapaction: '"ApproveVoucher"' }, '<soap:Envelope><soap:Body><ApproveVoucher/></soap:Body></soap:Envelope>')
  await sendReq('POST', '/bin', { 'content-type': 'application/octet-stream' }, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
  await sendReq('POST', '/html', { 'content-type': 'text/html' }, '<form><input type="password" value="HtmlPw2"></form>')
  await sendReq('POST', '/login', { 'content-type': 'application/json' }, JSON.stringify({ user: 'alice', note: 'auth-body' }))

  const entries = log.filter((e): e is V2Entry => !e.rec)
  assert.equal(entries.length, 5)

  const [gql, soap, bin, html, auth] = entries
  assert.deepEqual(gql.actions, [{ family: 'rest', op: 'rest:POST', resource: '/graphql', coverage: 'complete' }])
  assert.equal('bodyShape' in gql, false)
  assert.equal(gql.reqOmitted, undefined)
  assert.equal('graphqlOp' in gql, false)
  assert.ok(gql.bodyPreview && Buffer.byteLength(gql.bodyPreview, 'utf8') <= 2048)
  assert.ok(gql.bodyPreview.includes('mutation M { ok }'))
  assert.ok(gql.bodyPreview.includes('[REDACTED]') && gql.bodyPreview.includes('[REDACTED:vault]'))
  assert.ok(!gql.bodyPreview.includes('InlinePw1') && !gql.bodyPreview.includes('LiveCookieSecret88'))

  assert.deepEqual(soap.actions, [{ family: 'rest', op: 'rest:POST', resource: '/soap', coverage: 'complete' }])
  assert.equal(soap.hdr, undefined)
  assert.equal(soap.reqOmitted, undefined)
  assert.ok(soap.bodyPreview?.includes('ApproveVoucher'))

  assert.deepEqual(bin.actions, [{ family: 'rest', op: 'rest:POST', resource: '/bin', coverage: 'partial' }])
  assert.equal(bin.reqOmitted, 'binary')
  assert.equal('bodyPreview' in bin, false)

  assert.equal('bodyPreview' in html, false)
  assert.equal(auth.reqOmitted, 'auth-url')
  assert.equal('bodyPreview' in auth, false)

  // Budget exhaustion sets reqOmitted: 'budget' and omits bodyPreview
  const tinyBudget = new ByteBudget(4)
  const h2 = await setupHarness(t, { byteBudget: tinyBudget })
  await h2.sendReq('POST', '/over-budget', { 'content-type': 'application/json' }, JSON.stringify({ big: 'payload-over-budget' }))
  const budgetEntry = h2.log.find((e): e is V2Entry => !e.rec && e.path === '/over-budget')
  assert.ok(budgetEntry)
  assert.equal(budgetEntry.reqOmitted, 'budget')
  assert.equal('bodyPreview' in budgetEntry, false)

  // Per-session preview byte budget caps total persisted bodyPreview bytes while still recording HTTP entries and completeness reason
  const hCap = await setupHarness(t, { maxPreviewBytes: 60 })
  await hCap.sendReq('POST', '/p1', { 'content-type': 'application/json' }, JSON.stringify({ msg: 'first-entry-fits-easily' }))
  await hCap.sendReq('POST', '/p2', { 'content-type': 'application/json' }, JSON.stringify({ msg: 'second-entry-exceeds-60-byte-session-cap' }))
  const p1 = hCap.log.find((e): e is V2Entry => !e.rec && e.path === '/p1')
  const p2 = hCap.log.find((e): e is V2Entry => !e.rec && e.path === '/p2')
  assert.ok(p1?.bodyPreview?.includes('first-entry-fits-easily'))
  assert.equal(p2?.status, 200)
  assert.equal('bodyPreview' in p2!, false, 'session preview cap omits bodyPreview on overflow entries')
  assert.ok(p2?.completeness.reasons?.includes('preview-budget'), 'session preview cap stamps preview-budget completeness reason')

  // Audit Angle A regressions:
  // 1. Pre-vault 2 KiB head+tail boundary MUST NOT split vaulted secrets, and nested JSON double-escaping MUST NOT evade SecretVault
  const vaultA = new SecretVault()
  const boundaryCookie = 'Tok8fK2mN9pQ4rS7vX1z'
  const driveSecret = 'MySecretPass2026!'
  const escSecret = 'My"Pass\\99'
  const xmlSecret = 'P@ss&Word<1>'
  vaultA.ingestSetCookie(`sid="${boundaryCookie}"; Path=/; HttpOnly`)
  vaultA.addTrustedDrive(driveSecret)
  vaultA.addTrustedDrive(escSecret)
  vaultA.addTrustedDrive(xmlSecret)
  vaultA.addTrustedDrive('REDACTED')
  const hVault = await setupHarness(t, { vault: vaultA })

  const headPad = 'a'.repeat(1520)
  const midPad = 'b'.repeat(2500)
  const tailPad = 'c'.repeat(504)
  await hVault.sendReq('POST', '/vault-boundary', { 'content-type': 'application/json' }, JSON.stringify({
    note: `${headPad}${boundaryCookie}${midPad}${driveSecret}${tailPad}`,
    blob: JSON.stringify({ inner: escSecret }),
  }))
  await hVault.sendReq('POST', '/vault-xml', { 'content-type': 'application/xml' }, `<req><memo>P@ss&amp;Word&lt;1&gt;</memo><tok>${boundaryCookie}</tok></req>`)
  await hVault.sendReq('POST', '/vault-redact-cap', { 'content-type': 'application/json' }, JSON.stringify({
    text: `${'REDACTED '.repeat(260)}`,
  }))
  await hVault.sendReq('POST', '/login.aspx', { 'content-type': 'application/x-www-form-urlencoded' }, 'ctl00$Main$Pass=EnterprisePw123&user=alice')

  const vBound = hVault.log.find((e): e is V2Entry => !e.rec && e.path === '/vault-boundary')!
  assert.ok(vBound.bodyPreview && Buffer.byteLength(vBound.bodyPreview, 'utf8') <= 2048)
  assert.equal(vBound.bodyPreview.includes('Tok8fK2m'), false, 'head boundary must not leak vaulted cookie fragment')
  assert.equal(vBound.bodyPreview.includes('Pass2026'), false, 'tail boundary must not leak vaulted drive fragment')
  assert.equal(vBound.bodyPreview.includes('My\\"Pass'), false, 'nested JSON vaulted secret must be scrubbed')
  assert.equal(vBound.bodyPreview.includes('My"Pass'), false)

  const vXml = hVault.log.find((e): e is V2Entry => !e.rec && e.path === '/vault-xml')!
  assert.ok(vXml.bodyPreview)
  assert.equal(vXml.bodyPreview.includes('P@ss'), false, 'XML-entity vaulted secret must be scrubbed')
  assert.equal(vXml.bodyPreview.includes(boundaryCookie), false, 'RFC 6265 quoted cookie inner value must be scrubbed')

  const vCap = hVault.log.find((e): e is V2Entry => !e.rec && e.path === '/vault-redact-cap')!
  assert.ok(vCap.bodyPreview && Buffer.byteLength(vCap.bodyPreview, 'utf8') <= 2048, 'double SecretVault scrub must never expand past 2048 bytes')
  assert.equal(vCap.bodyPreview.includes('[[REDACTED:vault]:vault]'), false, 'sentinel must not be re-scrubbed')

  const vAspx = hVault.log.find((e): e is V2Entry => !e.rec && e.path === '/login.aspx')!
  assert.equal(vAspx.reqOmitted, 'auth-url')
  assert.equal('bodyPreview' in vAspx, false, '/login.aspx must omit bodyPreview')

  // 2. >64 KiB truncated unclosed nested JSON string & cut-edge static token at byte 65536 must NOT leak
  const nestedTrunc = Buffer.from(`{"payload":"{\\"password\\":\\"OversizedLeafPw88\\",\\"pad\\":\\"${'a'.repeat(70_000)}"}`)
  await hVault.sendReq('POST', '/trunc-nested', { 'content-type': 'application/json' }, nestedTrunc)
  const vTruncNested = hVault.log.find((e): e is V2Entry => !e.rec && e.path === '/trunc-nested')!
  assert.equal((vTruncNested.bodyPreview ?? '').includes('OversizedLeafPw88'), false, 'truncated unclosed nested JSON secret must fail closed')

  const cutEdgeTok = 'ghp_1234567890abcdefghij123456'
  const cutEdgePrefix = 'x'.repeat(65_536 - 18)
  await hVault.sendReq('POST', '/trunc-edge', { 'content-type': 'text/plain' }, Buffer.from(cutEdgePrefix + cutEdgeTok))
  const vTruncEdge = hVault.log.find((e): e is V2Entry => !e.rec && e.path === '/trunc-edge')!
  assert.equal((vTruncEdge.bodyPreview ?? '').includes('ghp_1234567890'), false, 'truncated prefix must use head-only truncation so 64 KiB cut edge never leaks')
})

test('exact 65,536-byte body is marked complete while 65,537 bytes is marked truncated (S3-14)', async t => {
  const { sendReq, log } = await setupHarness(t)
  const exact64k = Buffer.from(`{"pad":"${'a'.repeat(65_536 - 10)}"}`)
  assert.equal(exact64k.length, 65_536)
  const over64k = Buffer.from(`{"pad":"${'a'.repeat(65_537 - 10)}"}`)
  assert.equal(over64k.length, 65_537)

  await sendReq('POST', '/exact64k', { 'content-type': 'application/json' }, exact64k)
  await sendReq('POST', '/over64k', { 'content-type': 'application/json' }, over64k)

  const eExact = log.find((e): e is V2Entry => !e.rec && e.path === '/exact64k')!
  const eOver = log.find((e): e is V2Entry => !e.rec && e.path === '/over64k')!
  assert.equal(eExact.bodyComplete, true)
  assert.equal(eExact.completeness.transport, 'complete')
  assert.equal(eOver.bodyComplete, false)
  assert.equal(eOver.completeness.transport, 'truncated')
})

test('proxy stamps logoutNav on raw document navigations before query templating and omits it for false/subresources', async t => {
  const { sendReq, log } = await setupHarness(t)
  await sendReq('GET', '/jde/E1Menu.maf?jdeowpAction=jdeLogout', { 'sec-fetch-dest': 'document' })
  await sendReq('GET', '/home?logout=false', { 'sec-fetch-dest': 'document' })
  await sendReq('GET', '/logout', { 'sec-fetch-dest': 'image' })

  const entries = log.filter((e): e is V2Entry => !e.rec)
  const jde = entries.find(e => e.path === '/jde/E1Menu.maf')!
  const home = entries.find(e => e.path === '/home')!
  const img = entries.find(e => e.path === '/logout')!
  assert.equal(jde.logoutNav, true)
  assert.ok(jde.url.includes('jdeowpAction=<str>'))
  assert.equal(home.logoutNav, undefined)
  assert.ok(home.url.includes('logout=<bool>'))
  assert.equal(img.logoutNav, undefined)
  // Blocked host logout URL must NOT stamp logoutNav:true
  const { sendReq: sendBlocked, log: blockedLog } = await setupHarness(t, undefined, { hosts: ['other.example'] })
  await sendBlocked('GET', '/logout', { 'sec-fetch-dest': 'document' })
  const blockedEntry = blockedLog.find((e): e is V2Entry => !e.rec && e.blocked !== undefined)!
  assert.equal(blockedEntry.logoutNav, undefined)

  // Round 5: missing sec-fetch-dest with sec-fetch-mode:cors + accept:text/html must NOT stamp logoutNav:true
  await sendReq('GET', '/logout?from=cors', { 'sec-fetch-mode': 'cors', accept: 'text/html' })
  const corsEntry = log.find((e): e is V2Entry => !e.rec && e.url.includes('from='))!
  assert.equal(corsEntry.logoutNav, undefined)
})
