import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { setTimeout as delay } from 'node:timers/promises'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import net from 'node:net'
import { chromium } from 'playwright-core'

// The browser stays in its normal networkless container. Both the upstream
// proxy and the only website it can reach are loopback test servers.
const hits: string[] = []
const portal = http.createServer((req, res) => {
  hits.push(req.url!)
  req.resume()
  if (req.url === '/first') return res.writeHead(302, { location: '/ready' }).end()
  res.writeHead(200, { 'content-type': 'text/html' }).end('<link rel="icon" href="data:,"><title>Local</title>')
})
const via = http.createServer()
const listen = async (server: net.Server) => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as net.AddressInfo).port
}
let service: ChildProcess
let port: number
const key = 'test-only'
const headers = { authorization: `Bearer ${key}` }
const site = { siteName: 'sample', hosts: ['site.test'], start_url: 'http://site.test/first', via: { url: '', hosts: ['site.test'], token: 'test-tunnel' } }
const spec = { site, audit: true, auditV2: { v: 2 }, guard: { v: 1, mode: 'enforce' } }
const api = async (method: string, path: string, data?: unknown, bearer = key) => {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method, headers: { authorization: `Bearer ${bearer}` }, body: JSON.stringify(data), signal: AbortSignal.timeout(45_000),
  })
  if (path.includes('/guard') || path === '/v5/sessions' || (/^\/sessions\//.test(path) && res.status < 400)) assert.equal(res.headers.get('cache-control'), 'no-store')
  const body = res.headers.get('content-type')?.includes('json') ? await res.json() : await res.text()
  return { status: res.status, body }
}
const open = async (config = spec) => {
  const { status, body } = await api('POST', '/v5/sessions', config)
  assert.equal(status, 201, JSON.stringify(body))
  assert.deepEqual(body.guard, config.guard)
  return `/sessions/${body.id}`
}
const poll = async (root: string) => {
  const { status, body } = await api('GET', `${root}/guard`)
  assert.equal(status, 200)
  assert.equal(body.requests.length, 1)
  return body.requests[0]
}
const answer = (root: string, id: string, action = 'allow') => api('POST', `${root}/guard`, { id, action })
const upgrade = (path: string, extra = {}) => new Promise<{ status: number; socket?: net.Socket }>((resolve, reject) => {
  const request = http.get({ host: '127.0.0.1', port, path, headers: {
    ...headers, connection: 'upgrade', upgrade: 'websocket', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==', 'sec-websocket-version': '13', ...extra,
  } }, res => { res.resume(); resolve({ status: res.statusCode! }) })
  request.on('error', reject)
  request.on('upgrade', (res, socket) => {
    socket.on('error', () => {})
    resolve({ status: res.statusCode!, socket })
  })
})

before(async () => {
  const upstream = await listen(portal)
  via.on('connect', (req, socket, head) => {
    assert.equal(req.url, 'site.test:80')
    const target = net.connect(upstream, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      target.write(head)
      socket.pipe(target).pipe(socket)
    })
    socket.on('error', () => target.destroy())
    target.on('error', () => socket.destroy())
  })
  site.via.url = `http://127.0.0.1:${await listen(via)}`
  const tmp = net.createServer()
  port = await listen(tmp)
  tmp.close()
  service = spawn(process.execPath, ['src/server.ts'], {
    env: { ...process.env, BROWSER_PORT: String(port), BROWSER_HOST: '127.0.0.1', BROWSER_KEYS: `a:${key} b:other`, BROWSER_BLOCKLISTS: '' },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  await Promise.race([once(service.stdout!, 'data'), once(service, 'exit').then(() => { throw new Error('service exited') })])
})
after(async () => {
  if (service?.kill()) await once(service, 'exit')
  portal.close()
  via.close()
})

test('guard is only offered on explicit audited v5 sessions', async () => {
  const cap = await api('GET', '/capabilities')
  assert.equal(cap.body.guardV1, true)
  assert.equal(cap.body.sessionsV4, true)
  for (const path of ['/sessions', '/v4/sessions']) assert.equal((await api('POST', path, spec)).status, 400)
  for (const override of [
    { guard: undefined }, { guard: { v: 2, mode: 'enforce' } }, { guard: { v: 1, mode: 'maybe' } },
    { audit: false }, { auditV2: undefined }, { probe: true }, { site: { ...site, open: true } },
    { site: { ...site, siteName: undefined } }, { site: { ...site, hosts: ['bad-.example'] } },
    { site: { ...site, start_url: 'data:text/html,x' } }, { site: { ...site, headers: { 'content-length': '1' } } },
  ]) assert.equal((await api('POST', '/v5/sessions', { ...spec, ...override })).status, 400)
  assert.equal((await api('GET', '/sessions')).body.length, 0)
})

test('registration precedes navigation; redirects require a fresh answer; seal cancels outstanding RPCs', async () => {
  const root = await open()
  const path = `${root}/guard`
  assert.equal(hits.length, 0)
  for (const rest of ['/view', '/page', '/screenshot']) assert.equal((await api('GET', root + rest)).status, 409)
  for (const rest of ['/cdp', '/view/drive', '/view/watch']) assert.equal((await upgrade(root + rest)).status, 409)
  for (const verb of ['GET', 'POST']) assert.equal((await api(verb, path, undefined, 'other')).status, 404)
  assert.equal((await api('POST', `${path}/start`, {}, 'other')).status, 404)
  assert.equal((await api('POST', `${path}/start`, { bad: true })).status, 400)
  const delivery = poll(root)
  const navigation = api('POST', `${path}/start`, {})
  const first = await delivery
  assert.equal(first.request.path, '/first')
  assert.equal(first.request.target.site, site.siteName)
  assert.equal(hits.length, 0)
  assert.equal((await upgrade(`${root}/cdp`)).status, 409)
  assert.equal((await api('POST', `${path}/start`, {})).status, 409)
  assert.equal((await api('POST', path, { id: first.id, action: 'allow' }, 'other')).status, 404)
  assert.deepEqual((await answer(root, first.id)).body, { accepted: true })
  const second = await poll(root)
  assert.deepEqual(hits, ['/first'])
  assert.equal(second.request.path, '/ready')
  assert.deepEqual((await answer(root, first.id)).body, { accepted: false })
  assert.deepEqual((await answer(root, second.id)).body, { accepted: true })
  assert.deepEqual((await navigation).body, { started: true })
  assert.equal((await api('POST', `${path}/start`, {})).status, 409)
  assert.deepEqual(hits, ['/first', '/ready'])
  const browser = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${root}/cdp`, { headers })
  const page = browser.contexts()[0].pages()[0]
  const post = () => page.evaluate(async () => (await fetch('/change', { method: 'POST', body: new URLSearchParams({ item: 'update' }) })).status)
  const duplicate = post()
  const firstPost = await poll(root)
  const ambiguous = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST', headers, body: `{"id":"${firstPost.id}","action":"deny","action":"allow"}`,
  })
  assert.equal(ambiguous.status, 400)
  await ambiguous.text()
  assert.equal(await duplicate, 403)
  const pending = post()
  const item = await poll(root)
  assert.equal(item.request.bodyPreview, 'item=update')
  assert.equal((await answer(root, item.id, 'bogus')).status, 400)
  assert.equal((await pending), 403)
  assert.equal((await answer(root, item.id)).body.accepted, false)
  assert.equal((await api('PUT', `${root}/hosts`, { hosts: ['other.test'] })).status, 400)
  const update = post()
  const stale = await poll(root)
  assert.equal((await api('PUT', `${root}/hosts`, { hosts: site.hosts })).status, 200)
  assert.equal((await answer(root, stale.id)).body.accepted, false)
  assert.equal(await update, 403)
  const interrupted = post().catch(() => {})
  const final = await poll(root)
  const sealed = await api('POST', `${root}/seal`, {})
  assert.equal(sealed.body.sealed, true)
  await interrupted
  assert.equal((await answer(root, final.id)).status, 410)
  assert.equal((await api('GET', path)).status, 410)
  const log = (await api('GET', `${root}/log?after=0`)).body.entries
  assert.ok(log.some((row: any) => row.guard?.id === final.id && row.dispatch === 'not_dispatched'))
  assert.deepEqual(hits, ['/first', '/ready'])
  assert.equal((await api('DELETE', `${root}?sealed=1`)).status, 200)
})

const ready = async (mode = 'enforce') => {
  const root = await open({ ...spec, site: { ...site, start_url: 'http://site.test/ready' }, guard: { v: 1, mode } })
  const navigation = api('POST', `${root}/guard/start`, {})
  const item = await poll(root)
  if (mode === 'observe') assert.equal((await navigation).status, 200)
  assert.equal((await answer(root, item.id, mode === 'observe' ? 'deny' : 'allow')).body.accepted, true)
  assert.equal((await navigation).status, 200)
  return root
}

test('guarded authentication navigation stays out of offers, HTTP, CDP, HUD and shots even in observe', async () => {
  const root = await ready('observe')
  const agent = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${root}/cdp`, { headers })
  const page = agent.contexts()[0].pages()[0]
  await page.goto('http://site.test/otp/748592')
  await delay(700)
  const surfaces = []
  for (const path of ['/page', '/log?after=0', '/cdp-log?after=0', '/view/activity', '/shots?after=0']) {
    const result = await api('GET', root + path)
    assert.equal(result.status, 200)
    surfaces.push(result.body)
  }
  assert.doesNotMatch(JSON.stringify(surfaces), /748592/)
  assert.deepEqual(await api('GET', root + '/screenshot'), { status: 403, body: { error: 'Forbidden' } })
  await page.goto('http://site.test/next')
  const item = await poll(root)
  assert.equal(item.request.path, '/next')
  assert.doesNotMatch(JSON.stringify(item), /748592/)
  await agent.close()
  await api('DELETE', root + '?sealed=1')
})

test('manual control ends the agent, keeps the same page and site limits, and seals on exit', async t => {
  const root = await ready()
  const connect = (rest: string) => chromium.connectOverCDP(`ws://127.0.0.1:${port}${root}${rest}`, { headers, timeout: 5000 })
  const agent = await connect('/cdp')
  const agentPage = agent.contexts()[0].pages()[0]
  await agentPage.evaluate(() => { document.title = 'same tab' })
  assert.equal((await upgrade(root + '/view/drive', { authorization: 'Bearer other' })).status, 404)
  assert.equal((await upgrade(root + '/view/drive', { 'sec-websocket-key': 'bad' })).status, 400)
  assert.equal((await api('GET', root + '/view/activity')).body.live, false)
  const viewer = await api('GET', root + '/view')
  assert.match(viewer.body, /const guarded = true/)
  const pending = agentPage.evaluate(() => fetch('/held', { method: 'POST', body: new URLSearchParams({ step: 'first' }) })).catch(() => {})
  const { id } = await poll(root)
  const pendingPoll = api('GET', root + '/guard')
  const driver = await connect('/view/drive')
  assert.equal((await pendingPoll).status, 409)
  await pending
  assert.equal(agent.isConnected(), false)
  assert.equal((await answer(root, id)).body.accepted, false)
  assert.equal((await api('GET', root + '/guard')).status, 409)
  const shotsBefore = (await api('GET', root + '/shots?after=0')).body.nextSeq
  const watch = await upgrade(root + '/view/watch')
  assert.equal(watch.status, 101)
  watch.socket!.destroy()
  for (const path of ['/cdp', '/view/drive']) assert.equal((await upgrade(root + path)).status, 409)
  for (const [method, path] of [
    ['GET', '/files/tmp/x'], ['PUT', '/files/tmp/x'], ['POST', '/reload'], ['GET', '/page'], ['GET', '/screenshot'], ['PUT', '/hosts'],
  ]) assert.equal((await api(method, root + path)).status, 409)
  const page = driver.contexts()[0].pages()[0]
  await page.evaluate(() => {
    document.cookie = 'changed=manual-cookie; path=/'
    localStorage.setItem('changed', 'manual-local')
  })
  assert.equal(await page.title(), 'same tab')
  assert.equal((await api('GET', root + '/view/activity')).body.live, true)
  const status = await page.evaluate(() => new Promise(resolve => setTimeout(async () => {
    const res = await fetch('/autosave/private-example', { method: 'POST', body: 'private-body' })
    resolve(res.status)
  }, 10)))
  assert.equal(status, 200)
  assert.ok(!hits.includes('/held'))
  assert.ok(hits.includes('/autosave/private-example'))
  assert.equal((await page.goto('http://site.test/private-navigation'))?.status(), 200)
  assert.equal((await page.goto('http://other.test/private-blocked'))?.status(), 403)
  assert.ok(!hits.includes('/private-blocked'))
  await driver.close()
  await t.waitFor(async () => {
    const sessions = (await api('GET', '/sessions')).body
    assert.equal(sessions.find((item: any) => root.endsWith(item.id)).closed, true)
  })
  assert.equal((await upgrade(root + '/cdp')).status, 404)
  const snap = (await api('POST', root + '/seal', {})).body
  assert.equal(snap.sealed, true)
  assert.equal(snap.state, null)
  assert.equal(snap.shotCursor, shotsBefore)
  const httpLog = (await api('GET', root + '/log?after=0')).body.entries
  const cdpLog = (await api('GET', root + '/cdp-log?after=0')).body.entries
  assert.ok(httpLog.some((e: any) => e.guard?.id === id && e.guard.result === 'cancelled' && e.dispatch === 'not_dispatched'))
  assert.ok(httpLog.some((e: any) => e.live && e.guard?.result === 'manual' && e.status === 200))
  assert.ok(httpLog.some((e: any) => e.live && e.blocked === 'host not on the list'))
  assert.ok(cdpLog.some((e: any) => e.live && e.method === 'Page.navigate'))
  assert.doesNotMatch(JSON.stringify([httpLog, cdpLog]), /private-(example|body|navigation|blocked)/)
  assert.equal((await api('DELETE', root + '?sealed=1')).status, 200)
})

test('sealing during a manual interval discards the changed login even on plain DELETE', async () => {
  const root = await ready()
  const driver = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${root}/view/drive`, { headers })
  const page = driver.contexts()[0].pages()[0]
  await page.evaluate(() => {
    document.cookie = 'credential=changed-user; path=/'
    localStorage.setItem('login', 'manual-private')
  })
  assert.match(await page.evaluate(() => document.cookie), /changed-user/)
  assert.equal((await api('POST', root + '/seal', {})).body.state, null)
  assert.ok((await api('GET', root + '/log?v=2')).body.entries.some((row: any) => row.guard))
  const log = (await api('GET', root + '/log')).body
  assert.ok(log.length)
  for (const row of log) assert.ok(Object.keys(row).every(k =>
    ['t', 'method', 'url', 'status', 'dest', 'from', 'blocked', 'error', 'live'].includes(k)))
  const result = await api('DELETE', root)
  assert.equal(result.body.state, null)
  assert.deepEqual(result.body.log, log)
  assert.doesNotMatch(JSON.stringify(result.body), /changed-user|manual-private/)
})

test('guarded drive refuses an in-progress file operation; abrupt disconnect is terminal in observe too', async t => {
  const root = await ready('observe')
  const put = http.request({ method: 'PUT', host: '127.0.0.1', port, path: root + '/files/tmp/file',
    headers: { ...headers, expect: '100-continue', 'content-length': '4' } })
  put.flushHeaders()
  await once(put, 'continue')
  assert.equal((await upgrade(root + '/view/drive')).status, 409)
  put.end('test')
  const [response] = await once(put, 'response')
  response.resume()
  assert.equal(response.statusCode, 204)
  const driver = await upgrade(root + '/view/drive')
  assert.equal(driver.status, 101)
  driver.socket!.destroy()
  await t.waitFor(async () => assert.equal((await api('GET', root + '/view')).status, 410))
  assert.equal((await upgrade(root + '/cdp')).status, 404)
  await api('DELETE', root + '?sealed=1')
})

test('only the current driver pong can renew a manual session', async () => {
  const root = await ready()
  const driver = await upgrade(root + '/view/drive')
  assert.equal(driver.status, 101)
  const sock = driver.socket!
  const stale = Buffer.from([0x8a, 0x90, 1, 2, 3, 4, ...Buffer.alloc(16)])
  let receivedPing = false
  sock.on('data', (chunk: Buffer) => {
    if (chunk[0] === 0x89) receivedPing = true
    if (!sock.destroyed) sock.write(stale)
  })
  try {
    await once(sock, 'end', { signal: AbortSignal.timeout(7000) })
    assert.equal(receivedPing, true)
    assert.equal((await api('GET', root + '/view')).status, 410)
    assert.equal((await api('DELETE', root)).body.state, null)
  } finally {
    sock.destroy()
  }
})

test('an idle browser client answering WebSocket pings keeps manual control', async () => {
  const root = await ready()
  const driver = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${root}/view/drive`, { headers })
  await delay(5500)
  assert.equal(driver.isConnected(), true)
  assert.equal(await driver.contexts()[0].pages()[0].title(), 'Local')
  assert.equal((await api('DELETE', root)).body.state, null)
})

test('pending CDP opens are fenced on both sides; a failed upstream handshake grants no bypass', async t => {
  const root = await ready()
  // Delay just the next CDP handshakes. The internal Playwright connection
  // stays on Chromium; use the real guarded proxy and session routes.
  const dir = `${os.tmpdir()}/rollforward-browser-${port}/${root.split('/').at(-1)}`
  fs.renameSync(dir + '/cdp.sock', dir + '/real.sock')
  const fake = http.createServer()
  fake.listen(dir + '/cdp.sock')
  await once(fake, 'listening')
  t.after(() => fake.close())
  const nextAgent = once(fake, 'upgrade')
  const agent = upgrade(root + '/cdp').catch(() => null)
  const [, agentUp] = await nextAgent
  agentUp.resume()
  const closed = once(agentUp, 'end')
  const nextDrive = once(fake, 'upgrade')
  const candidate = upgrade(root + '/view/drive').catch(() => null)
  const [, driverUp] = await nextDrive
  driverUp.on('error', () => {})
  await closed
  agentUp.destroy()
  assert.equal(await agent, null)
  assert.equal((await upgrade(root + '/cdp')).status, 409)
  assert.equal((await upgrade(root + '/view/drive')).status, 409)
  const probe = () => new Promise<number>((resolve, reject) => {
    http.get({ socketPath: dir + '/proxy.sock', path: 'http://site.test/probe' }, res => {
      res.resume()
      resolve(res.statusCode!)
    }).on('error', reject)
  })
  const pending = probe()
  const item = await poll(root)
  assert.equal((await answer(root, item.id, 'deny')).body.accepted, true)
  assert.equal(await pending, 403)
  driverUp.end('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n')
  assert.equal(await candidate, null)
  assert.equal((await api('GET', root + '/view/activity')).body.live, false)
  const other = probe()
  const second = await poll(root)
  // Another driver's successful handshake must also cancel a fresh hold.
  const success = once(fake, 'upgrade')
  const driver = upgrade(root + '/view/drive')
  const [, up] = await success
  up.on('error', () => {})
  up.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n')
  assert.equal((await api('GET', root + '/view/activity')).body.live, false)
  up.write('Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n')
  const client = await driver
  assert.equal(client.status, 101)
  assert.equal(await other, 403)
  assert.equal((await answer(root, second.id)).body.accepted, false)
  assert.equal(await probe(), 200)
  // A close frame alone is enough: neither TCP peer needs to finish first.
  client.socket!.write(Buffer.from([0x88, 0x80, 1, 2, 3, 4]))
  await t.waitFor(async () => assert.equal((await api('GET', root + '/view')).status, 410))
  client.socket!.destroy()
  up.destroy()
  await api('DELETE', root + '?sealed=1')
})

test('failed initial navigation is terminal, not an agent connection to a fallback page', async () => {
  const root = await open()
  const navigation = api('POST', `${root}/guard/start`, {})
  const item = await poll(root)
  assert.equal((await answer(root, item.id, 'deny')).body.accepted, true)
  assert.equal((await navigation).status, 502)
  assert.notEqual((await upgrade(`${root}/cdp`)).status, 101)
  assert.equal((await api('DELETE', `${root}?sealed=1`)).status, 200)
})
