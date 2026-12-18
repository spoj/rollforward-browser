import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import http from 'node:http'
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
  if (path.includes('/guard') || path === '/v5/sessions') assert.equal(res.headers.get('cache-control'), 'no-store')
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
  const post = () => page.evaluate(async () => (await fetch('/change', { method: 'POST', body: 'item=update' })).status)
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

test('failed initial navigation is terminal, not an agent connection to a fallback page', async () => {
  const root = await open()
  const navigation = api('POST', `${root}/guard/start`, {})
  const item = await poll(root)
  assert.equal((await answer(root, item.id, 'deny')).body.accepted, true)
  assert.equal((await navigation).status, 502)
  assert.notEqual((await upgrade(`${root}/cdp`)).status, 101)
  assert.equal((await api('DELETE', `${root}?sealed=1`)).status, 200)
})
