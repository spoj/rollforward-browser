import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { spawn, execFileSync, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import { chromium } from 'playwright-core'
import { MAX_DISALLOW_RULES } from '../src/shared/hosts.ts'
import { startPortal } from './portal.ts'

const port = 8801
const key1 = 'v3-client-1'
const key2 = 'v3-client-2'
const auth = (k = key1) => ({ authorization: `Bearer ${k}` })

const api = async (method: string, path: string, body?: unknown, key = key1) => {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: auth(key),
    body: typeof body === 'string' || body === undefined ? body : JSON.stringify(body),
  })
  const ct = res.headers.get('content-type') ?? ''
  return {
    status: res.status,
    headers: res.headers,
    body: ct.includes('application/json') ? await res.json() : Buffer.from(await res.arrayBuffer()),
  }
}

const tmp = fs.mkdtempSync(`${os.tmpdir()}/rf-v3-integ-`)
const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: tmp, stdio: 'ignore' })
let portal: ReturnType<typeof startPortal>
let service: ChildProcess
let site: { hosts: string[]; start_url: string }

before(async () => {
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=test-ca', '-days', '1', '-keyout', 'ca.key', '-out', 'ca.pem')
  openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=portal.localhost', '-keyout', 'portal.key', '-out', 'portal.csr')
  fs.writeFileSync(`${tmp}/san`, 'subjectAltName=DNS:portal.localhost,DNS:other.localhost\n')
  openssl('x509', '-req', '-in', 'portal.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1', '-extfile', 'san', '-out', 'portal.pem')
  portal = startPortal({ key: fs.readFileSync(`${tmp}/portal.key`, 'utf8'), cert: fs.readFileSync(`${tmp}/portal.pem`, 'utf8') })
  await once(portal.server, 'listening')
  site = { hosts: ['portal.localhost'], start_url: `https://portal.localhost:${portal.port()}/` }
  service = spawn('node', ['--import', './test/resolve.ts', 'src/server.ts'], {
    env: {
      ...process.env,
      BROWSER_PORT: String(port),
      BROWSER_KEYS: `c1:${key1} c2:${key2}`,
      BROWSER_BLOCKLISTS: '',
      NODE_EXTRA_CA_CERTS: `${tmp}/ca.pem`,
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  await Promise.race([once(service.stdout!, 'data'), once(service, 'exit').then(() => { throw new Error('service exited') })])
})

after(() => {
  service.kill()
  portal.server.close()
  fs.rmSync(tmp, { recursive: true, force: true })
})

const leftovers = () =>
  execFileSync('podman', ['ps', '-a', '-q', '--filter', `label=rollforward-browser=${port}`]).toString().trim() +
  fs.readdirSync(`${os.tmpdir()}/rollforward-browser-${port}`).join(' ')

test('GET /capabilities advertises v0.5.0 with ceiling, sessionsV4 and guardV1, and POST /sessions + POST /v4/sessions validate auditV2 and ceiling fields', async () => {
  const cap = await api('GET', '/capabilities')
  assert.deepEqual(cap.body, { version: '0.5.0', auditV2: 2, seal: true, activity: true, ceiling: true, sessionsV4: true, guardV1: true })
  assert.equal(cap.status, 200)

  const tooManyDisallow = Array.from({ length: MAX_DISALLOW_RULES + 1 }, (_, i) => `r${i}.example.test`)
  for (const endpoint of ['/sessions', '/v4/sessions']) {
    assert.equal((await api('POST', endpoint, { site, auditV2: { v: 99 } })).status, 400)
    assert.equal((await api('POST', endpoint, { site, auditV2: { v: 2, projection: 'semantic+samples' } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: ['bücher.example'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: ['10.0.0.1'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: ['!portal.example.test/docs'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: ['portal.example.test?q=1'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: ['portal.example.test#frag'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: ['portal.example.test%2f'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, disallow: tooManyDisallow } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, hardExcept: ['bad host'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, hardExcept: ['a..b.test'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, hardExcept: ['*.10.0.0.1'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, hardExcept: ['!portal.test'] } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, httpsOnlyExternal: 'yes' } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, siteName: '' } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, siteName: 'a'.repeat(257) } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, siteName: 'bad\nname' } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, siteName: 'bad\rname' } })).status, 400)
    assert.equal((await api('POST', endpoint, { site: { ...site, siteName: 'bad\x00name' } })).status, 400)
  }

  // S1-09: POST /v4/sessions enforces strict hostname grammar at admission
  assert.equal((await api('POST', '/v4/sessions', { site: { hosts: ['portal-.example.test'] } })).status, 400)
  assert.equal((await api('POST', '/v4/sessions', { site: { hosts: ['portal.localhost'], except: ['a..b.test'] } })).status, 400)
})

test('S1-01, S1-07, S1-09, S1-14: POST /v4/sessions enforces ceiling + 256-char siteName + hardExcept *.test, while legacy POST /sessions preserves Step-1 hostname compat', async t => {
  // Tiny HTTP upstream + CONNECT proxy so legacy portal-.example.test reaches 200 end-to-end
  const upstream = http.createServer((_req, res) =>
    res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><p>legacy-ok</p>'),
  )
  upstream.listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const upPort = (upstream.address() as net.AddressInfo).port
  t.after(() => upstream.close())

  const viaProxy = http.createServer((_req, res) => res.writeHead(405).end())
  viaProxy.on('connect', (_req, sock, head) => {
    const up = net.connect(upPort, '127.0.0.1', () => {
      sock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length) up.write(head)
      sock.pipe(up).pipe(sock)
    })
    up.on('error', () => sock.destroy())
    sock.on('error', () => up.destroy())
  })
  viaProxy.listen(0, '127.0.0.1')
  await once(viaProxy, 'listening')
  const viaPort = (viaProxy.address() as net.AddressInfo).port
  t.after(() => viaProxy.close())

  // 1) POST /v4/sessions with 256-char vpn: siteName, hardExcept: ['*.test'], disallow, httpsOnlyExternal
  const longSiteName = `vpn:${'a'.repeat(252)}`
  assert.equal(longSiteName.length, 256)
  const v4 = await api('POST', '/v4/sessions', {
    site: {
      hosts: ['portal.localhost', 'other.localhost', 'portal.test'],
      internalHosts: ['portal.localhost'],
      hardExcept: ['*.test'],
      disallow: ['other.localhost'],
      httpsOnlyExternal: true,
      siteName: longSiteName,
      start_url: site.start_url,
    },
  })
  assert.equal(v4.status, 201, `expected /v4/sessions 201, got ${v4.status}: ${JSON.stringify(v4.body)}`)
  const v4Id = v4.body.id

  // PUT /hosts on a /v4/sessions session enforces strict host grammar
  assert.equal((await api('PUT', `/sessions/${v4Id}/hosts`, { hosts: ['portal-.example.test'] })).status, 400)

  const v4Browser = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${v4.body.cdp}`, { headers: auth() })
  const v4Page = v4Browser.contexts()[0].pages()[0]
  assert.equal((await v4Page.goto(`${site.start_url}login`))!.status(), 200)
  const blockedDisallowed = await v4Page.goto(`https://other.localhost:${portal.port()}/`)
  assert.equal(blockedDisallowed!.status(), 403)
  assert.match(await v4Page.textContent('body') ?? '', /disallowed by policy/)
  const blockedHard = await v4Page.goto('https://portal.test/')
  assert.equal(blockedHard!.status(), 403)
  assert.match(await v4Page.textContent('body') ?? '', /host not on the list/)
  await v4Browser.close()

  const v4Log = (await api('GET', `/sessions/${v4Id}/log?after=0&limit=500`)).body.entries as any[]
  assert.ok(v4Log.length > 0)
  assert.ok(v4Log.every(e => e.rec || e.target?.site === longSiteName), '256-char siteName propagates to v2 log')
  await api('DELETE', `/sessions/${v4Id}?sealed=1`)

  // 2) Legacy POST /sessions without ceiling fields preserves v0.3.8 permissive hostname matching for portal-.example.test
  const legacy = await api('POST', '/sessions', {
    site: {
      hosts: ['portal-.example.test'],
      via: { url: `http://127.0.0.1:${viaPort}`, token: 'legacy-tok', hosts: ['portal-.example.test'] },
    },
  })
  assert.equal(legacy.status, 201)
  const legBrowser = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${legacy.body.cdp}`, { headers: auth() })
  const legPage = legBrowser.contexts()[0].pages()[0]
  const legRes = await legPage.goto('http://portal-.example.test/')
  assert.equal(legRes!.status(), 200, 'Step-1 legacy POST /sessions must not reject portal-.example.test with 403 malformed request')
  assert.match(await legPage.textContent('body') ?? '', /legacy-ok/)
  await legBrowser.close()
  await api('DELETE', `/sessions/${legacy.body.id}?sealed=1`)
  assert.equal(leftovers(), '')
})

test('audit: true without auditV2 opens a v2 session with shots enabled (RF v0.11.0 compat bridge)', async () => {
  const opened = await api('POST', '/sessions', { site, audit: true })
  assert.equal(opened.status, 201)
  const { id, seal, shots, cdpLog, activity } = opened.body
  assert.equal(seal, `/sessions/${id}/seal`)
  assert.equal(shots, `/sessions/${id}/shots`)
  assert.equal(cdpLog, `/sessions/${id}/cdp-log`)
  assert.equal(activity, `/sessions/${id}/view/activity`)

  const shotsEnv = await api('GET', `${shots}?after=0`)
  assert.equal(shotsEnv.status, 200)
  assert.equal(typeof shotsEnv.body.hasMore, 'boolean')
  assert.equal(Array.isArray(shotsEnv.body.items), true)

  await api('DELETE', `/sessions/${id}`)
  assert.equal(leftovers(), '')
})

test('end-to-end: /view/drive tapped into CDP log with live:true + OTP vault scrub, /cdp uniform callFunctionOn, log-derived HUD, seal -> drain -> DELETE?sealed=1, and cross-client isolation', async () => {
  const opened = await api('POST', '/sessions', {
    site,
    audit: true,
    auditV2: { v: 2, cdp: true, hud: true },
  })
  assert.equal(opened.status, 201)
  const { id, cdp, view, seal, logV2, cdpLog, shots, activity } = opened.body

  for (const [m, p] of [['POST', seal], ['GET', `${logV2}?after=0`], ['GET', `${cdpLog}?after=0`], ['GET', `${shots}?after=0`], ['GET', `${activity}?after=0`]] as const) {
    assert.equal((await api(m, p, undefined, key2)).status, 404, `other client blocked from ${p}`)
  }

  // Human drives /view/drive to sign in and types a 6-digit OTP with Backspace edit ("739104" typed as 739109 + Backspace + 4)
  const driver = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${view}/drive`, { headers: auth() })
  const dPage = driver.contexts()[0].pages()[0]
  await dPage.waitForURL(/\/login$/)
  await dPage.fill('#user', 'ann')
  await dPage.fill('#password', 'secret')
  await dPage.click('#user')
  await dPage.keyboard.type('739109')
  await dPage.keyboard.press('Backspace')
  await dPage.keyboard.type('4')
  await dPage.keyboard.press('Enter')
  await dPage.waitForSelector('text=Welcome ann')
  await driver.close()

  // External Playwright agent over /cdp triggers write carrying the human-typed OTP + evaluate + setFileInputFiles
  const agent = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${cdp}`, { headers: auth() })
  const page = agent.contexts()[0].pages()[0]
  await page.evaluate(() => fetch('/update?note=739104', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ otpEcho: '739104', amount: 42.50 }) }).then(r => r.status))
  await page.setContent('<input id="f" type="file"><p>Ready</p>')
  await api('PUT', `/sessions/${id}/files/tmp/doc.txt`, 'hello')
  const cdpSession = await agent.contexts()[0].newCDPSession(page)
  const doc = await cdpSession.send('DOM.getDocument')
  const node = await cdpSession.send('DOM.querySelector', { nodeId: doc.root.nodeId, selector: '#f' })
  await cdpSession.send('DOM.setFileInputFiles', { nodeId: node.nodeId, files: ['/tmp/doc.txt'] })
  await agent.close()

  // Log-derived /view/activity HUD returns no-store, hides live-period events, and uses separate httpCursor/cdpCursor
  const hud = await api('GET', `${activity}?httpAfter=0&cdpAfter=0`)
  assert.equal(hud.status, 200)
  assert.equal(hud.headers.get('cache-control'), 'no-store')
  assert.equal(hud.body.live, false)
  assert.equal(typeof hud.body.httpCursor, 'number')
  assert.equal(typeof hud.body.cdpCursor, 'number')
  assert.ok(!JSON.stringify(hud.body).includes('739104'))
  const hudNext = await api('GET', `${activity}?httpAfter=${hud.body.httpCursor}&cdpAfter=${hud.body.cdpCursor}`)
  assert.equal(hudNext.status, 200)
  assert.deepEqual(hudNext.body.events, [])

  // Idempotent POST /seal
  const snap1 = await api('POST', seal)
  assert.equal(snap1.status, 200)
  assert.equal(snap1.body.sealed, true)
  assert.ok(snap1.body.state?.cookies?.some((c: any) => c.name === 'sid'))
  assert.ok(snap1.body.logCursor > 0)
  assert.ok(snap1.body.cdpCursor > 0)
  assert.deepEqual((await api('POST', seal)).body, snap1.body)

  // Active-only routes return 410 after seal
  assert.equal((await api('GET', `/sessions/${id}/page`)).status, 410)
  assert.equal((await api('GET', activity)).status, 410)

  // Drain /log?after=0
  const logPage = await api('GET', `${logV2}?after=0&limit=500`)
  assert.equal(logPage.status, 200)
  assert.equal(logPage.body.nextCursor, snap1.body.logCursor)
  assert.equal(logPage.body.hasMore, false)
  const entries = logPage.body.entries as any[]
  assert.ok(entries.some(e => e.rec === '_summary'))
  assert.ok(entries.some(e => e.path === '/update' && e.isWrite === true))
  assert.ok(!JSON.stringify(entries).includes('739104'), 'OTP scrubbed from HTTP log')

  // Drain /cdp-log?after=0: includes /view/drive commands with live: true AND uniform agent commands
  const cdpPage = await api('GET', `${cdpLog}?after=0&limit=500`)
  assert.equal(cdpPage.status, 200)
  assert.equal(cdpPage.body.nextCursor, snap1.body.cdpCursor)
  assert.equal(cdpPage.body.hasMore, false)
  const cdpEntries = cdpPage.body.entries as any[]
  assert.ok(cdpEntries.some(e => e.rec === '_tap.summary'))
  assert.ok(cdpEntries.some(e => e.live === true), '/view/drive commands tapped into CDP log with live: true')
  assert.ok(cdpEntries.some(e => e.method === 'Runtime.callFunctionOn' && typeof e.bytes === 'number' && typeof e.sha256 === 'string' && !('summary' in e)))
  assert.ok(cdpEntries.some(e => e.method === 'DOM.setFileInputFiles' && Array.isArray(e.files) && e.files.includes('/tmp/doc.txt')))
  assert.ok(!JSON.stringify(cdpEntries).includes('739104'), 'OTP scrubbed from CDP log')

  // DELETE ?sealed=1 reclaims
  assert.deepEqual((await api('DELETE', `/sessions/${id}?sealed=1`)).body, { deleted: true })
  assert.equal((await api('DELETE', `/sessions/${id}?sealed=1`)).status, 404)
  assert.equal(leftovers(), '')
})

test('CDP tap fails closed by closing socket on malformed WebSocket frame', async () => {
  const opened = await api('POST', '/sessions', { site })
  assert.equal(opened.status, 201)
  const { id, cdp } = opened.body

  const sock = net.connect(port, '127.0.0.1')
  await once(sock, 'connect')
  const key = crypto.randomBytes(16).toString('base64')
  sock.write(
    `GET ${cdp} HTTP/1.1\r\n` +
    `Host: 127.0.0.1:${port}\r\n` +
    `Upgrade: websocket\r\n` +
    `Connection: Upgrade\r\n` +
    `Authorization: Bearer ${key1}\r\n` +
    `Sec-WebSocket-Key: ${key}\r\n` +
    `Sec-WebSocket-Version: 13\r\n\r\n`,
  )
  // Wait for 101 handshake
  const firstChunk = (await once(sock, 'data'))[0] as Buffer
  assert.match(firstChunk.toString(), /^HTTP\/1\.1 101/)

  // Send an unmasked client->server frame (protocol violation) -> server MUST close the socket immediately
  const closed = once(sock, 'close')
  sock.write(Buffer.from([0x81, 0x02, 0x7b, 0x7d]))
  await Promise.race([
    closed,
    new Promise((_, rej) => setTimeout(() => rej(new Error('CDP socket stayed open after protocol violation')), 1500)),
  ])

  await api('DELETE', `/sessions/${id}?sealed=1`)
  assert.equal(leftovers(), '')
})

test('internalHosts allows listed internal host and refuses private IP for unlisted host at connect time', async () => {
  const opened = await api('POST', '/sessions', {
    site: { hosts: ['portal.localhost', 'other.localhost'], start_url: site.start_url },
    internalHosts: ['portal.localhost'],
  })
  assert.equal(opened.status, 201)
  const { id, cdp } = opened.body
  const agent = await chromium.connectOverCDP(`ws://127.0.0.1:${port}${cdp}`, { headers: auth() })
  const page = agent.contexts()[0].pages()[0]
  assert.equal((await page.goto(`${site.start_url}login`))!.status(), 200, 'host in internalHosts reaches private IP')
  const blocked = await page.goto(`https://other.localhost:${portal.port()}/`)
  assert.equal(blocked!.status(), 502, 'host not in internalHosts refused private IP at connect time')
  assert.match(await page.textContent('body') ?? '', /resolves only to internal addresses/)
  await agent.close()
  await api('DELETE', `/sessions/${id}?sealed=1`)
  assert.equal(leftovers(), '')
})

test('per-client sealed cap (503) isolates clients without cross-tenant eviction, and post-TTL GC reclaims all expired sessions', async t => {
  const capPort = 8802
  const capSvc = spawn('node', ['--import', './test/resolve.ts', 'src/server.ts'], {
    env: {
      ...process.env,
      BROWSER_PORT: String(capPort),
      BROWSER_KEYS: `c1:${key1} c2:${key2}`,
      BROWSER_BLOCKLISTS: '',
      BROWSER_MAX_SEALED_PER_CLIENT: '2',
      BROWSER_POST_TTL_GC_MS: '1500',
      NODE_EXTRA_CA_CERTS: `${tmp}/ca.pem`,
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => capSvc.kill())
  await Promise.race([once(capSvc.stdout!, 'data'), once(capSvc, 'exit').then(() => { throw new Error('cap service exited') })])

  const capApi = async (method: string, path: string, body?: unknown, key = key1) => {
    const res = await fetch(`http://127.0.0.1:${capPort}${path}`, {
      method,
      headers: auth(key),
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    return { status: res.status, body: await res.json() }
  }

  // Client 1 opens and seals 2 sessions (hitting per-client sealed cap = 2)
  const s1 = await capApi('POST', '/sessions', { site: { hosts: [] } }, key1)
  const s2 = await capApi('POST', '/sessions', { site: { hosts: [] } }, key1)
  assert.equal(s1.status, 201)
  assert.equal(s2.status, 201)
  await Promise.all([
    capApi('POST', `/sessions/${s1.body.id}/seal`, {}, key1),
    capApi('POST', `/sessions/${s2.body.id}/seal`, {}, key1),
  ])

  // Client 1's 3rd open gets 503 AND does NOT evict s1 or s2
  const s3 = await capApi('POST', '/sessions', { site: { hosts: [] } }, key1)
  assert.equal(s3.status, 503)
  assert.equal((await capApi('GET', `/sessions/${s1.body.id}/log?after=0`, undefined, key1)).status, 200)

  // Client 2 is completely unaffected and can open & TTL-expire its audited session
  const c2s = await capApi('POST', '/sessions', { site: { hosts: [] }, audit: true, ttl_s: 0.3 }, key2)
  assert.equal(c2s.status, 201)

  // Wait for post-TTL GC (0.3s TTL + seal + 1.5s GC) -> ALL expired/sealed sessions are GC'd
  await new Promise(r => setTimeout(r, 3200))
  assert.equal((await capApi('GET', `/sessions/${c2s.body.id}/log?after=0`, undefined, key2)).status, 404, 'post-TTL GC reclaims all sessions')
  assert.equal((await capApi('GET', `/sessions/${s1.body.id}/log?after=0`, undefined, key1)).status, 404, 'post-seal GC reclaims sealed sessions')
})

test('TTL expiry immediately reclaims non-audit sessions without consuming sealed cap, while audit sessions keep post-TTL retention', async t => {
  const ttlPort = 8803
  const ttlSvc = spawn('node', ['--import', './test/resolve.ts', 'src/server.ts'], {
    env: {
      ...process.env,
      BROWSER_PORT: String(ttlPort),
      BROWSER_KEYS: `c1:${key1}`,
      BROWSER_BLOCKLISTS: '',
      BROWSER_MAX_SEALED_PER_CLIENT: '2',
      BROWSER_POST_TTL_GC_MS: '60000',
      NODE_EXTRA_CA_CERTS: `${tmp}/ca.pem`,
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => ttlSvc.kill())
  await Promise.race([once(ttlSvc.stdout!, 'data'), once(ttlSvc, 'exit').then(() => { throw new Error('ttl service exited') })])

  const ttlApi = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${ttlPort}${path}`, {
      method,
      headers: auth(key1),
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    return { status: res.status, body: await res.json() }
  }
  const ttlLeftovers = () =>
    execFileSync('podman', ['ps', '-a', '-q', '--filter', `label=rollforward-browser=${ttlPort}`]).toString().trim() +
    fs.readdirSync(`${os.tmpdir()}/rollforward-browser-${ttlPort}`).join(' ')

  // Open 3 non-audit sessions (> maxSealedPerClient = 2) with short TTL; all should be reclaimed immediately on expiry
  const nonAuditIds: string[] = []
  for (let i = 0; i < 3; i++) {
    const opened = await ttlApi('POST', '/sessions', { site: { hosts: [] }, ttl_s: 0.2 })
    assert.equal(opened.status, 201, `non-audit session ${i + 1} opens`)
    nonAuditIds.push(opened.body.id)
  }

  // Wait for TTL expiry + seal/reclaim (well below the 60s post-TTL GC window)
  let listed: any[] = [{ pending: true }]
  for (let i = 0; i < 30 && listed.length > 0; i++) {
    await new Promise(r => setTimeout(r, 150))
    listed = (await ttlApi('GET', '/sessions')).body
  }
  assert.deepEqual(listed, [], 'expired non-audit sessions are immediately removed from sessions map')
  for (const id of nonAuditIds) {
    assert.equal((await ttlApi('GET', `/sessions/${id}/log?after=0`)).status, 404, 'expired non-audit session is gone')
    assert.equal((await ttlApi('DELETE', `/sessions/${id}`)).status, 404, 'DELETE after non-audit TTL expiry returns 404')
  }
  assert.equal(ttlLeftovers(), '', 'containers and dirs cleaned up for expired non-audit sessions')

  // Subsequent opens are NOT blocked with 503 because expired non-audit sessions did not consume maxSealedPerClient
  const followUp = await ttlApi('POST', '/sessions', { site: { hosts: [] } })
  assert.equal(followUp.status, 201, 'non-audit TTL expiry does not count toward maxSealedPerClient')
  assert.equal((await ttlApi('DELETE', `/sessions/${followUp.body.id}?sealed=1`)).status, 200)

  // Audited sessions past TTL MUST keep their sealed window for drain/reap (and count toward maxSealedPerClient)
  const a1 = await ttlApi('POST', '/sessions', { site: { hosts: [] }, audit: true, ttl_s: 0.2 })
  const a2 = await ttlApi('POST', '/sessions', { site: { hosts: [] }, audit: true, ttl_s: 0.2 })
  assert.equal(a1.status, 201)
  assert.equal(a2.status, 201)

  let audited: any[] = []
  for (let i = 0; i < 40; i++) {
    await new Promise(r => setTimeout(r, 150))
    audited = (await ttlApi('GET', '/sessions')).body
    if (audited.length === 2 && audited.every(s => s.closed === true)) break
  }
  assert.equal(audited.length, 2, 'both audited sessions remain listed for post-TTL drain')
  assert.ok(audited.every(s => s.closed === true), 'both audited sessions sealed after TTL expiry')
  for (const id of [a1.body.id, a2.body.id]) {
    assert.equal((await ttlApi('GET', `/sessions/${id}/page`)).status, 410, 'expired audit session is sealed')
    assert.equal((await ttlApi('GET', `/sessions/${id}/log?after=0`)).status, 200, 'expired audit session retains log for drain')
  }
  assert.equal((await ttlApi('POST', '/sessions', { site: { hosts: [] } })).status, 503, 'expired audit sessions still count toward maxSealedPerClient')

  // Draining and deleting frees the slots
  assert.deepEqual((await ttlApi('DELETE', `/sessions/${a1.body.id}?sealed=1`)).body, { deleted: true })
  assert.deepEqual((await ttlApi('DELETE', `/sessions/${a2.body.id}?sealed=1`)).body, { deleted: true })
  assert.equal((await ttlApi('GET', `/sessions/${a1.body.id}/log?after=0`)).status, 404)
  const reopened = await ttlApi('POST', '/sessions', { site: { hosts: [] } })
  assert.equal(reopened.status, 201)
  assert.equal((await ttlApi('DELETE', `/sessions/${reopened.body.id}?sealed=1`)).status, 200)
  assert.equal(ttlLeftovers(), '')
})

test('concurrent DELETE / POST /seal during sealing returns 410 instead of corrupted empty snapshot, then 404', async () => {
  // 1. Two concurrent DELETE /sessions/:id requests
  const opened1 = await api('POST', '/sessions', { site })
  assert.equal(opened1.status, 201)
  const id1 = opened1.body.id
  assert.equal((await api('GET', `/sessions/${id1}/page`)).status, 200)

  const [d1, d2] = await Promise.all([
    api('DELETE', `/sessions/${id1}`),
    api('DELETE', `/sessions/${id1}`),
  ])
  const delResponses = [d1, d2]
  const okDel = delResponses.find(r => r.status === 200)
  const rejectedDel = delResponses.find(r => r.status === 410)
  assert.ok(okDel, `expected one 200 DELETE, got statuses ${delResponses.map(r => r.status)}`)
  assert.ok(rejectedDel, `expected one 410 concurrent DELETE, got statuses ${delResponses.map(r => r.status)}`)
  assert.notEqual(okDel.body.state, null, 'winning DELETE returns intact storage state')
  assert.ok(Array.isArray(okDel.body.log) && okDel.body.log.length > 0, 'winning DELETE returns intact log')
  assert.equal((await api('DELETE', `/sessions/${id1}`)).status, 404, 'subsequent DELETE returns 404')

  // 2. DELETE in flight raced by POST /seal and DELETE ?sealed=1
  const opened2 = await api('POST', '/sessions', { site })
  assert.equal(opened2.status, 201)
  const id2 = opened2.body.id
  assert.equal((await api('GET', `/sessions/${id2}/page`)).status, 200)

  const delPromise = api('DELETE', `/sessions/${id2}`)
  // Wait briefly until DELETE is in flight (server marks session as closed/reaping synchronously before awaiting seal)
  for (let i = 0; i < 40; i++) {
    const list = (await api('GET', '/sessions')).body as Array<{ id: string; closed: boolean }>
    const entry = list.find(s => s.id === id2)
    if (!entry || entry.closed) break
    await new Promise(r => setTimeout(r, 5))
  }
  const [sealRace, sealedDelRace, delRes] = await Promise.all([
    api('POST', `/sessions/${id2}/seal`),
    api('DELETE', `/sessions/${id2}?sealed=1`),
    delPromise,
  ])
  assert.equal(delRes.status, 200, 'in-flight DELETE succeeds with 200')
  assert.notEqual(delRes.body.state, null, 'in-flight DELETE returns intact storage state')
  assert.ok(Array.isArray(delRes.body.log) && delRes.body.log.length > 0, 'in-flight DELETE returns intact log')
  assert.equal(sealRace.status, 410, 'concurrent POST /seal while DELETE is sealing gets 410')
  assert.equal(sealedDelRace.status, 410, 'concurrent DELETE ?sealed=1 while DELETE is sealing gets 410')
  assert.equal((await api('DELETE', `/sessions/${id2}`)).status, 404, 'subsequent DELETE returns 404')
  assert.equal(leftovers(), '')
})
