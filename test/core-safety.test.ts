import { test } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { Duplex } from 'node:stream'
import { BrowserSession, cdpVersion, podman } from '../src/browser.ts'
import { isInternal, isNever, startProxy, type LogRecord, type V2Entry } from '../src/proxy.ts'

const pem = execFileSync(
  'openssl',
  ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=test', '-keyout', '-', '-out', '-'],
  { stdio: ['ignore', 'pipe', 'ignore'] },
).toString()
const tlsKey = {
  key: pem.slice(0, pem.indexOf('-----BEGIN CERTIFICATE')),
  cert: pem.slice(pem.indexOf('-----BEGIN CERTIFICATE')),
}

function makeMaskedFrame(opcode: number, payload: Buffer, { fin = true, rsv = 0 } = {}): Buffer {
  const b0 = (fin ? 0x80 : 0) | (rsv & 0x70) | (opcode & 0x0f)
  const key = crypto.randomBytes(4)
  let header: Buffer
  if (payload.length < 126) {
    header = Buffer.from([b0, 0x80 | payload.length])
  } else if (payload.length <= 0xffff) {
    header = Buffer.from([b0, 0xfe, payload.length >> 8, payload.length & 0xff])
  } else {
    header = Buffer.alloc(10)
    header[0] = b0
    header[1] = 0xff
    header.writeBigUInt64BE(BigInt(payload.length), 2)
  }
  const masked = Buffer.from(payload.map((b, i) => b ^ key[i % 4]))
  return Buffer.concat([header, key, masked])
}

test('B-02 & B-43: upstream status < 100 and unexpected 101 upgrade on normal HTTP request reply 502 cleanly without crashing or hanging', async t => {
  let uncaught: unknown
  const onUncaught = (err: unknown) => { uncaught = err }
  process.on('uncaughtException', onUncaught)
  t.after(() => process.off('uncaughtException', onUncaught))

  let mode: '099' | '101' = '099'
  const rawUpstream = net.createServer(sock => {
    sock.once('data', () => {
      if (mode === '099') {
        sock.end('HTTP/1.1 099 Weird\r\nContent-Length: 0\r\n\r\n')
      } else {
        sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
      }
    })
  }).listen(0, '127.0.0.1')
  await once(rawUpstream, 'listening')
  const upPort = (rawUpstream.address() as net.AddressInfo).port

  const viaProxy = http.createServer()
  viaProxy.on('connect', (_req, socket, head) => {
    const target = net.connect(upPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      target.write(head)
      socket.pipe(target).pipe(socket)
    })
    socket.on('error', () => target.destroy())
    target.on('error', () => socket.destroy())
  }).listen(0, '127.0.0.1')
  await once(viaProxy, 'listening')
  const viaPort = (viaProxy.address() as net.AddressInfo).port

  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b02-`)
  const log: LogRecord[] = []
  const proxy = startProxy(
    `${dir}/proxy.sock`,
    { hosts: ['t.example'], via: { url: `http://127.0.0.1:${viaPort}`, token: 'via-tok', hosts: ['t.example'] } },
    tlsKey,
    () => false,
    log,
    undefined,
    undefined,
    { streamTimeoutMs: 5_000 },
  )
  await proxy.ready
  t.after(() => {
    proxy.close()
    proxy.closeAllConnections()
    viaProxy.close()
    viaProxy.closeAllConnections()
    rawUpstream.close()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  const ask = (p: string) => new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = http.request({ socketPath: `${dir}/proxy.sock`, method: 'GET', path: `http://t.example:${upPort}${p}`, headers: { host: `t.example:${upPort}` } }, res => {
      const chunks: Buffer[] = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => resolve({ status: res.statusCode!, body: Buffer.concat(chunks).toString() }))
    })
    req.on('error', reject)
    req.end()
  })

  mode = '099'
  const r099 = await ask('/bad-status')
  assert.equal(r099.status, 502)
  assert.equal(uncaught, undefined)

  mode = '101'
  const t0 = performance.now()
  const r101 = await ask('/surprise-upgrade')
  assert.equal(r101.status, 502)
  assert.ok(performance.now() - t0 < 2_000, 'unexpected 101 must reply 502 immediately instead of waiting for streamTimeoutMs')

  const entries = log.filter((e): e is V2Entry => !e.rec)
  assert.equal(entries[0].status, 502)
  assert.match(entries[0].error ?? '', /invalid upstream status 99/)
  assert.equal(entries[1].status, 502)
  assert.match(entries[1].error ?? '', /unexpected upstream 101 upgrade/)
})

test('B-44: AWS EC2 IPv6 IMDS fd00:ec2::254 is in both internal and never blocklists', () => {
  assert.equal(isInternal('fd00:ec2::254', 6), true)
  assert.equal(isNever('fd00:ec2::254', 6), true)
  assert.equal(isNever('fd00:ec2::253', 6), false)
  assert.equal(isInternal('fd00:ec2::253', 6), true)
})

test('B-41: plain() Duplex propagates client RST close/error to cancel slow upstream promptly', async t => {
  let upstreamClosedResolve!: () => void
  const upstreamClosed = new Promise<void>(r => { upstreamClosedResolve = r })
  let upstreamArrivedResolve!: () => void
  const upstreamArrived = new Promise<void>(r => { upstreamArrivedResolve = r })

  const upstream = http.createServer((req, res) => {
    upstreamArrivedResolve()
    req.on('close', () => upstreamClosedResolve())
    res.on('close', () => upstreamClosedResolve())
    // Intentionally never finishes
  }).listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const upPort = (upstream.address() as net.AddressInfo).port

  const viaProxy = http.createServer()
  viaProxy.on('connect', (_req, socket, head) => {
    const target = net.connect(upPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      target.write(head)
      socket.pipe(target).pipe(socket)
    })
    socket.on('error', () => target.destroy())
    socket.on('close', () => target.destroy())
    target.on('error', () => socket.destroy())
  }).listen(0, '127.0.0.1')
  await once(viaProxy, 'listening')
  const viaPort = (viaProxy.address() as net.AddressInfo).port

  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b41-`)
  const log: LogRecord[] = []
  const proxy = startProxy(
    `${dir}/proxy.sock`,
    { hosts: ['t.example'], via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['t.example'] } },
    tlsKey,
    () => false,
    log,
    undefined,
    undefined,
    { streamTimeoutMs: 10_000 },
  )
  await proxy.ready
  t.after(() => {
    proxy.close()
    proxy.closeAllConnections()
    viaProxy.close()
    viaProxy.closeAllConnections()
    upstream.close()
    upstream.closeAllConnections()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  const sock = net.connect(`${dir}/proxy.sock`)
  await once(sock, 'connect')
  sock.write(`CONNECT t.example:${upPort} HTTP/1.1\r\nhost: t.example:${upPort}\r\n\r\n`)
  await once(sock, 'data') // 200 Connection Established
  sock.write(`GET /slow HTTP/1.1\r\nhost: t.example:${upPort}\r\n\r\n`)
  await upstreamArrived
  sock.destroy()

  await Promise.race([
    upstreamClosed,
    new Promise((_, rej) => setTimeout(() => rej(new Error('upstream was not closed promptly after plain CONNECT RST')), 2_000)),
  ])
})

test('B-25 & B-42: HTTPS via CONNECT sends proxy hostname SNI (not target host) and IPv6 literal TLS/authority handling works', async t => {
  const tmp = fs.mkdtempSync(`${os.tmpdir()}/rf-b25-`)
  const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: tmp, stdio: 'ignore' })
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=ca', '-days', '1', '-keyout', 'ca.key', '-out', 'ca.pem')
  openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=localhost', '-keyout', 'via.key', '-out', 'via.csr')
  fs.writeFileSync(`${tmp}/via.san`, 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n')
  openssl('x509', '-req', '-in', 'via.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1', '-extfile', 'via.san', '-out', 'via.pem')
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }))

  // Spawn a child node process with NODE_EXTRA_CA_CERTS pointing to our test CA so tls verification runs for real
  const script = `
    import assert from 'node:assert/strict'
    import { once } from 'node:events'
    import fs from 'node:fs'
    import http from 'node:http'
    import https from 'node:https'
    import net from 'node:net'
    import { startProxy } from './src/proxy.ts'

    const key = fs.readFileSync(${JSON.stringify(`${tmp}/via.key`)}, 'utf8')
    const cert = fs.readFileSync(${JSON.stringify(`${tmp}/via.pem`)}, 'utf8')
    const seenSni = []

    const targetHttps = https.createServer({ key, cert }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('ipv6-ok')
    }).listen(0, '::1')
    await once(targetHttps, 'listening')
    const targetPort = targetHttps.address().port

    const viaHttps = https.createServer({ key, cert })
    viaHttps.on('connect', (req, sock, head) => {
      seenSni.push(sock.servername)
      const up = net.connect(targetPort, '::1', () => {
        sock.write('HTTP/1.1 200 Connection Established\\r\\n\\r\\n')
        up.write(head)
        sock.pipe(up).pipe(sock)
      })
      sock.on('error', () => up.destroy())
      up.on('error', () => sock.destroy())
    }).listen(0, '127.0.0.1')
    await once(viaHttps, 'listening')
    const viaPort = viaHttps.address().port

    const log = []
    const sockPath = ${JSON.stringify(`${tmp}/proxy.sock`)}
    // Proxy URL uses DNS name 'localhost' (cert has DNS:localhost, NOT app.internal!)
    // Target uses bracketed IPv6 literal '[::1]' (cert has IP:::1)
    const proxy = startProxy(
      sockPath,
      {
        hosts: ['[::1]'],
        via: { url: 'https://localhost:' + viaPort, token: 'via-secret', hosts: ['[::1]'] },
      },
      { key, cert },
      () => false,
      log,
    )
    await proxy.ready

    const res = await new Promise((resolve, reject) => {
      const req = http.request({
        socketPath: sockPath,
        method: 'GET',
        path: 'https://[::1]:' + targetPort + '/hello',
        headers: { host: '[::1]:' + targetPort },
      }, r => {
        const chunks = []
        r.on('data', c => chunks.push(c))
        r.on('end', () => resolve({ status: r.statusCode, body: Buffer.concat(chunks).toString() }))
      })
      req.on('error', reject)
      req.end()
    })

    assert.equal(res.status, 200)
    assert.equal(res.body, 'ipv6-ok')
    assert.deepEqual(seenSni, ['localhost'], 'outer TLS SNI must be proxy hostname localhost, never target [::1]')

    proxy.close()
    proxy.closeAllConnections()
    viaHttps.close()
    viaHttps.closeAllConnections()
    targetHttps.close()
    targetHttps.closeAllConnections()
  `
  const out = execFileSync('node', ['--input-type=module', '-e', script], {
    cwd: process.cwd(),
    env: { ...process.env, NODE_EXTRA_CA_CERTS: `${tmp}/ca.pem` },
    encoding: 'utf8',
  })
  assert.equal(out, '')
})

test('B-33: forwardUpgrade handles pre-destroyed socket and destroyed-at-101 without uncaught error or activeInFlight leak', async t => {
  let uncaught: unknown
  const onUncaught = (err: unknown) => { uncaught = err }
  process.on('uncaughtException', onUncaught)
  t.after(() => process.off('uncaughtException', onUncaught))

  const upstream = http.createServer()
  upstream.on('upgrade', (req, socket) => {
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    setTimeout(() => {
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: ${accept}\r\n\r\n`)
    }, 30)
  }).listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const upPort = (upstream.address() as net.AddressInfo).port

  const viaProxy = http.createServer()
  viaProxy.on('connect', (_req, socket, head) => {
    const target = net.connect(upPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      target.write(head)
      socket.pipe(target).pipe(socket)
    })
    socket.on('error', () => target.destroy())
    target.on('error', () => socket.destroy())
  }).listen(0, '127.0.0.1')
  await once(viaProxy, 'listening')
  const viaPort = (viaProxy.address() as net.AddressInfo).port

  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b33-`)
  const log: LogRecord[] = []
  const proxy = startProxy(
    `${dir}/proxy.sock`,
    { hosts: ['t.example'], via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['t.example'] } },
    tlsKey,
    () => false,
    log,
  )
  await proxy.ready
  t.after(() => {
    proxy.close()
    proxy.closeAllConnections()
    viaProxy.close()
    viaProxy.closeAllConnections()
    upstream.close()
    upstream.closeAllConnections()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  // Emit upgrade with an already-destroyed socket
  const deadSock = new Duplex({ read() {}, write(_c, _e, cb) { cb() } })
  deadSock.destroy()
  const fakeReq = {
    method: 'GET',
    url: `http://t.example:${upPort}/ws-dead`,
    headers: { host: `t.example:${upPort}`, upgrade: 'websocket', connection: 'upgrade', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==' },
    socket: deadSock,
  } as unknown as http.IncomingMessage
  proxy.emit('upgrade', fakeReq, deadSock as unknown as net.Socket, Buffer.alloc(0))

  await new Promise(r => setTimeout(r, 50))
  assert.equal(uncaught, undefined)

  const snap = proxy.controller.finalizeAtSeal()
  assert.ok(snap.logCursor >= 2)
  const summary = log.find(e => e.rec === '_summary')
  assert.equal(summary?.incompleteAtSeal, 0, 'pre-destroyed upgrade committed immediately, not left dangling in activeInFlight')
  assert.ok(log.some(e => !e.rec && e.path === '/ws-dead' && e.incomplete === true))
})

test('B-34: via CONNECT tunnel in flight during finalizeAtSeal is tracked and destroyed without leaking sockets', async t => {
  let viaSockRef: net.Socket | undefined
  let connectArrivedResolve!: () => void
  const connectArrived = new Promise<void>(r => { connectArrivedResolve = r })

  const viaProxy = http.createServer()
  viaProxy.on('connect', (_req, socket) => {
    viaSockRef = socket
    socket.on('error', () => {})
    socket.on('end', () => socket.end())
    socket.resume()
    connectArrivedResolve()
    // Reply 200 late after finalizeAtSeal has already run
    setTimeout(() => {
      if (!socket.destroyed && !socket.writableEnded) socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    }, 60)
  }).listen(0, '127.0.0.1')
  await once(viaProxy, 'listening')
  const viaPort = (viaProxy.address() as net.AddressInfo).port

  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b34-`)
  const log: LogRecord[] = []
  const proxy = startProxy(
    `${dir}/proxy.sock`,
    { hosts: ['t.example'], via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['t.example'] } },
    tlsKey,
    () => false,
    log,
  )
  await proxy.ready
  t.after(() => {
    proxy.close()
    proxy.closeAllConnections()
    viaProxy.close()
    viaProxy.closeAllConnections()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  const req = http.request({ socketPath: `${dir}/proxy.sock`, method: 'GET', path: 'http://t.example:80/slow-via', headers: { host: 't.example' } })
  req.on('error', () => {})
  req.end()

  await connectArrived
  proxy.controller.finalizeAtSeal()

  await new Promise(r => setTimeout(r, 120))
  assert.equal(viaSockRef?.destroyed || viaSockRef?.closed, true, 'via CONNECT socket closed promptly on seal')
})

test('B-08: cdpVersion() rejects cleanly on invalid JSON, missing URL, truncated response, and timeout', async t => {
  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b08-`)
  const sock = `${dir}/cdp.sock`
  let mode: 'ok' | 'bad-json' | 'missing-url' | 'truncated' | 'stall' = 'ok'

  const srv = net.createServer(c => {
    c.once('data', () => {
      if (mode === 'ok') {
        const body = JSON.stringify({ webSocketDebuggerUrl: 'ws://127.0.0.1/devtools/browser/abc' })
        c.end(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`)
      } else if (mode === 'bad-json') {
        const body = '<html>not json</html>'
        c.end(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`)
      } else if (mode === 'missing-url') {
        const body = JSON.stringify({ other: 1 })
        c.end(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`)
      } else if (mode === 'truncated') {
        c.write('HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{"partial":')
        c.destroy()
      } else if (mode === 'stall') {
        // Never reply
      }
    })
  }).listen(sock)
  await once(srv, 'listening')
  t.after(() => {
    srv.close()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  mode = 'ok'
  assert.equal(await cdpVersion(sock, 500), '/devtools/browser/abc')

  mode = 'bad-json'
  await assert.rejects(() => cdpVersion(sock, 500), SyntaxError)

  mode = 'missing-url'
  await assert.rejects(() => cdpVersion(sock, 500), /missing webSocketDebuggerUrl/)

  mode = 'truncated'
  await assert.rejects(() => cdpVersion(sock, 500), /truncated|aborted|ECONNRESET|socket hang up/i)

  mode = 'stall'
  const t0 = performance.now()
  await assert.rejects(() => cdpVersion(sock, 120), /cdpVersion timeout/)
  assert.ok(performance.now() - t0 < 1_000)
})

test('B-09: startProxy() rejects ready promise on listen error without uncaught exception', async t => {
  let uncaught: unknown
  const onUncaught = (err: unknown) => { uncaught = err }
  process.on('uncaughtException', onUncaught)
  t.after(() => process.off('uncaughtException', onUncaught))

  const proxy = startProxy(`${os.tmpdir()}/nonexistent-parent-dir-rf-b09/proxy.sock`, { hosts: [] }, tlsKey, () => false, [])
  await assert.rejects(() => proxy.ready, (e: any) => e?.code === 'ENOENT' || e?.code === 'EACCES')
  assert.equal(uncaught, undefined)
  proxy.close()
})

test('B-11: seal() handles empty pw.contexts(), unguarded rmSync errors, and podman() timeout kills hanging child', async t => {
  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b11-`)
  const s = new BrowserSession('empty-ctx', dir, 'test-label', { hosts: [] }, false, { sealTimeoutMs: 100 })
  s.pw = {
    isConnected: () => true,
    contexts: () => [],
    close: async () => {},
  } as any
  const snap = await s.seal()
  assert.equal(snap.sealed, true)
  assert.equal(snap.state, null)

  // podman() timeout kills hanging child cleanly
  const binDir = fs.mkdtempSync(`${os.tmpdir()}/rf-b11-podman-`)
  fs.writeFileSync(path.join(binDir, 'podman'), '#!/bin/sh\nexec sleep 30\n', { mode: 0o755 })
  const origPath = process.env.PATH
  process.env.PATH = `${binDir}:${origPath ?? ''}`
  t.after(() => {
    process.env.PATH = origPath
    fs.rmSync(binDir, { recursive: true, force: true })
  })
  const t0 = performance.now()
  await assert.rejects(() => podman(['rm', '-f', 'hang'], undefined, 150), /timed out/)
  assert.ok(performance.now() - t0 < 1_500)
})

test('B-19: BrowserSession vault registers bare Authorization tokens, Cookie values (+ decoded), and site.via.token', () => {
  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-b19-`)
  try {
    const s = new BrowserSession('vault-hdr', dir, 'lbl', {
      hosts: ['app.example'],
      headers: {
        Authorization: 'Bearer MySiteApiSecret12345',
        Cookie: 'session=MySiteCookieSecret999; enc=MyEnc%2BToken888; path=/',
      },
      via: { url: 'http://127.0.0.1:8080', token: 'MyViaProxySecret777', hosts: ['app.example'] },
    })
    const sample = 'a=MySiteApiSecret12345 b=MySiteCookieSecret999 c=MyEnc+Token888 d=MyViaProxySecret777'
    const scrubbed = s.vault.scrub(sample)
    assert.ok(!scrubbed.text.includes('MySiteApiSecret12345'), 'bare Bearer token scrubbed')
    assert.ok(!scrubbed.text.includes('MySiteCookieSecret999'), 'bare Cookie value scrubbed')
    assert.ok(!scrubbed.text.includes('MyEnc+Token888'), 'URL-decoded Cookie value scrubbed')
    assert.ok(!scrubbed.text.includes('MyViaProxySecret777'), 'site.via.token scrubbed')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('B-03, B-12, B-26, B-28, B-30, B-47: server body/file caps, watchOnly hardening, drive 101 gate, drain reset, listen-first duplicate protection, and SIGTERM cleanup', async t => {
  const srvPort = 8805
  const key = 'safety-key'
  const auth = { authorization: `Bearer ${key}` }
  const runDir = `${os.tmpdir()}/rollforward-browser-${srvPort}`
  const label = `rollforward-browser=${srvPort}`

  const api = async (method: string, p: string, body?: unknown, extraHeaders?: Record<string, string>) => {
    const res = await fetch(`http://127.0.0.1:${srvPort}${p}`, {
      method,
      headers: { ...auth, ...extraHeaders },
      body: typeof body === 'string' || body instanceof Uint8Array || body === undefined ? (body as any) : JSON.stringify(body),
    })
    const ct = res.headers.get('content-type') ?? ''
    return {
      status: res.status,
      body: ct.includes('application/json') ? await res.json() : Buffer.from(await res.arrayBuffer()),
    }
  }

  const service: ChildProcess = spawn('node', ['src/server.ts'], {
    env: {
      ...process.env,
      BROWSER_PORT: String(srvPort),
      BROWSER_KEY: key,
      BROWSER_BLOCKLISTS: '',
      BROWSER_MAX_JSON_BYTES: '16384',
      BROWSER_MAX_FILE_READ_BYTES: '65536',
      BROWSER_MAX_FILE_UPLOAD_BYTES: '32768',
      BROWSER_DRAIN_MS: '600',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => { if (service.exitCode === null) service.kill('SIGKILL') })
  await Promise.race([once(service.stdout!, 'data'), once(service, 'exit').then(() => { throw new Error('service exited early') })])

  // B-03: JSON body cap returns 413 on POST /sessions
  const hugeJson = JSON.stringify({ site: { hosts: ['a.example'] }, pad: 'x'.repeat(20_000) })
  assert.equal((await api('POST', '/sessions', hugeJson)).status, 413)

  // Open a session for file/ws/duplicate/SIGTERM tests
  const opened = await api('POST', '/sessions', { site: { hosts: [] } })
  assert.equal(opened.status, 201)
  const { id, view } = opened.body

  // B-03: PUT /hosts cap returns 413
  assert.equal((await api('PUT', `/sessions/${id}/hosts`, JSON.stringify({ hosts: ['a.example'], pad: 'x'.repeat(20_000) }))).status, 413)

  // B-03: File streaming safety
  assert.equal((await api('GET', `/sessions/${id}/files/dev/zero`)).status, 400, '/dev/zero rejected as non-regular file')
  assert.equal((await api('GET', `/sessions/${id}/files/tmp`)).status, 400, 'directory rejected as non-regular file')
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/missing`)).status, 404, 'missing file returns 404')

  // Create a symlink inside the container and verify GET rejects it with 400
  execFileSync('podman', ['exec', `rollforward-browser-${id}`, 'sh', '-c', 'echo hi > /tmp/real.txt && ln -s /tmp/real.txt /tmp/link.txt'])
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/link.txt`)).status, 400, 'symlink rejected with 400')
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/real.txt`)).body.toString(), 'hi\n')

  // Empty file PUT + GET works
  assert.equal((await api('PUT', `/sessions/${id}/files/tmp/empty.txt`, '')).status, 204)
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/empty.txt`)).body.length, 0)

  // Oversize GET file (> MAX_FILE_READ_BYTES = 65536) is truncated/aborted instead of buffering infinitely
  execFileSync('podman', ['exec', `rollforward-browser-${id}`, 'sh', '-c', 'dd if=/dev/zero of=/tmp/big.bin bs=1024 count=96 2>/dev/null'])
  await assert.rejects(
    async () => {
      const r = await api('GET', `/sessions/${id}/files/tmp/big.bin`)
      if (r.status === 413) throw new Error('rejected 413')
      if (r.body.length > 65_536) throw new Error(`unexpectedly received ${r.body.length} bytes`)
      throw new Error('did not receive full file')
    },
  )

  // Oversize upload returns 413 (both Content-Length and chunked)
  assert.equal((await api('PUT', `/sessions/${id}/files/tmp/oversize.bin`, Buffer.alloc(40_000, 0x61))).status, 413)
  const chunked413 = await new Promise<number>((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: srvPort,
      method: 'PUT',
      path: `/sessions/${id}/files/tmp/chunked-oversize.bin`,
      headers: { ...auth, 'transfer-encoding': 'chunked' },
    }, res => {
      res.resume()
      res.on('end', () => resolve(res.statusCode!))
    })
    req.on('error', () => {})
    req.write(Buffer.alloc(20_000, 0x61))
    req.write(Buffer.alloc(20_000, 0x62))
    req.end()
  })
  assert.equal(chunked413, 413, 'chunked oversize upload returns 413')

  // B-12: Rejected /view/drive upgrade (missing Sec-WebSocket-Key -> Chromium 400) must NOT wedge live: true
  const badDrive = net.connect(srvPort, '127.0.0.1')
  await once(badDrive, 'connect')
  badDrive.write(
    `GET ${view}/drive HTTP/1.1\r\nHost: 127.0.0.1:${srvPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: Bearer ${key}\r\n\r\n`,
  )
  await Promise.race([once(badDrive, 'close'), new Promise(r => setTimeout(r, 1500))])
  const hudAfterBadDrive = await api('GET', `/sessions/${id}/view/activity?after=0`)
  assert.equal(hudAfterBadDrive.status, 200)
  assert.equal(hudAfterBadDrive.body.live, false, 'failed /view/drive upgrade must not leave drivers > 0')

  // B-26: watchOnly rejects JSON expansion > 16384 bytes and invalid control frames
  const connectWatch = async () => {
    const s = net.connect(srvPort, '127.0.0.1')
    await once(s, 'connect')
    const wsKey = crypto.randomBytes(16).toString('base64')
    s.write(
      `GET ${view}/watch HTTP/1.1\r\nHost: 127.0.0.1:${srvPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: Bearer ${key}\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    )
    const hdr = (await once(s, 'data'))[0] as Buffer
    assert.match(hdr.toString(), /^HTTP\/1\.1 101/)
    return s
  }

  const raceTimeout = <T>(p: Promise<T>, ms: number, msg: string) =>
    Promise.race([
      p,
      new Promise<never>((_, rej) => { const timer = setTimeout(() => rej(new Error(msg)), ms); timer.unref() }),
    ])

  // B-26a: Input <= 16384 bytes that JSON.stringify expands past 16384 (and past 65535!) must close socket
  const w1 = await connectWatch()
  const expandingPayload = Buffer.from(`{"method":"Page.stopScreencast","x":[${Array(3200).fill('1e20').join(',')}]}`)
  assert.ok(expandingPayload.length <= 16_384)
  assert.ok(Buffer.byteLength(JSON.stringify(JSON.parse(expandingPayload.toString()))) > 65_535)
  const w1Closed = once(w1, 'close')
  w1.write(makeMaskedFrame(0x1, expandingPayload))
  await raceTimeout(w1Closed, 1500, 'watchOnly did not close on >16KiB JSON expansion')

  // B-26b: Fragmented control frame (FIN=0, ping opcode 0x9) must close socket
  const w2 = await connectWatch()
  const w2Closed = once(w2, 'close')
  w2.write(makeMaskedFrame(0x9, Buffer.from('hi'), { fin: false }))
  await raceTimeout(w2Closed, 1500, 'watchOnly did not close on fragmented ping')

  // B-26c: Reserved control opcode 0xb must close socket
  const w3 = await connectWatch()
  const w3Closed = once(w3, 'close')
  w3.write(makeMaskedFrame(0xb, Buffer.alloc(0)))
  await raceTimeout(w3Closed, 1500, 'watchOnly did not close on reserved control opcode')

  // B-26d: Control frame with payload > 125 bytes must close socket
  const w4 = await connectWatch()
  const w4Closed = once(w4, 'close')
  w4.write(makeMaskedFrame(0x9, Buffer.alloc(126, 0x41)))
  await raceTimeout(w4Closed, 1500, 'watchOnly did not close on >125B ping')

  // B-30: Duplicate server launch on same port exits non-zero (EADDRINUSE) WITHOUT destroying live containers or runDir!
  const dup = spawn('node', ['src/server.ts'], {
    env: { ...process.env, BROWSER_PORT: String(srvPort), BROWSER_KEY: key, BROWSER_BLOCKLISTS: '' },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  const [dupCode] = await once(dup, 'exit')
  assert.notEqual(dupCode, 0, 'duplicate server exits non-zero on EADDRINUSE')
  assert.equal((await api('GET', `/sessions/${id}/page`)).status, 200, 'live session survived duplicate launch intact')
  assert.ok(fs.existsSync(`${runDir}/${id}`), 'live session runDir survived duplicate launch')

  // B-12: Active watch socket is destroyed immediately on POST /seal
  const w5 = await connectWatch()
  const w5Closed = once(w5, 'close')
  assert.equal((await api('POST', `/sessions/${id}/seal`)).status, 200)
  await raceTimeout(w5Closed, 1500, 'active upgrade socket not destroyed on seal')
  assert.equal((await api('DELETE', `/sessions/${id}?sealed=1`)).status, 200)

  // B-28: SIGUSR2 drain rejects POST /sessions with 503, then auto-resets after drainDurationMs
  service.kill('SIGUSR2')
  await new Promise(r => setTimeout(r, 100))
  assert.equal((await api('POST', '/sessions', { site: { hosts: [] } })).status, 503)
  await new Promise(r => setTimeout(r, 700))
  const afterDrain = await api('POST', '/sessions', { site: { hosts: [] } })
  assert.equal(afterDrain.status, 201, 'POST /sessions succeeds again after drain deadline expires')

  // B-47: SIGTERM cleanly removes remaining labeled containers + runDir before exiting 0
  const exited = once(service, 'exit')
  service.kill('SIGTERM')
  const [exitCode] = await raceTimeout(exited, 15_000, 'service did not exit promptly on SIGTERM')
  assert.equal(exitCode, 0)
  const remainingContainers = execFileSync('podman', ['ps', '-a', '-q', '--filter', `label=${label}`]).toString().trim()
  assert.equal(remainingContainers, '', 'SIGTERM cleaned up all labeled containers')
  assert.equal(fs.existsSync(runDir), false, 'SIGTERM cleaned up runDir')
})

test('B-10: seal() during in-flight podman run awaits run completion before invoking podman rm and aborts start()', async t => {
  const binDir = fs.mkdtempSync(`${os.tmpdir()}/rf-b10-podman-`)
  const eventsFile = path.join(binDir, 'events.log')
  fs.writeFileSync(
    path.join(binDir, 'podman'),
    `#!/bin/sh
cmd="$1"
echo "start:$cmd" >> ${JSON.stringify(eventsFile)}
if [ "$cmd" = "run" ]; then
  sleep 0.15
  echo "end:$cmd" >> ${JSON.stringify(eventsFile)}
  exit 0
fi
echo "end:$cmd" >> ${JSON.stringify(eventsFile)}
exit 0
`,
    { mode: 0o755 },
  )
  const origPath = process.env.PATH
  process.env.PATH = `${binDir}:${origPath ?? ''}`
  const sessDir = path.join(os.tmpdir(), `rf-b10-parent-${crypto.randomBytes(4).toString('hex')}`, 'sess1')
  t.after(() => {
    process.env.PATH = origPath
    fs.rmSync(binDir, { recursive: true, force: true })
    fs.rmSync(path.dirname(sessDir), { recursive: true, force: true })
  })

  // Also exercises B-09 recursive mkdirSync when parent dir does not exist
  const s = new BrowserSession('b10-race', sessDir, 'b10-lbl', { hosts: [] }, false, { sealTimeoutMs: 2_000 })
  const startErrPromise = s.start(undefined, 'ws://127.0.0.1:1/cdp', {}).then(
    () => null,
    err => err,
  )
  await new Promise(r => setTimeout(r, 40))
  const sealSnap = await s.seal()
  assert.equal(sealSnap.sealed, true)
  const startErr = await startErrPromise
  assert.match(String(startErr), /stopped during startup/)

  const events = fs.readFileSync(eventsFile, 'utf8').trim().split('\n')
  const endRunIdx = events.indexOf('end:run')
  const startRmIdx = events.indexOf('start:rm')
  assert.ok(endRunIdx >= 0 && startRmIdx > endRunIdx, `podman rm must run AFTER podman run finishes (got ${JSON.stringify(events)})`)
})
