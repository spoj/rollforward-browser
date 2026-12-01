import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { BrowserSession } from '../src/browser.ts'

const raceTimeout = <T>(p: Promise<T>, ms: number, msg: string) =>
  Promise.race([
    p,
    new Promise<never>((_, rej) => {
      const timer = setTimeout(() => rej(new Error(msg)), ms)
      timer.unref()
    }),
  ])

test('A2-05: BrowserSession.start() enforces startup deadline, kills stalled podman run, stops proxy, and cleans up dir', async t => {
  const binDir = fs.mkdtempSync(`${os.tmpdir()}/rf-a205-bin-`)
  const eventsFile = path.join(binDir, 'events.log')
  fs.writeFileSync(
    path.join(binDir, 'podman'),
    `#!/bin/sh
cmd="$1"
echo "$cmd:$*" >> ${JSON.stringify(eventsFile)}
if [ "$cmd" = "run" ]; then
  exec sleep 30
fi
exit 0
`,
    { mode: 0o755 },
  )
  const origPath = process.env.PATH
  process.env.PATH = `${binDir}:${origPath ?? ''}`
  const sessDir = path.join(os.tmpdir(), `rf-a205-sess-${Date.now()}`)
  t.after(() => {
    process.env.PATH = origPath
    fs.rmSync(binDir, { recursive: true, force: true })
    fs.rmSync(sessDir, { recursive: true, force: true })
  })

  const s = new BrowserSession('a205-stall', sessDir, 'a205-lbl', { hosts: [] }, false, {
    startTimeoutMs: 250,
    sealTimeoutMs: 1_000,
  })
  const t0 = performance.now()
  await assert.rejects(() => s.start(undefined, 'ws://127.0.0.1:1/cdp', {}), /timed out/i)
  const elapsed = performance.now() - t0
  assert.ok(elapsed < 2_500, `start() should fail near deadline (took ${elapsed.toFixed(0)}ms)`)
  assert.equal(fs.existsSync(sessDir), false, 'session dir must be cleaned up on startup timeout')
  assert.equal(s.proxy?.listening, false, 'proxy must be closed on startup timeout')
  const events = fs.readFileSync(eventsFile, 'utf8')
  assert.match(events, /rm:.*rollforward-browser-a205-stall/, 'podman rm must run for the named container')
})

test('A2-07: GET /sessions returns 503 until startup cleanup completes while GET /capabilities answers 200', async t => {
  const srvPort = 8811
  const key = 'a207-key'
  const auth = { authorization: `Bearer ${key}` }
  const binDir = fs.mkdtempSync(`${os.tmpdir()}/rf-a207-bin-`)
  fs.writeFileSync(
    path.join(binDir, 'podman'),
    '#!/bin/sh\nif [ "$1" = "rm" ]; then sleep 0.45; fi\nexit 0\n',
    { mode: 0o755 },
  )
  t.after(() => fs.rmSync(binDir, { recursive: true, force: true }))

  const service = spawn('node', ['src/server.ts'], {
    env: {
      ...process.env,
      PATH: `${binDir}:${process.env.PATH ?? ''}`,
      BROWSER_PORT: String(srvPort),
      BROWSER_KEY: key,
      BROWSER_BLOCKLISTS: '',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => { if (service.exitCode === null) service.kill('SIGKILL') })

  // Poll until the HTTP listener binds (which happens BEFORE startup cleanup finishes)
  let capStatus = 0
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${srvPort}/capabilities`, { headers: auth })
      capStatus = r.status
      break
    } catch {
      await new Promise(r => setTimeout(r, 20))
    }
  }
  assert.equal(capStatus, 200, 'GET /capabilities must answer 200 once listening')

  // Immediately probe GET /sessions while delayed podman rm is still running
  const earlyRes = await fetch(`http://127.0.0.1:${srvPort}/sessions`, { headers: auth })
  assert.equal(earlyRes.status, 503, 'GET /sessions must return 503 before startupCleanupDone')
  assert.match((await earlyRes.json()).error, /startup cleanup in progress/)

  // Wait for server stdout indicating startup cleanup finished
  await raceTimeout(once(service.stdout!, 'data'), 5_000, 'server did not finish startup cleanup')
  const readyRes = await fetch(`http://127.0.0.1:${srvPort}/sessions`, { headers: auth })
  assert.equal(readyRes.status, 200, 'GET /sessions must return 200 after startup cleanup completes')

  service.kill('SIGTERM')
  await raceTimeout(once(service, 'exit'), 5_000, 'service did not exit on SIGTERM')
})

test('A2-01, A2-06, A2-09, A2-10: state validation, soft/hard drain window, 16MiB session cap vs 2MiB route cap, and atomic file uploads', async t => {
  const srvPort = 8812
  const key = 'a2-srv-key'
  const auth = { authorization: `Bearer ${key}` }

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
      BROWSER_DRAIN_SOFT_MS: '250',
      BROWSER_DRAIN_MS: '900',
      BROWSER_MAX_FILE_UPLOAD_BYTES: '32768',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => { if (service.exitCode === null) service.kill('SIGKILL') })
  await raceTimeout(once(service.stdout!, 'data'), 15_000, 'service failed to start')

  // A2-01: Reject string/array/primitive/malformed state with 400 BEFORE allocating a session
  for (const badState of ['/etc/passwd', ['not', 'an', 'object'], 42, true, { cookies: 'nope' }, { origins: 123 }]) {
    const res = await api('POST', '/sessions', { site: { hosts: [] }, state: badState })
    assert.equal(res.status, 400, `expected 400 for state=${JSON.stringify(badState)}, got ${res.status}`)
  }
  assert.deepEqual((await api('GET', '/sessions')).body, [], 'rejected state must never allocate a session')

  // A2-09: POST /sessions allows >2 MiB (up to 16 MiB), while PUT /hosts stays capped at 2 MiB
  const over2MiB = 'x'.repeat(2_500_000)
  const openedLarge = await api('POST', '/sessions', JSON.stringify({ site: { hosts: [] }, state: { cookies: [], origins: [] }, pad: over2MiB }))
  assert.equal(openedLarge.status, 201, 'POST /sessions must accept >2 MiB body (up to 16 MiB)')
  const { id } = openedLarge.body

  const sendOversized = (method: string, p: string, payload: string) => raceTimeout(new Promise<number>((resolve, reject) => {
    const buf = Buffer.from(payload)
    let gotResponse = false
    let settled = false
    let offset = 0
    const chunkSize = 64 * 1024
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      fn()
    }
    const req = http.request({
      host: '127.0.0.1',
      port: srvPort,
      method,
      path: p,
      headers: { ...auth, 'content-type': 'application/json', 'content-length': String(buf.length) },
    }, res => {
      gotResponse = true
      const status = res.statusCode!
      res.resume()
      res.on('end', () => finish(() => resolve(status)))
      res.on('close', () => finish(() => resolve(status)))
      res.on('error', () => finish(() => resolve(status)))
    })
    req.on('error', err => {
      if (gotResponse) return
      finish(() => reject(err))
    })
    req.flushHeaders()
    const pump = () => {
      if (gotResponse || settled || req.destroyed) return
      if (offset >= buf.length) {
        req.end()
        return
      }
      const next = buf.subarray(offset, Math.min(offset + chunkSize, buf.length))
      offset += next.length
      if (req.write(next)) {
        setTimeout(pump, 10)
      } else {
        req.once('drain', () => setTimeout(pump, 10))
      }
    }
    // Give the server a beat to early-reject oversized Content-Length before streaming megabytes into a closing socket.
    setTimeout(pump, 20)
  }), 15_000, `sendOversized ${method} ${p} timed out`)

  assert.equal(await sendOversized('PUT', `/sessions/${id}/hosts`, JSON.stringify({ hosts: ['a.example'], pad: over2MiB })), 413, 'PUT /hosts must remain capped at 2 MiB')

  const over16MiB = JSON.stringify({ site: { hosts: [] }, pad: 'x'.repeat(16 * 1024 * 1024 + 1024) })
  assert.equal(await sendOversized('POST', '/sessions', over16MiB), 413, 'POST /sessions must reject >16 MiB with 413')

  // A2-10: Atomic file uploads preserve existing file on chunked 413 and client abort
  assert.equal((await api('PUT', `/sessions/${id}/files/tmp/atomic.txt`, 'ORIGINAL-DATA')).status, 204)
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/atomic.txt`)).body.toString(), 'ORIGINAL-DATA')

  // Chunked upload exceeding 32 KiB returns 413 without truncating or corrupting /tmp/atomic.txt
  const chunked413 = await raceTimeout(new Promise<number>((resolve, reject) => {
    let gotResponse = false
    let settled = false
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      fn()
    }
    const req = http.request({
      host: '127.0.0.1',
      port: srvPort,
      method: 'PUT',
      path: `/sessions/${id}/files/tmp/atomic.txt`,
      headers: { ...auth, 'transfer-encoding': 'chunked' },
    }, res => {
      gotResponse = true
      const status = res.statusCode!
      res.resume()
      res.on('end', () => finish(() => resolve(status)))
      res.on('close', () => finish(() => resolve(status)))
      res.on('error', () => finish(() => resolve(status)))
    })
    req.on('error', err => {
      if (gotResponse) return
      finish(() => reject(err))
    })
    const chunks = [Buffer.alloc(20_000, 0x41), Buffer.alloc(20_000, 0x42)]
    let i = 0
    const pump = () => {
      if (gotResponse || settled || req.destroyed) return
      if (i >= chunks.length) {
        req.end()
        return
      }
      const chunk = chunks[i++]
      if (req.write(chunk)) {
        setTimeout(pump, 20)
      } else {
        req.once('drain', () => setTimeout(pump, 20))
      }
    }
    pump()
  }), 15_000, 'chunked413 timed out')
  assert.equal(chunked413, 413)
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/atomic.txt`)).body.toString(), 'ORIGINAL-DATA', 'chunked 413 must preserve existing file')

  // Mid-stream client disconnect aborts upload without corrupting /tmp/atomic.txt
  await new Promise<void>(resolve => {
    const sock = net.connect(srvPort, '127.0.0.1', () => {
      sock.write(
        `PUT /sessions/${id}/files/tmp/atomic.txt HTTP/1.1\r\nHost: 127.0.0.1:${srvPort}\r\nAuthorization: Bearer ${key}\r\nTransfer-Encoding: chunked\r\n\r\n` +
        `4\r\nPART\r\n`,
      )
      setTimeout(() => {
        sock.destroy()
        resolve()
      }, 60)
    })
  })
  await new Promise(r => setTimeout(r, 150))
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/atomic.txt`)).body.toString(), 'ORIGINAL-DATA', 'aborted upload must preserve existing file')

  // No stray .rf-upload-* temp files left behind
  const stray = execFileSync('podman', ['exec', `rollforward-browser-${id}`, 'sh', '-c', 'ls -A /tmp | grep "^\\.rf-upload-" || true']).toString().trim()
  assert.equal(stray, '', 'failed uploads must clean up sibling temp files')

  // Valid upload atomically replaces the file
  assert.equal((await api('PUT', `/sessions/${id}/files/tmp/atomic.txt`, 'UPDATED-DATA')).status, 204)
  assert.equal((await api('GET', `/sessions/${id}/files/tmp/atomic.txt`)).body.toString(), 'UPDATED-DATA')

  // A2-06: Soft drain deadline makes GET /drained answer 200 while POST /sessions stays 503 until hard drain deadline
  service.kill('SIGUSR2')
  await new Promise(r => setTimeout(r, 60))
  assert.equal((await api('GET', '/drained')).status, 503, 'GET /drained is 503 before soft deadline while session is open')
  assert.equal((await api('POST', '/sessions', { site: { hosts: [] } })).status, 503, 'POST /sessions is 503 during drain')

  await new Promise(r => setTimeout(r, 250)) // Past 250ms soft deadline, before 900ms hard deadline
  assert.equal((await api('GET', '/drained')).status, 200, 'GET /drained answers 200 once soft deadline passes')
  assert.equal((await api('POST', '/sessions', { site: { hosts: [] } })).status, 503, 'POST /sessions STILL rejects with 503 until hard deadline')

  // Delete session, wait for hard drain deadline to expire, then verify admission reopens (400 from open(), not 503 draining)
  assert.equal((await api('DELETE', `/sessions/${id}`)).status, 200)
  await new Promise(r => setTimeout(r, 700))
  const reopened = await api('POST', '/sessions', { site: { hosts: [] }, state: 'not-an-object' })
  assert.equal(reopened.status, 400, 'admission reopens automatically after hard drain deadline (reaches open() validation instead of 503)')

  service.kill('SIGTERM')
  await raceTimeout(once(service, 'exit'), 10_000, 'service did not exit on SIGTERM')
})

test('A2-17: server with bare IPv6 BROWSER_HOST=::1 brackets internal CDP URL and opens sessions cleanly', async t => {
  const srvPort = 8813
  const key = 'ipv6-key'
  const auth = { authorization: `Bearer ${key}` }

  const service = spawn('node', ['src/server.ts'], {
    env: {
      ...process.env,
      BROWSER_HOST: '::1',
      BROWSER_PORT: String(srvPort),
      BROWSER_KEY: key,
      BROWSER_BLOCKLISTS: '',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => { if (service.exitCode === null) service.kill('SIGKILL') })
  await raceTimeout(once(service.stdout!, 'data'), 15_000, 'IPv6 server failed to start')

  const openedRes = await fetch(`http://[::1]:${srvPort}/sessions`, {
    method: 'POST',
    headers: { ...auth, 'content-type': 'application/json' },
    body: JSON.stringify({ site: { hosts: [] } }),
  })
  assert.equal(openedRes.status, 201, 'session open must succeed on bare IPv6 BROWSER_HOST=::1')
  const { id } = await openedRes.json()

  const pageRes = await fetch(`http://[::1]:${srvPort}/sessions/${id}/page`, { headers: auth })
  assert.equal(pageRes.status, 200)

  const delRes = await fetch(`http://[::1]:${srvPort}/sessions/${id}`, { method: 'DELETE', headers: auth })
  assert.equal(delRes.status, 200)

  service.kill('SIGTERM')
  await raceTimeout(once(service, 'exit'), 10_000, 'IPv6 service did not exit on SIGTERM')
})
