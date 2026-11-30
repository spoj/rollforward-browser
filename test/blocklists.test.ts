import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import type { AddressInfo } from 'node:net'
import { blocklist, clearBlocklistRetry, isBlocked, loadBlocklists, nextBlocklistRetryDelayMs } from '../src/blocklists.ts'

test('blocklists are one in-memory set, replaced only after every source loads; a failed fetch, an empty or garbled list, or a set under half the last keeps the last set', async t => {
  let status = 503, text = '# threats\n\n Bad.Example. \r\n'
  const server = http.createServer((req, res) => res.writeHead(req.url === '/second' ? status : 200).end(req.url === '/second' ? 'second.example\n' : text)).listen(0, '127.0.0.1')
  t.after(() => server.close())
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  process.env.BROWSER_BLOCKLISTS = `${origin}/first \n ${origin}/second`
  assert.equal(blocklist, undefined)
  await loadBlocklists()
  assert.equal(blocklist, undefined)
  status = 200
  await loadBlocklists()
  assert.equal(blocklist!.size, 2)
  for (const host of ['bad.example', 'a.bad.example', 'A.BAD.EXAMPLE.', 'second.example']) assert.equal(isBlocked(host), true)
  for (const host of ['example', 'notbad.example', 'good.example']) assert.equal(isBlocked(host), false)
  text = 'new.example\n'
  status = 503
  await loadBlocklists()
  assert.equal(isBlocked('bad.example'), true)
  assert.equal(isBlocked('new.example'), false)
  status = 200
  await loadBlocklists()
  assert.equal(isBlocked('bad.example'), false)
  assert.equal(isBlocked('new.example'), true)
  for (const garbage of ['', '# nothing\n\n', '<!doctype html>\n<title>Sign in to Wi-Fi</title>\n']) {
    text = garbage
    await loadBlocklists()
    assert.equal(isBlocked('new.example'), true, `${JSON.stringify(garbage)} keeps the last set`)
  }
  text = Array.from({ length: 10 }, (_, i) => `d${i}.example`).join('\n')
  await loadBlocklists()
  assert.equal(blocklist!.size, 11)
  text = 'd0.example\n'
  await loadBlocklists()
  assert.equal(blocklist!.size, 11, 'a set under half the size of the one in use keeps that one')
  clearBlocklistRetry()
})

test('loadBlocklists enforces single-flight, deduplicates retry timers, and applies bounded exponential backoff with jitter (B-45)', async t => {
  t.after(() => clearBlocklistRetry())

  // Verify bounded exponential backoff + jitter math for both cold-start and refresh failures
  assert.equal(nextBlocklistRetryDelayMs(1, false, { jitter: () => 1 }), 2_000)
  assert.equal(nextBlocklistRetryDelayMs(2, false, { jitter: () => 1 }), 4_000)
  assert.equal(nextBlocklistRetryDelayMs(10, false, { jitter: () => 1 }), 60_000)
  assert.equal(nextBlocklistRetryDelayMs(1, false, { jitter: () => 0 }), 1_500)
  assert.equal(nextBlocklistRetryDelayMs(1, true, { jitter: () => 1 }), 30_000)
  assert.equal(nextBlocklistRetryDelayMs(20, true, { jitter: () => 1 }), 60 * 60_000)

  let hits = 0
  let releaseFetch: (() => void) | undefined
  let status = 200
  const body = Array.from({ length: 12 }, (_, i) => `sf${i}.example`).join('\n') + '\n'
  const server = http.createServer((_req, res) => {
    hits++
    const finish = () => res.writeHead(status).end(status === 200 ? body : 'err')
    if (releaseFetch) {
      const done = releaseFetch
      releaseFetch = undefined
      setTimeout(() => { finish(); done() }, 40)
    } else {
      finish()
    }
  }).listen(0, '127.0.0.1')
  t.after(() => server.close())
  await once(server, 'listening')
  process.env.BROWSER_BLOCKLISTS = `http://127.0.0.1:${(server.address() as AddressInfo).port}/list`

  // Single-flight: 5 concurrent callers share 1 in-flight fetch
  releaseFetch = () => {}
  const calls = Array.from({ length: 5 }, () => loadBlocklists())
  assert.equal(calls[0], calls[1])
  await Promise.all(calls)
  assert.equal(hits, 1, 'concurrent loadBlocklists calls must coalesce into one fetch')

  // Timer deduplication + refresh retry recovery:
  // Trigger 3 sequential failures with a 40ms retry delay; only 1 deduplicated timer should survive and recover when 200 returns.
  hits = 0
  status = 503
  const fastOpts = { refreshBaseMs: 30, refreshMaxMs: 60, jitter: () => 1 }
  await loadBlocklists(fastOpts)
  await loadBlocklists(fastOpts)
  await loadBlocklists(fastOpts)
  assert.equal(hits, 3)

  // Now allow recovery and wait for the single scheduled retry timer to fire
  status = 200
  await sleep(120)
  assert.equal(hits, 4, 'deduplicated retry timer must fire once and recover without stacking timers')
  assert.equal(isBlocked('sf0.example'), true)
})
