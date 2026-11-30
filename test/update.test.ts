import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  acquireLock,
  deployWithRollback,
  drainService,
  fetchReleasesSince,
  healthUrl,
  probeHost,
  pruneOldImages,
  selectTarget,
  type GithubRelease,
} from '../scripts/update.ts'

test('probeHost and healthUrl derive probe address from BROWSER_HOST and BROWSER_PORT (B-07)', () => {
  assert.equal(probeHost(undefined), '127.0.0.1')
  assert.equal(probeHost(''), '127.0.0.1')
  assert.equal(probeHost('0.0.0.0'), '127.0.0.1')
  assert.equal(probeHost('10.0.0.5'), '10.0.0.5')
  assert.equal(probeHost('::'), '[::1]')
  assert.equal(probeHost('[::]'), '[::1]')
  assert.equal(probeHost('0:0:0:0:0:0:0:0'), '[::1]')
  assert.equal(probeHost('::1'), '[::1]')
  assert.equal(probeHost('[::1]'), '[::1]')
  assert.equal(probeHost('fd00::5'), '[fd00::5]')
  assert.equal(probeHost('[fd00::5]'), '[fd00::5]')
  assert.equal(healthUrl('10.0.0.5', 9001), 'http://10.0.0.5:9001/sessions')
  assert.equal(healthUrl('fd00::5', 8797), 'http://[fd00::5]:8797/sessions')
  assert.equal(healthUrl('::', 8797), 'http://[::1]:8797/sessions')
})

test('fetchReleasesSince paginates past page 1 to enforce Manual: prerelease barriers and fails closed on pagination error (B-31)', async () => {
  const base = 'https://api.github.com/repos/spoj/rollforward-browser'
  const page1: GithubRelease[] = Array.from({ length: 100 }, (_, i) => ({
    tag_name: `v0.5.${100 - i}`,
    draft: false,
    prerelease: false,
  }))
  const page2: GithubRelease[] = [
    { tag_name: 'v0.5.0', draft: false, prerelease: true, html_url: 'https://example/v0.5.0' },
    { tag_name: 'v0.4.2', draft: false, prerelease: false },
    { tag_name: 'v0.4.1', draft: false, prerelease: false },
    { tag_name: 'v0.4.0', draft: false, prerelease: false },
  ]

  const fetched: string[] = []
  const fakeFetch: typeof fetch = (async (input: string | URL | Request) => {
    const url = String(input)
    fetched.push(url)
    const page = new URL(url).searchParams.get('page')
    if (page === '1') {
      return new Response(JSON.stringify(page1), {
        status: 200,
        headers: { link: `<${base}/releases?per_page=100&page=2>; rel="next"` },
      })
    }
    if (page === '2') {
      return new Response(JSON.stringify(page2), { status: 200 })
    }
    return new Response('[]', { status: 200 })
  }) as typeof fetch

  const releases = await fetchReleasesSince('v0.4.0', fakeFetch, base)
  assert.equal(fetched.length, 2)
  const { target, barrier } = selectTarget(releases, [])
  assert.equal(barrier?.tag_name, 'v0.5.0', 'must discover Manual: prerelease on page 2')
  assert.equal(target, 'v0.4.2', 'must stop before page-2 prerelease barrier')

  // Fails closed if page 2 fails before reaching current
  const failingFetch: typeof fetch = (async (input: string | URL | Request) => {
    const page = new URL(String(input)).searchParams.get('page')
    if (page === '1') {
      return new Response(JSON.stringify(page1), {
        status: 200,
        headers: { link: `<${base}/releases?per_page=100&page=2>; rel="next"` },
      })
    }
    return new Response('err', { status: 500 })
  }) as typeof fetch
  await assert.rejects(() => fetchReleasesSince('v0.4.0', failingFetch, base), /500/)

  // Stops on page 1 once current is reached
  let p1OnlyHits = 0
  const stopEarlyFetch: typeof fetch = (async () => {
    p1OnlyHits++
    return new Response(JSON.stringify([
      { tag_name: 'v0.4.2', draft: false, prerelease: false },
      { tag_name: 'v0.4.1', draft: false, prerelease: false },
    ]), {
      status: 200,
      headers: { link: `<${base}/releases?per_page=100&page=2>; rel="next"` },
    })
  }) as typeof fetch
  const early = await fetchReleasesSince('v0.4.1', stopEarlyFetch, base)
  assert.equal(p1OnlyHits, 1)
  assert.deepEqual(early.map(r => r.tag_name), ['v0.4.2'])
})

test('deployWithRollback stops before checkout/npm ci, never drains on rollback, attaches fetch timeouts, and avoids blacklisting on pre-deploy errors (B-29)', async () => {
  // 1. Failed health check triggers rollback WITHOUT draining, with stop before checkout/npm ci, and fetch AbortSignal
  const cmds: string[] = []
  const fetchCalls: Array<{ url: string; hasSignal: boolean }> = []
  const recordedBad: string[] = []

  const ok = await deployWithRollback(
    {
      current: 'v0.3.3',
      target: 'v0.3.4',
      fresh: 'ghcr.io/spoj/rollforward-browser:v0.3.4',
      health: 'http://10.0.0.5:8797/sessions',
      auth: { authorization: 'Bearer k' },
    },
    {
      sh: (cmd, ...args) => {
        const line = [cmd, ...args].join(' ')
        cmds.push(line)
        if (args.includes('--property=MainPID')) return '1234'
        if (args[0] === 'diff' && args.includes('package-lock.json')) return 'package-lock.json'
        return ''
      },
      fetchFn: (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input)
        fetchCalls.push({ url, hasSignal: init?.signal instanceof AbortSignal })
        if (url.endsWith('/drained')) return new Response('ok', { status: 200 })
        return new Response('down', { status: 503 })
      }) as typeof fetch,
      sleepFn: async () => {},
      recordBad: t => recordedBad.push(t),
      log: () => {},
      answerAttempts: 2,
      answerIntervalMs: 1,
    },
  )

  assert.equal(ok, false)
  assert.deepEqual(recordedBad, ['v0.3.4'])
  assert.ok(fetchCalls.every(c => c.hasSignal), 'every health/drained fetch must pass an AbortSignal timeout')

  // SIGUSR2 drain happened exactly once (pre-deploy), NEVER during rollback
  const kills = cmds.filter(c => c.includes('SIGUSR2'))
  assert.equal(kills.length, 1, 'rollback must never send SIGUSR2 / drain broken target')
  const drainedPolls = fetchCalls.filter(c => c.url.endsWith('/drained'))
  assert.equal(drainedPolls.length, 1)

  // Service stopped BEFORE git checkout and npm ci on both forward deploy and rollback
  const stopIdx = cmds.indexOf('systemctl --user stop rollforward-browser')
  const checkoutIdx = cmds.indexOf('git checkout -q --detach v0.3.4')
  const npmIdx = cmds.indexOf('npm ci --omit=dev --no-audit --no-fund --offline')
  const startIdx = cmds.indexOf('systemctl --user start rollforward-browser')
  assert.ok(stopIdx >= 0 && stopIdx < checkoutIdx && checkoutIdx < npmIdx && npmIdx < startIdx)

  // Rollback restored previous tag and restarted
  assert.ok(cmds.includes('git checkout -q --detach v0.3.3'))
  assert.ok(cmds.includes('podman tag rollforward-browser:previous rollforward-browser'))

  // 2. drainService ignores ESRCH / non-zero on systemctl kill without throwing
  let drainPolled = 0
  await drainService('http://10.0.0.5:8797/sessions', {}, {
    sh: (_cmd, ...args) => {
      if (args.includes('--property=MainPID')) return '1234'
      if (args.includes('kill')) throw new Error('ESRCH: no such process')
      return ''
    },
    fetchFn: (async () => { drainPolled++; return new Response('ok') }) as typeof fetch,
    sleepFn: async () => {},
    recordBad: () => {},
  })
  assert.equal(drainPolled, 0)

  // 3. Pre-deploy systemctl stop failure must NOT blacklist target and must restart service
  const preDeployBad: string[] = []
  const preDeployCmds: string[] = []
  const ok2 = await deployWithRollback(
    {
      current: 'v0.3.3',
      target: 'v0.3.4',
      health: 'http://10.0.0.5:8797/sessions',
      auth: {},
    },
    {
      sh: (cmd, ...args) => {
        preDeployCmds.push([cmd, ...args].join(' '))
        if (args.includes('--property=MainPID')) return '0'
        if (args.includes('stop')) throw new Error('systemd transient bus error')
        return ''
      },
      sleepFn: async () => {},
      recordBad: t => preDeployBad.push(t),
      log: () => {},
    },
  )
  assert.equal(ok2, false)
  assert.deepEqual(preDeployBad, [], 'pre-deploy failure must not blacklist target')
  assert.ok(preDeployCmds.includes('systemctl --user restart rollforward-browser'))
})

test('pruneOldImages removes superseded versioned images while preserving active target and previous (B-47)', () => {
  const removedCmds: string[] = []
  const table = [
    'localhost/rollforward-browser:latest\tid_v034',
    'ghcr.io/spoj/rollforward-browser:v0.3.4\tid_v034',
    'localhost/rollforward-browser:previous\tid_v033',
    'ghcr.io/spoj/rollforward-browser:v0.3.3\tid_v033',
    'ghcr.io/spoj/rollforward-browser:v0.3.2\tid_v032',
    'ghcr.io/spoj/rollforward-browser:v0.3.1\tid_v031',
    'docker.io/library/alpine:latest\tid_other',
  ].join('\n')

  const removed = pruneOldImages(
    'v0.3.4',
    'ghcr.io/spoj/rollforward-browser',
    (cmd, ...args) => {
      if (args[0] === 'images') return table
      if (args[0] === 'rmi') {
        removedCmds.push(`${cmd} ${args.join(' ')}`)
        if (args[1].endsWith(':v0.3.1')) throw new Error('image in use')
        return ''
      }
      return ''
    },
    () => {},
  )

  assert.deepEqual(removedCmds, [
    'podman rmi ghcr.io/spoj/rollforward-browser:v0.3.2',
    'podman rmi ghcr.io/spoj/rollforward-browser:v0.3.1',
  ])
  assert.deepEqual(removed, ['ghcr.io/spoj/rollforward-browser:v0.3.2'])
})

test('acquireLock enforces non-blocking exclusive flock, releases on crash, and prevents concurrent updater runs (B-48)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'rfb-update-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const lockPath = join(dir, '.local', 'state', 'rollforward-browser-update.lock')

  const l1 = await acquireLock(lockPath)
  assert.ok(l1, 'first lock acquisition should succeed')

  const l2 = await acquireLock(lockPath)
  assert.equal(l2, null, 'concurrent acquisition while held must return null')

  // Spawning scripts/update.ts with HOME=dir while lock is held must exit 0 immediately without racing
  const run = spawnSync(process.execPath, ['scripts/update.ts'], {
    cwd: process.cwd(),
    env: { ...process.env, HOME: dir },
    encoding: 'utf8',
    timeout: 10_000,
  })
  assert.equal(run.status, 0, `expected clean exit 0 when locked, got ${run.status}: ${run.stderr}`)
  assert.match(run.stdout, /already running/)

  await l1.release()

  // Simulate holder crash via SIGKILL: OS kernel must release flock immediately without stale lock wedging
  const holder = spawn(process.execPath, [
    '-e',
    `import('./scripts/update.ts').then(async m => { const l = await m.acquireLock(${JSON.stringify(lockPath)}); if (l) process.stdout.write('HELD\\n'); setInterval(() => {}, 1000); })`,
  ], { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'] })
  await new Promise<void>((resolve, reject) => {
    holder.stdout.once('data', () => resolve())
    holder.once('exit', code => reject(new Error(`holder exited early: ${code}`)))
  })
  assert.equal(await acquireLock(lockPath), null)
  holder.kill('SIGKILL')
  await new Promise<void>(resolve => holder.once('exit', () => resolve()))

  const l3 = await acquireLock(lockPath)
  assert.ok(l3, 'lock must be acquirable immediately after holder SIGKILL')
  await l3.release()
})

test('drainService enforces monotonic stop deadline even on slow /drained polls (A2-06)', async () => {
  let fakeNow = 10_000
  let polls = 0
  const sleeps: number[] = []
  await drainService('http://127.0.0.1:8797/sessions', {}, {
    sh: (_cmd, ...args) => (args.includes('--property=MainPID') ? '4242' : ''),
    fetchFn: (async () => {
      polls++
      fakeNow += 5_000 // Simulate 5s slow/timing-out fetch on every poll
      return new Response('busy', { status: 503 })
    }) as typeof fetch,
    sleepFn: async ms => {
      sleeps.push(ms)
      fakeNow += ms
    },
    nowFn: () => fakeNow,
    drainAttempts: 360,
    drainIntervalMs: 5_000,
    drainDeadlineMs: 22_000,
    recordBad: () => {},
  })
  // Elapsed: poll1 (+5s=5s) -> sleep 5s (10s) -> poll2 (+5s=15s) -> sleep 5s (20s) -> poll3 (+5s=25s >= 22s -> break!)
  assert.equal(polls, 3, 'must stop once monotonic deadline expires without looping all 360 attempts')
  assert.deepEqual(sleeps, [5_000, 5_000])
})

test('deployWithRollback still rolls back and restarts service when recordBad throws ENOSPC (A2-16)', async () => {
  const cmds: string[] = []
  const logs: string[] = []
  const ok = await deployWithRollback(
    {
      current: 'v0.3.3',
      target: 'v0.3.4',
      fresh: 'ghcr.io/spoj/rollforward-browser:v0.3.4',
      health: 'http://127.0.0.1:8797/sessions',
      auth: { authorization: 'Bearer k' },
    },
    {
      sh: (cmd, ...args) => {
        cmds.push([cmd, ...args].join(' '))
        if (args.includes('--property=MainPID')) return '0'
        if (args[0] === 'checkout' && args.includes('v0.3.4')) throw new Error('ENOSPC: no space left on device')
        return ''
      },
      sleepFn: async () => {},
      recordBad: () => { throw new Error('ENOSPC: write failed') },
      log: msg => logs.push(msg),
    },
  )
  assert.equal(ok, false)
  assert.ok(logs.some(l => l.includes('failed to record bad release v0.3.4')))
  assert.ok(cmds.includes('git checkout -q --detach v0.3.3'), 'must still roll back checkout despite recordBad error')
  assert.ok(cmds.includes('podman tag rollforward-browser:previous rollforward-browser'), 'must still restore previous image')
  assert.ok(cmds.includes('systemctl --user start rollforward-browser'), 'must still restart service')
})
