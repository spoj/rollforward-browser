// Moves this checkout to the newest release CI made, then restarts the service: a systemd timer runs it (README), and never twice
// at once. A release is taken once every check on its commit has passed, and never past a prerelease, which a tag with a Manual:
// line makes for a release that needs a person first. A release that changed browser/ brings its image, pulled first however long
// that takes; otherwise the running image stays. Its packages are fetched first too, so a failure there, as without the network,
// changes nothing, and the next tick tries again. If the service doesn't answer after the move, code and image go back, and that
// release isn't tried again; if going back fails too, the service restarts as the checkout is, never left drained.
//   node scripts/update.ts      (BROWSER_KEYS or BROWSER_KEY, BROWSER_HOST, and BROWSER_PORT if not 8797, from the service's environment file)
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const REPO = 'spoj/rollforward-browser'
const IMAGE = 'ghcr.io/spoj/rollforward-browser'
const FETCH_TIMEOUT_MS = 5_000
const SEMVER_TAG_RE = /^v\d+\.\d+\.\d+$/

export type GithubRelease = {
  tag_name: string
  draft?: boolean
  prerelease?: boolean
  html_url?: string
}

export type UpdateLock = {
  release: () => Promise<void>
}

export type ShFn = (cmd: string, ...args: string[]) => string

export function probeHost(raw = process.env.BROWSER_HOST): string {
  const trimmed = (raw ?? '').trim()
  if (!trimmed || trimmed === '0.0.0.0') return '127.0.0.1'
  const unbracketed = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed
  if (unbracketed === '::' || unbracketed === '0:0:0:0:0:0:0:0') return '[::1]'
  if (unbracketed.includes(':')) return `[${unbracketed}]`
  return unbracketed
}

export function healthUrl(host = process.env.BROWSER_HOST, port: string | number = process.env.BROWSER_PORT ?? 8797): string {
  return `http://${probeHost(host)}:${port}/sessions`
}

const parts = (tag: string) => tag.slice(1).split('.').map(Number)
export const later = (a: string, b: string) => {
  const x = parts(a)
  const y = parts(b)
  const i = x.findIndex((n, k) => n !== y[k])
  return i >= 0 && x[i] > y[i]
}

export function parseNextLink(linkHeader: string | null): string | undefined {
  if (!linkHeader) return undefined
  for (const part of linkHeader.split(',')) {
    const m = /<([^>]+)>\s*;\s*rel="next"/i.exec(part)
    if (m) return m[1]
  }
  return undefined
}

export async function fetchReleasesSince(
  current: string,
  fetchFn: typeof fetch = fetch,
  baseApiUrl = `https://api.github.com/repos/${REPO}`,
  maxPages = 50,
): Promise<GithubRelease[]> {
  const baseOrigin = new URL(baseApiUrl).origin
  const all: GithubRelease[] = []
  let page = 1
  let nextUrl: string | undefined = `${baseApiUrl}/releases?per_page=100&page=1`
  let completed = false

  for (let i = 0; i < maxPages && nextUrl; i++) {
    const parsed = new URL(nextUrl)
    if (parsed.origin !== baseOrigin) throw new Error(`unexpected pagination origin: ${parsed.origin}`)
    const r = await fetchFn(nextUrl, {
      headers: { accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(30_000),
    })
    if (!r.ok) throw new Error(`GitHub answered ${r.status} for ${parsed.pathname}${parsed.search}`)
    const items = await r.json()
    if (!Array.isArray(items)) throw new Error(`unexpected releases payload on page ${page}`)
    all.push(...items)

    const reachedCurrentOrOlder = items.some(
      (rel: GithubRelease) => !rel.draft && SEMVER_TAG_RE.test(rel.tag_name) && !later(rel.tag_name, current),
    )
    if (reachedCurrentOrOlder) {
      completed = true
      break
    }

    const linkNext = parseNextLink(r.headers.get('link'))
    if (linkNext) {
      nextUrl = linkNext
      page++
    } else if (items.length < 100) {
      completed = true
      break
    } else {
      page++
      nextUrl = `${baseApiUrl}/releases?per_page=100&page=${page}`
    }
  }

  if (!completed) {
    throw new Error(`release pagination did not reach ${current} within ${maxPages} pages`)
  }

  const seen = new Set<string>()
  return all
    .filter(r => {
      if (r.draft || !SEMVER_TAG_RE.test(r.tag_name) || !later(r.tag_name, current)) return false
      if (seen.has(r.tag_name)) return false
      seen.add(r.tag_name)
      return true
    })
    .sort((a, b) => (later(a.tag_name, b.tag_name) ? 1 : -1))
}

export function selectTarget(releases: GithubRelease[], bad: string[]): { target?: string; barrier?: GithubRelease } {
  const stop = releases.findIndex(r => r.prerelease)
  const barrier = stop >= 0 ? releases[stop] : undefined
  const target = releases
    .slice(0, stop < 0 ? undefined : stop)
    .map(r => r.tag_name)
    .filter(t => !bad.includes(t))
    .at(-1)
  return { target, barrier }
}

export function acquireLock(lockPath: string): Promise<UpdateLock | null> {
  mkdirSync(dirname(lockPath), { recursive: true })
  return new Promise((resolveLock, rejectLock) => {
    const child = spawn('flock', ['-n', '-E', '75', lockPath, 'sh', '-c', 'printf ok; exec cat'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let settled = false
    let errBuf = ''
    child.stderr.on('data', d => { errBuf += d.toString() })
    child.stdin.on('error', () => {})
    child.stdout.once('data', () => {
      if (settled) return
      settled = true
      child.unref()
      child.stdin.unref()
      child.stdout.unref()
      child.stderr.unref()
      resolveLock({
        release: () => new Promise<void>(done => {
          if (child.exitCode !== null || child.signalCode !== null) return done()
          child.ref()
          child.once('exit', () => done())
          child.stdin.end()
        }),
      })
    })
    child.once('error', err => {
      if (settled) return
      settled = true
      rejectLock(err)
    })
    child.once('exit', (code, sig) => {
      if (settled) return
      settled = true
      if (code === 75) resolveLock(null)
      else rejectLock(new Error(`flock failed (code=${code}, sig=${sig}): ${errBuf.trim()}`))
    })
  })
}

export function pruneOldImages(target: string, imageRepo: string, runSh: ShFn, log: (msg: string) => void = console.log): string[] {
  const removed: string[] = []
  let out = ''
  try {
    out = runSh('podman', 'images', '--format', '{{.Repository}}:{{.Tag}}\t{{.ID}}')
  } catch (e) {
    log(`pruning old images skipped: ${(e as Error).message}`)
    return removed
  }
  const rows = out
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
    .map(line => {
      const [ref, id] = line.split('\t')
      return { ref, id }
    })
    .filter(r => r.ref && r.id)

  const targetRef = `${imageRepo}:${target}`
  const keepRefs = new Set([
    'rollforward-browser:latest',
    'localhost/rollforward-browser:latest',
    'rollforward-browser:previous',
    'localhost/rollforward-browser:previous',
    targetRef,
  ])
  const keepIds = new Set(rows.filter(r => keepRefs.has(r.ref)).map(r => r.id))
  const versionPrefix = `${imageRepo}:`

  for (const row of rows) {
    if (!row.ref.startsWith(versionPrefix)) continue
    const tag = row.ref.slice(versionPrefix.length)
    if (!SEMVER_TAG_RE.test(tag)) continue
    if (row.ref === targetRef || keepIds.has(row.id)) continue
    try {
      runSh('podman', 'rmi', row.ref)
      removed.push(row.ref)
    } catch (e) {
      log(`${row.ref} stays: ${(e as Error).message}`)
    }
  }
  return removed
}

export type DeployDeps = {
  sh: ShFn
  fetchFn?: typeof fetch
  sleepFn?: (ms: number) => Promise<unknown>
  nowFn?: () => number
  recordBad: (target: string) => void
  log?: (msg: string) => void
  drainAttempts?: number
  drainIntervalMs?: number
  drainDeadlineMs?: number
  answerAttempts?: number
  answerIntervalMs?: number
}

// Drain the running service via SIGUSR2 so open browsers finish on the release they started on
// and their logs reach rollforward. Never invoked during rollback.
export async function drainService(health: string, auth: Record<string, string>, deps: DeployDeps): Promise<void> {
  const fetchFn = deps.fetchFn ?? fetch
  const sleepFn = deps.sleepFn ?? sleep
  const nowFn = deps.nowFn ?? (() => performance.now())
  const attempts = deps.drainAttempts ?? 360
  const intervalMs = deps.drainIntervalMs ?? 5_000
  const deadline = nowFn() + (deps.drainDeadlineMs ?? 30 * 60_000)
  const pid = () => {
    try {
      return deps.sh('systemctl', '--user', 'show', '--property=MainPID', '--value', 'rollforward-browser')
    } catch {
      return '0'
    }
  }
  const was = pid()
  if (!was || was === '0') return
  try {
    deps.sh('systemctl', '--user', 'kill', '--kill-whom=main', '--signal=SIGUSR2', 'rollforward-browser')
  } catch {
    // Service may already have exited or restarted between pid() and kill (ESRCH / inactive unit).
    return
  }
  for (
    let i = 0;
    i < attempts &&
    nowFn() < deadline &&
    pid() === was &&
    !(await fetchFn(new URL('/drained', health), { headers: auth, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) }).then(r => r.ok, () => false));
    i++
  ) {
    const remaining = deadline - nowFn()
    if (remaining <= 0) break
    await sleepFn(Math.min(intervalMs, remaining))
  }
}

// Move the checkout to `to` with service stopped first so `node_modules` is never replaced under a live process.
export function moveCheckout(from: string, to: string, img: string | undefined, runSh: ShFn, onDeployStart?: () => void): void {
  runSh('systemctl', '--user', 'stop', 'rollforward-browser')
  onDeployStart?.()
  runSh('git', 'checkout', '-q', '--detach', to)
  if (runSh('git', 'diff', '--name-only', from, to, '--', 'package-lock.json')) {
    runSh('npm', 'ci', '--omit=dev', '--no-audit', '--no-fund', '--offline')
  }
  if (img) runSh('podman', 'tag', img, 'rollforward-browser')
  runSh('systemctl', '--user', 'start', 'rollforward-browser')
}

export async function waitAnswers(health: string, auth: Record<string, string>, deps: DeployDeps): Promise<boolean> {
  const fetchFn = deps.fetchFn ?? fetch
  const sleepFn = deps.sleepFn ?? sleep
  const attempts = deps.answerAttempts ?? 30
  const intervalMs = deps.answerIntervalMs ?? 2_000
  for (let i = 0; i < attempts; i++) {
    await sleepFn(intervalMs)
    if (await fetchFn(health, { headers: auth, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) }).then(r => r.ok, () => false)) return true
  }
  return false
}

export async function deployWithRollback(
  opts: { current: string; target: string; fresh?: string; health: string; auth: Record<string, string>; imageRepo?: string },
  deps: DeployDeps,
): Promise<boolean> {
  const log = deps.log ?? console.log
  const imageRepo = opts.imageRepo ?? IMAGE
  await drainService(opts.health, opts.auth, deps)

  let deployStarted = false
  try {
    moveCheckout(opts.current, opts.target, opts.fresh, deps.sh, () => { deployStarted = true })
    if (await waitAnswers(opts.health, opts.auth, deps)) {
      log(`on ${opts.target}`)
      pruneOldImages(opts.target, imageRepo, deps.sh, log)
      return true
    }
    log(`${opts.target} didn't answer ${opts.health}`)
  } catch (e) {
    log(`${opts.target} failed: ${(e as Error).message}`)
    if (!deployStarted) {
      // Failed before touching checkout/image (e.g. systemctl stop): do not blacklist target, ensure service isn't left drained.
      try { deps.sh('systemctl', '--user', 'restart', 'rollforward-browser') } catch {}
      return false
    }
  }

  // Recorded first, so a way back that fails too doesn't drain the service again at the next tick.
  try {
    deps.recordBad(opts.target)
  } catch (e) {
    log(`failed to record bad release ${opts.target}: ${(e as Error).message}`)
  }
  try {
    moveCheckout(opts.target, opts.current, opts.fresh && 'rollforward-browser:previous', deps.sh)
    log(`back on ${opts.current}; ${opts.target} won't be tried again`)
  } catch (e) {
    log(`going back to ${opts.current} failed: ${(e as Error).message}; the service restarts as the checkout is, and ${opts.target} won't be tried again`)
    deps.sh('systemctl', '--user', 'restart', 'rollforward-browser')
  }
  return false
}

async function main() {
  const app = join(dirname(fileURLToPath(import.meta.url)), '..')
  const stateDir = join(homedir(), '.local', 'state')
  const state = join(stateDir, 'rollforward-browser-update.json')
  const lockPath = join(stateDir, 'rollforward-browser-update.lock')
  const key = process.env.BROWSER_KEYS?.trim().split(/\s+/)[0].replace(/^[^:]+:/, '') ?? process.env.BROWSER_KEY
  const health = healthUrl()
  const auth = { authorization: `Bearer ${key}` }
  const sh: ShFn = (cmd, ...args) => execFileSync(cmd, args, { cwd: app, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim()

  const lock = await acquireLock(lockPath)
  if (!lock) {
    console.log('another rollforward-browser update is already running')
    return
  }

  try {
    let current = ''
    try {
      current = sh('git', 'describe', '--tags', '--exact-match', 'HEAD')
    } catch {
      console.log(`the checkout is at ${sh('git', 'rev-parse', '--short', 'HEAD')}, on no release: updates wait until a person checks one out`)
      process.exitCode = 1
      return
    }
    const bad: string[] = existsSync(state) ? JSON.parse(readFileSync(state, 'utf8')).bad : []
    const releases = await fetchReleasesSince(current)
    const { target, barrier } = selectTarget(releases, bad)
    if (barrier) console.log(`${barrier.tag_name} needs a person first: ${barrier.html_url}`)
    if (!target) return

    const checksRes = await fetch(`https://api.github.com/repos/${REPO}/commits/${target}/check-runs?per_page=100`, {
      headers: { accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(30_000),
    })
    if (!checksRes.ok) throw new Error(`GitHub answered ${checksRes.status} for /commits/${target}/check-runs?per_page=100`)
    const checks = (await checksRes.json()).check_runs
    if (!checks.length || checks.some((c: any) => c.status !== 'completed' || !['success', 'skipped'].includes(c.conclusion))) {
      console.log(`${target} waits for its checks to pass`)
      return
    }

    console.log(`${current} -> ${target}`)
    sh('git', 'fetch', '-q', '--tags', 'origin')
    const fresh = sh('git', 'diff', '--name-only', current, target, '--', 'browser') ? `${IMAGE}:${target}` : undefined
    // The target's packages, into npm's cache, from which the move installs them, and the move back what this one has.
    if (sh('git', 'diff', '--name-only', current, target, '--', 'package-lock.json')) {
      const tmp = mkdtempSync(join(tmpdir(), 'rollforward-browser-update-'))
      try {
        for (const f of ['package.json', 'package-lock.json']) writeFileSync(join(tmp, f), sh('git', 'show', `${target}:${f}`))
        sh('npm', 'ci', '--omit=dev', '--no-audit', '--no-fund', '--prefix', tmp)
      } finally {
        rmSync(tmp, { recursive: true, force: true })
      }
    }
    if (fresh) {
      console.log(`pulling ${fresh}`)
      sh('podman', 'pull', '-q', fresh)
      sh('podman', 'tag', 'rollforward-browser', 'rollforward-browser:previous')
    }

    const ok = await deployWithRollback(
      { current, target, fresh, health, auth },
      {
        sh,
        recordBad: t => {
          mkdirSync(dirname(state), { recursive: true })
          writeFileSync(state, JSON.stringify({ bad: [...new Set([...bad, t])] }))
        },
      },
    )
    if (!ok) process.exitCode = 1
  } finally {
    await lock.release()
  }
}

const isMain = (() => {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return resolve(process.argv[1]) === fileURLToPath(import.meta.url)
  }
})()
if (isMain) await main()
