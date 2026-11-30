import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { podman } from '../src/browser.ts'

function withFakePodman(t: any, scriptBody: string) {
  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-podman-test-`)
  const bin = path.join(dir, 'podman')
  fs.writeFileSync(bin, `#!/bin/sh\n${scriptBody}\n`, { mode: 0o755 })
  const origPath = process.env.PATH
  process.env.PATH = `${dir}:${origPath ?? ''}`
  t.after(() => {
    process.env.PATH = origPath
    fs.rmSync(dir, { recursive: true, force: true })
  })
}

test('podman() rejects cleanly on EPIPE when child exits mid-write with large stdin buffer', async t => {
  withFakePodman(t, 'echo "container not running" >&2; exit 125')
  let uncaught: unknown
  const onUncaught = (err: unknown) => { uncaught = err }
  process.on('uncaughtException', onUncaught)
  t.after(() => process.off('uncaughtException', onUncaught))

  const large = Buffer.alloc(4 * 1024 * 1024, 0x61)
  await assert.rejects(
    () => podman(['exec', '-i', 'dead', 'cat'], large),
    /container not running/,
  )
  assert.equal(uncaught, undefined)
})

test('podman() rejects on signal termination instead of resolving partial stdout', async t => {
  withFakePodman(t, 'printf "partial-stdout"; kill -9 $$')
  await assert.rejects(
    () => podman(['exec', 'killed', 'cat']),
    /SIGKILL/,
  )
})

test('podman() rejects with exit code when non-zero exit has empty stderr', async t => {
  withFakePodman(t, 'exit 2')
  await assert.rejects(
    () => podman(['inspect', 'missing']),
    /code 2/,
  )
})

test('podman() rejects cleanly on spawn failure (ENOENT) without uncaught error', async t => {
  const emptyDir = fs.mkdtempSync(`${os.tmpdir()}/rf-podman-empty-`)
  const origPath = process.env.PATH
  process.env.PATH = emptyDir
  t.after(() => {
    process.env.PATH = origPath
    fs.rmSync(emptyDir, { recursive: true, force: true })
  })

  await assert.rejects(
    () => podman(['--version'], Buffer.from('hello')),
    (err: any) => err?.code === 'ENOENT',
  )
})

test('podman() resolves stdout on exit 0 with stdin input', async t => {
  withFakePodman(t, 'cat')
  const payload = Buffer.from('hello-podman')
  const out = await podman(['exec', '-i', 'ok', 'cat'], payload)
  assert.deepEqual(out, payload)
})
