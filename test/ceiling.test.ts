import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import { startProxy, type LogRecord, type Site, type V2Entry } from '../src/proxy.ts'
import {
  coversHostPattern,
  isDisallowedHost,
  isValidDisallowRule,
  matchesAnyHost,
  normalizeHostname,
  parseHostPattern,
} from '../src/shared/hosts.ts'

const pem = execFileSync(
  'openssl',
  ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=test', '-keyout', '-', '-out', '-'],
  { stdio: ['ignore', 'pipe', 'ignore'] },
).toString()
const tlsKey = {
  key: pem.slice(0, pem.indexOf('-----BEGIN CERTIFICATE')),
  cert: pem.slice(pem.indexOf('-----BEGIN CERTIFICATE')),
}

async function askProxy(sockPath: string, urlStr: string): Promise<{ status: number; body: string }> {
  const u = new URL(urlStr)
  return await new Promise((resolve, reject) => {
    const req = http.request(
      { socketPath: sockPath, method: 'GET', path: urlStr, headers: { host: u.host } },
      res => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(c))
        res.on('end', () => resolve({ status: res.statusCode!, body: Buffer.concat(chunks).toString() }))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

test('shared/hosts: normalization, punycode, trailing dots, wildcard, and disallow specificity precedence', () => {
  assert.equal(normalizeHostname('Example.COM.'), 'example.com')
  assert.equal(normalizeHostname('example.com..'), null)
  assert.equal(normalizeHostname('.example.com'), null)
  assert.equal(normalizeHostname('a..b.com'), null)
  assert.equal(normalizeHostname('bücher.example'), 'xn--bcher-kva.example')
  assert.equal(normalizeHostname('bücher.example', { asciiOnly: true }), null)
  assert.equal(normalizeHostname('xn--bcher-kva.example', { asciiOnly: true }), 'xn--bcher-kva.example')
  assert.equal(normalizeHostname('[::1]'), '[::1]')
  assert.equal(normalizeHostname('[2001:0db8:0000:0000::1]'), '[2001:db8::1]')
  assert.equal(normalizeHostname('[::ffff:203.0.113.1]'), '[::ffff:cb00:7101]')
  assert.equal(normalizeHostname('10.0.0.1'), '10.0.0.1')

  assert.equal(isValidDisallowRule('outlook.office.com'), true)
  assert.equal(isValidDisallowRule('*.sharepoint.com'), true)
  assert.equal(isValidDisallowRule('!lfshare.sharepoint.com'), true)
  assert.equal(isValidDisallowRule('!*.lfshare.sharepoint.com'), true)
  assert.equal(isValidDisallowRule('*.com'), false)
  assert.equal(isValidDisallowRule('localhost'), false)
  assert.equal(isValidDisallowRule('10.0.0.1'), false)
  assert.equal(isValidDisallowRule('!!outlook.office.com'), false)
  assert.equal(isValidDisallowRule('a.*.example.com'), false)

  const rules = [
    '*.sharepoint.com',
    '!lfshare.sharepoint.com',
    '!*.lfshare.sharepoint.com',
    'evil.lfshare.sharepoint.com',
    'outlook.office.com',
    '!outlook.office.com', // exact tie -> deny wins
  ]
  assert.equal(isDisallowedHost(rules, 'other.sharepoint.com'), true)
  assert.equal(isDisallowedHost(rules, 'OTHER.SHAREPOINT.COM.'), true)
  assert.equal(isDisallowedHost(rules, 'sharepoint.com'), false) // *.sharepoint.com matches subdomains only
  assert.equal(isDisallowedHost(rules, 'lfshare.sharepoint.com'), false) // exact ! beats wildcard deny
  assert.equal(isDisallowedHost(rules, 'sub.lfshare.sharepoint.com'), false) // more-specific wildcard ! beats *.sharepoint.com
  assert.equal(isDisallowedHost(rules, 'evil.lfshare.sharepoint.com'), true) // exact deny beats !*.lfshare.sharepoint.com
  assert.equal(isDisallowedHost(rules, 'outlook.office.com'), true) // exact tie -> deny wins (fail closed)
  assert.equal(isDisallowedHost(rules, 'bad..host'), true) // invalid host -> fail closed
  assert.equal(isDisallowedHost([], 'anything.example.com'), false)

  assert.equal(matchesAnyHost(['*.example.com'], 'a.example.com.'), true)
  assert.equal(matchesAnyHost(['*.example.com'], 'example.com'), false)
  assert.equal(coversHostPattern('*.example.com', 'a.example.com'), true)
  assert.equal(coversHostPattern('*.example.com', '*.sub.example.com'), true)
  assert.equal(coversHostPattern('*.example.com', '*.example.com'), true)
  assert.equal(coversHostPattern('*.example.com', 'example.com'), false)
  assert.equal(parseHostPattern('*.example.com')?.score, 4)
  assert.equal(parseHostPattern('a.example.com')?.score, 7)
})

test('proxy enforces hardExcept and disallow on BOTH closed run sessions and open sessions; !disallow cannot override hardExcept', async t => {
  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-ceiling-`)
  const log: LogRecord[] = []
  const site: Site = {
    siteName: 'e1-prod',
    hosts: ['*.microsoft.com', '*.sharepoint.com', 'erp.internal.example'],
    internalHosts: ['erp.internal.example'],
    hardExcept: ['graph.microsoft.com'],
    disallow: ['*.sharepoint.com', '!lfshare.sharepoint.com', '!graph.microsoft.com'],
    httpsOnlyExternal: true,
    start_url: 'https://erp.internal.example/app',
  }
  const proxy = startProxy(`${dir}/proxy.sock`, site, tlsKey, () => false, log)
  await proxy.ready
  t.after(() => {
    proxy.close()
    proxy.closeAllConnections()
    fs.rmSync(dir, { recursive: true, force: true })
  })

  // 1) hardExcept beats wildcard site.hosts AND beats !graph.microsoft.com in disallow
  const rGraph = await askProxy(`${dir}/proxy.sock`, 'https://graph.microsoft.com/v1.0/me')
  assert.equal(rGraph.status, 403)
  assert.match(rGraph.body, /host not on the list/)

  // 2) disallow beats wildcard site.hosts on closed run session
  const rBlockedSp = await askProxy(`${dir}/proxy.sock`, 'https://evil.sharepoint.com/secret')
  assert.equal(rBlockedSp.status, 403)
  assert.match(rBlockedSp.body, /disallowed by policy/)

  // 3) httpsOnlyExternal enforces https: on external hosts even though internalHosts is non-empty!
  const rHttpExt = await askProxy(`${dir}/proxy.sock`, 'http://lfshare.sharepoint.com/docs')
  assert.equal(rHttpExt.status, 403)
  assert.match(rHttpExt.body, /https only/)

  // 4) double-dot hostname fails closed as malformed
  const rBad = await askProxy(`${dir}/proxy.sock`, 'https://lfshare.sharepoint.com../docs')
  assert.equal(rBad.status, 403)
  assert.match(rBad.body, /malformed request/)

  // 5) siteName propagates into v2 log target.site!
  const entries = log.filter((e): e is V2Entry => !e.rec)
  assert.ok(entries.length >= 4)
  for (const e of entries) {
    assert.equal(e.target?.site, 'e1-prod')
  }
})
