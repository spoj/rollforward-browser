import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import { startProxy, type LogRecord, type Site, type V2Entry } from '../src/proxy.ts'
import { clearBlocklistRetry, isBlocked, loadBlocklists } from '../src/blocklists.ts'
import {
  MAX_DISALLOW_RULES,
  compileDisallowRules,
  coversHostPattern,
  hostMatchesHardExcept,
  isDisallowedHost,
  isHostDisallowedCompiled,
  isValidDisallowRule,
  matchesAnyHost,
  normalizeHostname,
  parseHostPattern,
  validateHardExceptPattern,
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

test('S1-10: normalizeHostname and rule parsers reject URL delimiters, %, whitespace, and control chars before IDNA', () => {
  for (const bad of [
    'portal.example.test/docs',
    'portal.example.test?q=1',
    'portal.example.test#frag',
    'user@portal.example.test',
    'portal.example.test\\docs',
    'portal.example.test%2f',
    'portal.example.test\n',
    'portal.example.test\r',
    'portal.example.test\x00',
    'portal.example.test\x1f',
    'portal.example.test\x7f',
    'portal.example.test ',
    'bücher.example/docs',
    'bücher.example?q=1',
    '[::1]/docs',
    '[fe80::1%eth0]',
  ]) {
    assert.equal(normalizeHostname(bad), null, `normalizeHostname must reject ${JSON.stringify(bad)}`)
    assert.equal(isValidDisallowRule(bad), false, `isValidDisallowRule must reject ${JSON.stringify(bad)}`)
    assert.equal(isValidDisallowRule(`!${bad}`), false, `isValidDisallowRule must reject negated ${JSON.stringify(bad)}`)
    assert.equal(validateHardExceptPattern(bad), false, `validateHardExceptPattern must reject ${JSON.stringify(bad)}`)
  }
  // Valid IDN still converts to punycode when asciiOnly is not set
  assert.equal(normalizeHostname('bücher.example'), 'xn--bcher-kva.example')
  assert.equal(isValidDisallowRule('!bücher.example'), true)
  assert.equal(isValidDisallowRule('!bücher.example', { asciiOnly: true }), false)
})

test('S1-12: compileDisallowRules + isHostDisallowedCompiled preserves longest-suffix specificity, deny-on-tie, and scales O(labels)', () => {
  assert.equal(MAX_DISALLOW_RULES, 2000)

  const rules = [
    '*.sharepoint.com',
    '!lfshare.sharepoint.com',
    '!*.lfshare.sharepoint.com',
    'evil.lfshare.sharepoint.com',
    'outlook.office.com',
    '!outlook.office.com', // exact tie: deny before allow
    '!tie-rev.office.com',
    'tie-rev.office.com', // exact tie: allow before deny -> deny still wins
    '!*.tie-wc.example.com',
    '*.tie-wc.example.com', // wildcard tie: allow before deny -> deny still wins
    '*.deep.tie-wc.example.com',
    '!ok.deep.tie-wc.example.com',
  ]
  const compiled = compileDisallowRules(rules)

  assert.equal(isHostDisallowedCompiled('other.sharepoint.com', compiled), true)
  assert.equal(isHostDisallowedCompiled('OTHER.SHAREPOINT.COM.', compiled), true)
  assert.equal(isHostDisallowedCompiled('sharepoint.com', compiled), false)
  assert.equal(isHostDisallowedCompiled('lfshare.sharepoint.com', compiled), false)
  assert.equal(isHostDisallowedCompiled('sub.lfshare.sharepoint.com', compiled), false)
  assert.equal(isHostDisallowedCompiled('a.b.lfshare.sharepoint.com', compiled), false)
  assert.equal(isHostDisallowedCompiled('evil.lfshare.sharepoint.com', compiled), true)
  assert.equal(isHostDisallowedCompiled('outlook.office.com', compiled), true)
  assert.equal(isHostDisallowedCompiled('tie-rev.office.com', compiled), true)
  assert.equal(isHostDisallowedCompiled('sub.tie-wc.example.com', compiled), true)
  assert.equal(isHostDisallowedCompiled('x.deep.tie-wc.example.com', compiled), true)
  assert.equal(isHostDisallowedCompiled('ok.deep.tie-wc.example.com', compiled), false)
  assert.equal(isHostDisallowedCompiled('10.0.0.1', compiled), false)
  assert.equal(isHostDisallowedCompiled('bad..host', compiled), true)

  const emptyCompiled = compileDisallowRules([])
  assert.equal(isHostDisallowedCompiled('anything.example.com', emptyCompiled), false)
  assert.equal(isHostDisallowedCompiled('bad..host', emptyCompiled), false)

  // Large rule set (MAX_DISALLOW_RULES) compiles once and matches accurately
  const many = Array.from({ length: MAX_DISALLOW_RULES - 2 }, (_, i) => `host${i}.bulk.example`)
  many.push('*.bulk.example', '!allowed.bulk.example')
  const compiledMany = compileDisallowRules(many)
  assert.equal(isHostDisallowedCompiled('host1997.bulk.example', compiledMany), true)
  assert.equal(isHostDisallowedCompiled('other.bulk.example', compiledMany), true)
  assert.equal(isHostDisallowedCompiled('allowed.bulk.example', compiledMany), false)
})

test('S1-07: hardExcept and except share one parser supporting single-label wildcards (*.test) while disallow stays multi-label', () => {
  assert.equal(validateHardExceptPattern('*.test', { asciiOnly: true }), true)
  assert.equal(validateHardExceptPattern('portal.test', { asciiOnly: true }), true)
  assert.equal(validateHardExceptPattern('10.0.0.1', { asciiOnly: true }), true)
  assert.equal(validateHardExceptPattern('[::1]', { asciiOnly: true }), true)
  assert.equal(validateHardExceptPattern('*.10.0.0.1', { asciiOnly: true }), false)
  assert.equal(validateHardExceptPattern('a..b.test', { asciiOnly: true }), false)
  assert.equal(validateHardExceptPattern('!portal.test', { asciiOnly: true }), false)
  assert.equal(validateHardExceptPattern('portal-.test', { asciiOnly: true }), false)

  // disallow still rejects single-label wildcards
  assert.equal(isValidDisallowRule('*.test', { asciiOnly: true }), false)
  assert.equal(isValidDisallowRule('*.com', { asciiOnly: true }), false)

  // Runtime matcher honors single-label wildcard *.test strictly on subdomains
  assert.equal(hostMatchesHardExcept('portal.test', ['*.test']), true)
  assert.equal(hostMatchesHardExcept('a.b.test.', ['*.test']), true)
  assert.equal(hostMatchesHardExcept('test', ['*.test']), false)
  assert.equal(hostMatchesHardExcept('eviltest', ['*.test']), false)
  // IP literals never match numeric-looking wildcards
  assert.equal(hostMatchesHardExcept('10.0.0.1', ['*.1']), false)
  assert.equal(coversHostPattern('*.1', '10.0.0.1'), false)
  assert.equal(coversHostPattern('*.test', 'portal.test'), true)
  assert.equal(coversHostPattern('*.test', 'test'), false)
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

test('S1-07 & S1-08 & S1-09: proxy enforces hardExcept *.test, httpsOnlyExternal without internalHosts, and legacy permissive hostnames when ceiling is omitted', async t => {
  // Start a tiny local HTTP upstream + CONNECT via proxy so allowed requests succeed with 200
  const upstream = http.createServer((_req, res) => res.writeHead(200, { 'content-type': 'text/plain' }).end('upstream-ok'))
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

  const dir = fs.mkdtempSync(`${os.tmpdir()}/rf-ceiling-s1-`)
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))

  // 1) S1-08: httpsOnlyExternal: true with internalHosts OMITTED must still block http:// on an exact public host
  const s108Log: LogRecord[] = []
  const s108Proxy = startProxy(
    `${dir}/s108.sock`,
    {
      hosts: ['public.example.com', 'via.example.com'],
      httpsOnlyExternal: true,
      via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['via.example.com'] },
    },
    tlsKey,
    () => false,
    s108Log,
  )
  await s108Proxy.ready
  t.after(() => { s108Proxy.close(); s108Proxy.closeAllConnections() })

  const rPubHttp = await askProxy(`${dir}/s108.sock`, 'http://public.example.com/login')
  assert.equal(rPubHttp.status, 403, 'exact public host without internalHosts must be blocked on http://')
  assert.match(rPubHttp.body, /https only/)

  // Cleartext via-routed host remains exempt when routed over via
  const rViaHttp = await askProxy(`${dir}/s108.sock`, 'http://via.example.com/ok')
  assert.equal(rViaHttp.status, 200)
  assert.equal(rViaHttp.body, 'upstream-ok')

  // 2) S1-07: hardExcept: ['*.test'] blocks portal.test, does NOT block apex `test` or `eviltest`
  const s107Log: LogRecord[] = []
  const s107Proxy = startProxy(
    `${dir}/s107.sock`,
    {
      hosts: ['portal.test', 'test', 'eviltest'],
      hardExcept: ['*.test'],
      via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['portal.test', 'test', 'eviltest'] },
    },
    tlsKey,
    () => false,
    s107Log,
  )
  await s107Proxy.ready
  t.after(() => { s107Proxy.close(); s107Proxy.closeAllConnections() })

  const rPortalTest = await askProxy(`${dir}/s107.sock`, 'http://portal.test/')
  assert.equal(rPortalTest.status, 403, 'hardExcept *.test must block portal.test')
  assert.match(rPortalTest.body, /host not on the list/)

  const rApexTest = await askProxy(`${dir}/s107.sock`, 'http://test/')
  assert.equal(rApexTest.status, 200, 'hardExcept *.test must NOT match apex test')
  assert.equal(rApexTest.body, 'upstream-ok')

  const rEvilTest = await askProxy(`${dir}/s107.sock`, 'http://eviltest/')
  assert.equal(rEvilTest.status, 200, 'hardExcept *.test must NOT match eviltest')
  assert.equal(rEvilTest.body, 'upstream-ok')

  // 3) S1-09: legacy session (no ceiling fields, strictHosts omitted/false) forwards portal-.example.test;
  //    strict session (strictHosts: true) rejects portal-.example.test with 403 malformed request
  const legacyProxy = startProxy(
    `${dir}/legacy.sock`,
    {
      hosts: ['portal-.example.test'],
      via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['portal-.example.test'] },
    },
    tlsKey,
    () => false,
    [],
  )
  await legacyProxy.ready
  t.after(() => { legacyProxy.close(); legacyProxy.closeAllConnections() })

  const rLegacy = await askProxy(`${dir}/legacy.sock`, 'http://portal-.example.test/ok')
  assert.equal(rLegacy.status, 200, 'legacy proxy preserves v0.3.8 permissive hostname matching for portal-.example.test')
  assert.equal(rLegacy.body, 'upstream-ok')

  const strictProxy = startProxy(
    `${dir}/strict.sock`,
    {
      hosts: ['portal-.example.test'],
      strictHosts: true,
      via: { url: `http://127.0.0.1:${viaPort}`, token: 'tok', hosts: ['portal-.example.test'] },
    },
    tlsKey,
    () => false,
    [],
  )
  await strictProxy.ready
  t.after(() => { strictProxy.close(); strictProxy.closeAllConnections() })

  const rStrict = await askProxy(`${dir}/strict.sock`, 'http://portal-.example.test/ok')
  assert.equal(rStrict.status, 403, 'strict ceiling proxy rejects portal-.example.test')
  assert.match(rStrict.body, /malformed request/)

  // 4) S1-07 + S1-09 on open sessions: except: ['*.test'] blocks portal.test (not test/eviltest),
  //    and legacy open sessions do not falsely blocklist portal-.example.test
  const blSrv = http.createServer((_req, res) => res.writeHead(200).end('blocked.example\n'))
  blSrv.listen(0, '127.0.0.1')
  await once(blSrv, 'listening')
  t.after(() => { blSrv.close(); clearBlocklistRetry() })
  process.env.BROWSER_BLOCKLISTS = `http://127.0.0.1:${(blSrv.address() as net.AddressInfo).port}/list`
  await loadBlocklists()

  assert.equal(isBlocked('portal-.example.test'), true, 'strict isBlocked fails closed on non-standard hostname')
  assert.equal(isBlocked('portal-.example.test', { strict: false }), false, 'legacy permissive isBlocked allows non-listed legacy hostname')
  assert.equal(isBlocked('blocked.example', { strict: false }), true, 'legacy permissive isBlocked still blocks listed domains')

  const openStrictProxy = startProxy(
    `${dir}/open-strict.sock`,
    {
      hosts: [],
      open: true,
      except: ['*.test'],
      strictHosts: true,
    },
    tlsKey,
    () => false,
    [],
  )
  await openStrictProxy.ready
  t.after(() => { openStrictProxy.close(); openStrictProxy.closeAllConnections() })

  const rOpenExcept = await askProxy(`${dir}/open-strict.sock`, 'https://portal.test/')
  assert.equal(rOpenExcept.status, 403)
  assert.match(rOpenExcept.body, /host not on the list/)
})
