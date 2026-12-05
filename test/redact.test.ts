import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  SecretVault,
  buildBodyShape,
  isAuthUrl,
  isSensitiveKey,
  isTokenShaped,
  parseJsonSafe,
  sanitizeUrl,
  scrubDeep,
  scrubText,
  truncateUtf8HeadTail,
} from '../src/redact.ts'
import { isLogoutPath, isLogoutUrl, redactAuditTarget, scrubFreeTextSecrets, scrubFreeTextSecretsDetailed } from '../src/shared/redact.ts'

test('sensitive key classification preserves ordinary business fields and catches credentials + compound suffixes', () => {
  for (const k of ['AuthorizationNumber', 'PrimaryKey', 'TrainingSession', 'PassFail', 'PostalCode', 'Secretary', 'CreditLimit', 'AccountNumber', 'OrderCode', 'InvoiceKey']) {
    assert.equal(isSensitiveKey(k), false, `expected ${k} to be preserved`)
  }
  for (const k of [
    'Authorization', 'key', 'code', 'pin', 'pass', 'session', 'auth', 'sig',
    'apiKey', 'FormDigestValue', 'X-RequestDigest', 'passcode', 'verificationCode',
    'smsCode', 'authCode', 'userPass', 'userPin', 'sessionKey', 'signingKey',
    'token', 'client_secret', 'access_token', 'refresh_token', 'session_id',
    'sessionId', 'jas_token', 'code_verifier', 'password', 'xsrf', 'csrf', 'cvv', 'ssn',
    '\u212Aey', '\u212APassword',
  ]) {
    assert.equal(isSensitiveKey(k), true, `expected ${k} to be redacted`)
  }
})

test('parseJsonSafe detects duplicate keys including unicode-escaped duplicates', () => {
  const parsed = parseJsonSafe('{"a":1,"\\u0061":2}')
  assert.equal(parsed.ok, true)
  if (parsed.ok) assert.equal(parsed.dupKeys, true)
})

test('bodyShape collapses arrays, strips scalar values, and masks data-like map keys', () => {
  const doc = {
    formName: 'P0411_W0411A',
    items: [{ amount: 100.5, active: true }, { amount: 200.0, active: false }],
    byEmail: { 'jane.doe@example.com': { total: 5 } },
    byUuid: { '550e8400-e29b-41d4-a716-446655440000': 'ok' },
    byNum: { '123456': 'row' },
    byLong: { ['a'.repeat(33)]: 'val' },
  }
  const shape = buildBodyShape(doc)
  assert.equal(shape['formName'], 'string')
  assert.equal(shape['items[].amount'], 'number')
  assert.equal(shape['items[].active'], 'boolean')
  assert.equal(shape['byEmail.<key>.total'], 'number')
  assert.equal(shape['byUuid.<key>'], 'string')
  assert.equal(shape['byNum.<key>'], 'string')
  assert.equal(shape['byLong.<key>'], 'string')
  const serialized = JSON.stringify(shape)
  for (const leak of ['jane.doe@example.com', '550e8400', '123456', 'P0411_W0411A']) {
    assert.ok(!serialized.includes(leak), `leaked ${leak}`)
  }
})

test('SecretVault two-pool isolation prevents cookie poisoning and preserves trusted drive/header secrets under LRU flood', () => {
  const vault = new SecretVault()
  assert.equal(vault.addTrustedHeader('HeaderSecret-9988'), true)

  const drive = vault.createDriveBuffer()
  for (const ch of '482919') drive.onEvent('Input.dispatchKeyEvent', { type: 'keyDown', key: ch, text: ch })
  drive.onEvent('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Backspace' })
  drive.onEvent('Input.dispatchKeyEvent', { type: 'keyDown', key: '7', text: '7' })
  drive.onEvent('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Enter' })

  drive.onEvent('Input.insertText', { text: 'aborted' })
  drive.onEvent('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'ArrowLeft' })
  drive.onEvent('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Enter' })
  assert.equal(vault.scrub('aborted').count, 0)

  drive.onEvent('Input.insertText', { text: 'HumanPass!2026' })
  drive.onEvent('Input.dispatchMouseEvent', { type: 'mousePressed' })

  // Numeric/UUID/ISO/URL values must not enter LRU
  for (const nonToken of ['98765432', '98765432109876543210', '1234567890123456.78', '550e8400-e29b-41d4-a716-446655440000', '2026-11-27T12:00:00.000Z', 'https://portal.example/items/12345']) {
    assert.equal(isTokenShaped(nonToken), false)
  }
  vault.ingestRequestHeaders({ cookie: 'z=98765432' })
  assert.equal(vault.scrub('AccountNumber=98765432').text, 'AccountNumber=98765432')

  // Flood LRU with 2,000 high-entropy cookies; trusted secrets must survive
  for (let i = 0; i < 2000; i++) {
    const tok = `c${i}_` + Buffer.from(`random-cookie-payload-${i}-!@#$%^&*()`).toString('base64url')
    vault.ingestSetCookie(`c${i}=${tok}; Path=/`)
  }
  assert.equal(vault.scrub('otp=482917').text, 'otp=[REDACTED:vault]')
  assert.equal(vault.scrub('pw=HumanPass%212026').text, 'pw=[REDACTED:vault]')
  assert.equal(vault.scrub('hdr=HeaderSecret-9988').text, 'hdr=[REDACTED:vault]')
})

test('isAuthUrl recognizes auth hosts, callbacks, dot segments, percent-encoding, and matrix params', () => {
  assert.equal(isAuthUrl('https://erp.example/jderest/v2/formservice;x=/login'), true)
  assert.equal(isAuthUrl('https://erp.example/jderest/v2/formservice;x=%2Flogin'), false)
  assert.equal(isAuthUrl('https://erp.example/app;v=1/login'), true)
  assert.equal(isAuthUrl('https://erp.example/sso/callback'), true)
  assert.equal(isAuthUrl('https://login.microsoftonline.com./common/foo'), true)
  assert.equal(isAuthUrl('https://erp.example/foo/../login'), true)
  assert.equal(isAuthUrl('https://erp.example/%6c%6f%67%69%6e'), true)
  assert.equal(isAuthUrl('https://erp.example/jderest/v2/tokenrequest'), true)
  assert.equal(isAuthUrl('https://erp.example/api/orders/42'), false)
})

test('table-driven no-secret-in-output: secrets never survive URL sanitization or exit scrubDeep', () => {
  const vault = new SecretVault()
  vault.addTrustedHeader('HdrTok!9988')
  vault.addTrustedDrive('MixedTenant99')
  vault.addTrustedDrive('739104')

  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890'
  const ghp = 'ghp_1234567890abcdefghij123456'

  const cases: Array<{ name: string; secret: string; output: unknown }> = [
    {
      name: 'userinfo + sensitive query + high-entropy path segment',
      secret: 'user:pass',
      output: sanitizeUrl('https://user:pass@app.example/items/aB3dE9fG2hJ5kL8mN1pQ4rS7tU0vW/view?verification_code=999111'),
    },
    {
      name: 'valueless JWT query param',
      secret: jwt,
      output: sanitizeUrl(`https://h.example/p?${jwt}&a=b`),
    },
    {
      name: 'GitHub PAT in query key',
      secret: ghp,
      output: sanitizeUrl(`https://h.example/p?${ghp}=1`),
    },
    {
      name: 'email in query key',
      secret: 'jane.doe',
      output: sanitizeUrl('https://h.example/p?jane.doe%40example.com=1'),
    },
    {
      name: 'vaulted mixed-case hostname lowercased by URL.parse',
      secret: 'mixedtenant99',
      output: scrubDeep(sanitizeUrl('https://MixedTenant99.example/api'), vault),
    },
    {
      name: 'vaulted OTP and URL-encoded header secret inside nested record keys & values',
      secret: '739104',
      output: scrubDeep({ nested: { 'k-739104': 'ref=739104', hdr: 'HdrTok%219988' } }, vault),
    },
    {
      name: 'URL-encoded header secret in nested record',
      secret: 'HdrTok',
      output: scrubDeep({ err: 'failed with HdrTok%219988' }, vault),
    },
  ]

  for (const c of cases) {
    const json = JSON.stringify(c.output).toLowerCase()
    assert.ok(!json.includes(c.secret.toLowerCase()), `case "${c.name}" leaked "${c.secret}" in ${json}`)
  }

  // UUID path segment preserved and UTF-8 truncation never splits %XX or surrogate pairs
  const sem = sanitizeUrl('https://app.example/items/550e8400-e29b-41d4-a716-446655440000?id=42&flag=true')
  assert.ok(sem.url.includes('/550e8400-e29b-41d4-a716-446655440000'))
  assert.ok(sem.url.endsWith('?id=<num>&flag=<bool>'))

  const withPct = 'a'.repeat(1535) + '%20' + 'b'.repeat(600) + '😀' + 'c'.repeat(510)
  const trunc = truncateUtf8HeadTail(withPct, 2048, 1536, 509)
  assert.ok(Buffer.byteLength(trunc, 'utf8') <= 2048)
  assert.ok(!trunc.includes('%…') && !trunc.includes('…20'))
})

test('SecretVault handles oversized localStorage JSON blobs and large trusted secrets without RegExp too large', () => {
  const vault = new SecretVault()
  const realCookie = 'Sid_ProdAuthCookie_AbCdEf0123456789XyZ'
  const telemetry = Array.from({ length: 120 }, (_, i) => ({
    id: `179585441${i}-8irh0hfar`,
    timestamp: 1795854411071 + i,
    whiteScreenDetail: {
      url: 'https://lifung.huilianyi.com/main/financial-management/finance-audit/:tab',
      networkInfo: '{"effectiveType":"4g","downlink":10,"rtt":0}',
      timingDetail: { ttfb: 280 + i, domReadyTime: 443 + i, protocol: 'http/1.1' },
    },
    deviceId: '17cbb8c833636e6f1b0a7024ef56b11f',
    sessionId: `1795854411021-rxoxzj4atlebmv9s1ho${i}`,
  }))
  const blob = JSON.stringify(telemetry)
  assert.ok(Buffer.byteLength(blob) > 40_000)

  vault.ingestStorageState({
    cookies: [{ value: realCookie }],
    origins: [{ localStorage: [{ name: 'whiteScreen', value: blob }] }],
  })

  // Must not throw on Latin-1 or UTF-16 subjects, must preserve real cookies, and must still scrub leaf tokens.
  assert.equal(vault.scrub(`cookie=${realCookie} 中文`).text, 'cookie=[REDACTED:vault] 中文')
  assert.equal(vault.scrub('sid=1795854411021-rxoxzj4atlebmv9s1ho0').text, 'sid=[REDACTED:vault]')

  // A ~14 KB trusted header with special chars percent-encodes past V8's 32,767-char RegExp atom limit.
  const hugeTrusted = '{"k":"' + '@#$%^&+={}[]:;,"'.repeat(850) + '"}'
  assert.ok(Buffer.byteLength(hugeTrusted) < 16_384)
  assert.ok(encodeURIComponent(hugeTrusted).length > 32_767)
  assert.equal(vault.addTrustedHeader(hugeTrusted), true)
  assert.equal(vault.scrub(`raw=${hugeTrusted}`).text, 'raw=[REDACTED:vault]')
  assert.equal(vault.scrub(`enc=${encodeURIComponent(hugeTrusted)}`).text, 'enc=[REDACTED:vault]')

  // Multi-chunk vault: trusted secret matching placeholder text must not cause re-scrubbing,
  // and secrets across chunks and literalFallbacks (adjacent and overlapping) must all be redacted in one pass.
  const multi = new SecretVault()
  const crossChunkLong = 'LongPrefix_' + 'Z9!y8@x7#'.repeat(1000) + '_OverlapTail'
  assert.ok(crossChunkLong.length > 8_192)
  assert.equal(multi.addTrustedDrive('REDACTED'), true)
  assert.equal(multi.addTrustedDrive('AlphaSecret12345'), true)
  assert.equal(multi.addTrustedDrive('_OverlapTailAndMore99'), true)
  assert.equal(multi.addTrustedHeader(crossChunkLong), true)
  for (let i = 0; i < 80; i++) {
    multi.addToken(`Tok${i}_` + Buffer.from(`multi-chunk-entropy-payload-${i}-!@#$%^&*()_+-=`).toString('base64') + 'A1!b2@c3#'.repeat(12))
  }
  const res = multi.scrub(`a=${crossChunkLong}AndMore99 b=AlphaSecret12345AlphaSecret12345 c=REDACTED`)
  assert.equal(res.text, 'a=[REDACTED:vault] b=[REDACTED:vault][REDACTED:vault] c=[REDACTED:vault]')
  assert.equal(res.count, 4)

  multi.clear()
  assert.equal(multi.scrub('AlphaSecret12345').text, 'AlphaSecret12345')
  assert.equal(multi.scrub(crossChunkLong).text, crossChunkLong)
})

test('SecretVault bucketed LRU preserves eviction/refresh semantics and avoids O(N) recompile on rotating tokens (B-13)', () => {
  const vault = new SecretVault()
  assert.equal(vault.addTrustedHeader('TrustedStaticHdr!9988'), true)
  const mk = (i: number) => `Tok${String(i).padStart(4, '0')}_` + Buffer.from(`rotating-entropy-token-${i}-!@#$%^&*()_+-=`).toString('base64')

  for (let i = 0; i < 512; i++) assert.equal(vault.addToken(mk(i)), true)
  // Refresh token 0 so it moves to the tail and survives the next 50 evictions (which evict 1..50).
  assert.equal(vault.addToken(mk(0)), true)
  assert.equal(vault.scrub(`warm=${mk(511)}`).count, 1)

  const t0 = performance.now()
  for (let i = 512; i < 562; i++) {
    const tok = mk(i)
    assert.equal(vault.addToken(tok), true)
    const res = vault.scrub(`new=${tok} hdr=TrustedStaticHdr!9988`)
    assert.equal(res.text, 'new=[REDACTED:vault] hdr=[REDACTED:vault]')
    assert.equal(res.count, 2)
  }
  const elapsedMs = performance.now() - t0
  assert.ok(elapsedMs < 100, `50 rotating token additions + scrubs took ${elapsedMs.toFixed(1)}ms (expected <100ms)`)

  // Refreshed token 0 survived; tokens 1..50 were strictly evicted; token 51 survived.
  assert.equal(vault.scrub(`t0=${mk(0)}`).text, 't0=[REDACTED:vault]')
  assert.equal(vault.scrub(`t1=${mk(1)}`).text, `t1=${mk(1)}`)
  assert.equal(vault.scrub(`t50=${mk(50)}`).text, `t50=${mk(50)}`)
  assert.equal(vault.scrub(`t51=${mk(51)}`).text, 't51=[REDACTED:vault]')

  // Promoting an existing LRU token to trusted removes it from LRU without breaking scrubbing.
  assert.equal(vault.addTrustedDrive(mk(51)), true)
  for (let i = 562; i < 1100; i++) vault.addToken(mk(i))
  assert.equal(vault.scrub(`promoted=${mk(51)}`).text, 'promoted=[REDACTED:vault]')
})

test('scrubDeep with skipTopLevelKeys preserves fixed record keys while scrubbing values and nested map keys (A2-02)', () => {
  const vault = new SecretVault()
  vault.addTrustedHeader('authority')
  vault.addTrustedDrive('method')
  vault.addTrustedDrive('status')

  const rec = {
    authority: 'authority.example:443',
    method: 'POST',
    status: 200,
    bodyShape: { authority: 'string', method: 'string', ok: 'number' },
  }
  const scrubbed = scrubDeep(rec, vault, { skipTopLevelKeys: true })
  assert.equal('authority' in scrubbed, true)
  assert.equal('method' in scrubbed, true)
  assert.equal('status' in scrubbed, true)
  assert.equal(scrubbed.authority, '[REDACTED:vault].example:443')
  assert.equal(scrubbed.bodyShape['[REDACTED:vault]'], 'string')
  assert.equal('authority' in scrubbed.bodyShape, false)
  assert.equal('method' in scrubbed.bodyShape, false)
  assert.equal(scrubbed.bodyShape.ok, 'number')
})

test('SecretVault touching an older LRU token in a full vault triggers 0 recompilations and preserves exact LRU eviction order', () => {
  const vault = new SecretVault()
  const mk = (i: number) => `LruHit${String(i).padStart(4, '0')}_` + Buffer.from(`lru-recency-entropy-${i}-!@#$%^&*()_+-=`).toString('base64')

  for (let i = 0; i < 512; i++) assert.equal(vault.addToken(mk(i)), true)
  assert.equal(vault.scrub(`t0=${mk(0)}`).text, 't0=[REDACTED:vault]')

  let compiles = 0
  const origCompileSecrets = (vault as any).compileSecrets.bind(vault)
  ;(vault as any).compileSecrets = (secrets: Iterable<string>) => {
    compiles++
    return origCompileSecrets(secrets)
  }

  const touched = [0, 3, 17, 128, 255, 400]
  for (let round = 0; round < 3; round++) {
    for (const idx of touched) {
      assert.equal(vault.addToken(mk(idx)), true)
      assert.equal(vault.scrub(`hit=${mk(idx)}`).text, 'hit=[REDACTED:vault]')
    }
  }
  assert.equal(compiles, 0, 'touching existing LRU tokens must trigger 0 regex recompilations')

  for (let i = 512; i < 517; i++) assert.equal(vault.addToken(mk(i)), true)
  assert.equal(vault.scrub(`t0=${mk(0)}`).text, 't0=[REDACTED:vault]')
  assert.equal(vault.scrub(`t3=${mk(3)}`).text, 't3=[REDACTED:vault]')
  for (const evicted of [1, 2, 4, 5, 6]) {
    assert.equal(vault.scrub(`ev=${mk(evicted)}`).text, `ev=${mk(evicted)}`)
  }
  assert.equal(vault.scrub(`t7=${mk(7)}`).text, 't7=[REDACTED:vault]')
})

test('shared redactor catches JSESSIONID, __REQUESTDIGEST, matrix jsessionid, delimiter-prefixed JWTs, u!, and Bearer ~', () => {
  assert.equal(isSensitiveKey('JSESSIONID'), true)
  assert.equal(isSensitiveKey('JsessionId'), true)
  assert.equal(isSensitiveKey('__REQUESTDIGEST'), true)
  assert.equal(sanitizeUrl('https://portal.test/app/login;jsessionid=SESS1234').path, '/app/login;jsessionid=[REDACTED]')
  assert.equal(redactAuditTarget('/app/login%3Bjsessionid%3DSESS1234'), '/app/login%3Bjsessionid=[REDACTED]')
  assert.equal(redactAuditTarget('/app/login%3BJsessionId=SESS1234'), '/app/login%3BJsessionId=[REDACTED]')
  // Benign encoded semicolons stay distinct from literal semicolons
  assert.equal(sanitizeUrl('https://portal.test/docs/a%3Bb').path, '/docs/a%3Bb')
  assert.equal(sanitizeUrl('https://portal.test/docs/a;b').path, '/docs/a;b')
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
  assert.equal(sanitizeUrl(`https://portal.test/doc-${jwt}`).url.includes('dozjgNry'), false)
  assert.equal(sanitizeUrl(`https://portal.test/doc_${jwt}`).url.includes('dozjgNry'), false)
  // Whitespace-formatted and short-claims valid compact JWS tokens are also scrubbed
  const wsClaims = Buffer.from(JSON.stringify({ sub: 'example' }, null, 2)).toString('base64url')
  const shortClaims = Buffer.from(JSON.stringify({ i: 1 })).toString('base64url')
  const hdr = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const wsJwt = `${hdr}.${wsClaims}.SigPartExample12345`
  const shortJwt = `${hdr}.${shortClaims}.SigPartExample12345`
  assert.equal(scrubText(wsJwt).text, '[REDACTED]')
  assert.equal(scrubText(shortJwt).text, '[REDACTED]')
  assert.equal(redactAuditTarget(`/p/${wsJwt}`).includes('SigPartExample'), false)
  assert.equal(redactAuditTarget(`/p/${shortJwt}`).includes('SigPartExample'), false)
  // Structured JSON credentials in query values and JSON member names
  const qJson = encodeURIComponent(JSON.stringify({ password: 'QueryJsonPw42', keep: 1 }))
  assert.equal(redactAuditTarget(`/api?context=${qJson}`).includes('QueryJsonPw42'), false)
  const shape = buildBodyShape({ '/doc?token=KeyTokenSecret42': 1, password: 'ok' })
  assert.equal(JSON.stringify(shape).includes('KeyTokenSecret42'), false)
  assert.equal(shape['<key>'], 'number')
  assert.equal(shape['password'], 'string')
  // Ordinary prose containing "Basic plan" is preserved while real Basic base64 creds are scrubbed
  assert.equal(scrubText('Upgrade to Basic plan or Basic account').text, 'Upgrade to Basic plan or Basic account')
  assert.equal(scrubText('Basic dXNlcjpwYXNz').text, '[REDACTED]')
  const shareTok = 'u!' + Buffer.from('https://share.test/doc?sig=AbCdEfGhIjKlMnOpQrStUvWxYz').toString('base64url')
  assert.equal(redactAuditTarget(`/api/open?share=${shareTok}`).includes(shareTok), false)
  assert.equal(scrubText('Authorization: Bearer abc~syntheticExample').text.includes('syntheticExample'), false)
})

test('Round 3 redaction hardening: linear key/JWT/URL bounds, UTF-8 Basic, e30 & long-header JWTs, prose KV/JSON/XML, dup query JSON, session IDs, and logout matcher', () => {
  // Linear isSensitiveKey on heavy internal underscore padding
  const tKey = performance.now()
  assert.equal(isSensitiveKey(`a${'_'.repeat(2048)}b`), false)
  assert.ok(performance.now() - tKey < 50)

  // Linear JWT scan on many uppercase dotted fields + non-JOSE 3-part base64url preserved
  const dotted = Array.from({ length: 64 }, (_, i) => `FIELD_${i}.SUB_${i}.VAL_${i}`).join(' ')
  const tJwt = performance.now()
  assert.equal(scrubText(dotted).text, dotted)
  assert.ok(performance.now() - tJwt < 50)
  const nonJose = `${Buffer.from('{"page":1}').toString('base64url')}.${Buffer.from('{"row":2}').toString('base64url')}.thumbnail`
  assert.equal(scrubText(nonJose).text, nonJose)

  // Empty claims (e30) and >1024B protected header JWTs are scrubbed
  const joseHdr = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const emptyClaimsJwt = `${joseHdr}.e30.SigPartEmpty12345`
  assert.equal(scrubText(emptyClaimsJwt).text, '[REDACTED]')
  const longHdr = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', x5c: ['A'.repeat(1200)] })).toString('base64url')
  const longHdrJwt = `${longHdr}.eyJzdWIiOiJ1MSJ9.SigPartLongHdr12345`
  assert.equal(scrubText(longHdrJwt).text, '[REDACTED]')
  assert.equal(redactAuditTarget(`/p/${longHdrJwt}`).includes('SigPartLongHdr'), false)

  // UTF-8 Basic auth credentials are scrubbed while "Basic plan" stays intact
  const utf8Basic = Buffer.from('josé:sëcrêt', 'utf8').toString('base64')
  assert.equal(scrubText(`Basic ${utf8Basic}`).text, '[REDACTED]')
  assert.equal(scrubText('Basic plan').text, 'Basic plan')

  // Non-sensitive label before sensitive assignment + indented continuation + structured JSON/XML in prose
  const prose = 'Setup: password=LabelPw1\n  continued-line\n{"secret":"JsonProsePw2"}\n<Password>XmlProsePw3</Password>'
  const scrubbedProse = scrubFreeTextSecrets(prose)
  for (const leak of ['LabelPw1', 'continued-line', 'JsonProsePw2', 'XmlProsePw3']) {
    assert.equal(scrubbedProse.includes(leak), false, `leaked ${leak}`)
  }
  assert.equal(scrubFreeTextSecretsDetailed('Approve. Use password=ex only after finance.').redactedUnquotedSpan, true)
  assert.equal(scrubFreeTextSecretsDetailed('Approve. Use password="ex" only after finance.').redactedUnquotedSpan, false)

  // Nested URL recursion stays bounded in O(1) depth
  let nested = 'https://a.test/end'
  for (let i = 0; i < 8; i++) nested = `https://a.test/${i}?returnTo=${encodeURIComponent(nested)}`
  const tUrl = performance.now()
  const redNested = redactAuditTarget(nested)
  assert.ok(performance.now() - tUrl < 50)
  assert.ok(redNested.includes('[REDACTED]'))

  // Duplicate JSON key in query value, PHPSESSID, and ASP.NET cookieless session path
  const dupQ = encodeURIComponent('{"context":{"password":"HiddenDupPw9"},"context":{"ok":1}}')
  assert.equal(redactAuditTarget(`/api?p=${dupQ}`).includes('HiddenDupPw9'), false)
  assert.equal(redactAuditTarget('/app?PHPSESSID=abc123def456ghi789jkl012mn').includes('abc123def456'), false)
  assert.equal(redactAuditTarget('/(S(lit3py55t21z5v55vlm25s55))/login.aspx'), '/[REDACTED:seg]/login.aspx')

  // Short structured JSON member name redacted in bodyShape
  const shortKeyShape = buildBodyShape({ '{"password":"MemPw"}': 1 })
  assert.equal(JSON.stringify(shortKeyShape).includes('MemPw'), false)

  // Logout URL/path matching edge cases
  assert.equal(isLogoutUrl('https://portal.test/logout.xhtml'), true)
  assert.equal(isLogoutUrl('https://portal.test/app#/account%2Flogout'), true)
  assert.equal(isLogoutUrl('https://portal.test/jde/E1Menu.maf?jdeowpAction=jdeLogout'), true)
  assert.equal(isLogoutUrl('https://portal.test/home?view=aboutLogout'), false)
  assert.equal(isLogoutUrl('https://portal.test/home?logout=<bool>'), false)
  assert.equal(isLogoutPath('https://portal.test/home?logout=<bool>'), false)
  assert.equal(isLogoutPath('https://portal.test/logout.xhtml'), true)
})

test('Round 4 redaction hardening: JSON query with ?, encoded matrix %3B, query param names, nested JSON/XML prose, continuations, Basic >4KiB, mixed arrays, compound cookieless, uncertain ends', () => {
  // 1. JSON query containing '?' still runs structured inspection
  const qWithQuestion = encodeURIComponent(JSON.stringify({ prompt: 'Is this ok?', password: 'JsonQuestionPw99' }))
  assert.equal(redactAuditTarget(`/api?filter=${qWithQuestion}`).includes('JsonQuestionPw99'), false)

  // 2. Encoded semicolon (%3B) inside JSON matrix value does not expose trailing password
  const matJson = encodeURIComponent('{"area":"regions;districts","password":"MatrixSemiPw99"}')
  assert.equal(redactAuditTarget(`/items;filter=${matJson}`).includes('MatrixSemiPw99'), false)

  // 3. Credential-bearing GET query parameter names (with and without value) are redacted
  const badParamName = encodeURIComponent('/doc?token=QueryNameTok99')
  assert.equal(redactAuditTarget(`/api?${badParamName}=1`).includes('QueryNameTok99'), false)
  assert.equal(redactAuditTarget(`/api?${badParamName}`).includes('QueryNameTok99'), false)

  // 4. Nested serialized JSON inside JSON prose + XML key/value attributes + wrapped structured member names
  const nestedJsonProse = JSON.stringify({ body: JSON.stringify({ password: 'NestedJsonPw99' }) })
  assert.equal(scrubFreeTextSecrets(nestedJsonProse).includes('NestedJsonPw99'), false)
  assert.equal(scrubFreeTextSecrets('<setting key="password" value="XmlAttrPw99"/>').includes('XmlAttrPw99'), false)
  const wrappedKeyShape = buildBodyShape({ '{"a":"{\\"password\\":\\"WrapPw99\\"}"}': 1 })
  assert.equal(JSON.stringify(wrappedKeyShape).includes('WrapPw99'), false)

  // 5. Already-redacted header continuation + punctuation-leading password
  const hdrCont = scrubFreeTextSecrets('Authorization: Bearer tok123\n  indented-secret-part\nstatus=ok')
  assert.equal(hdrCont.includes('indented-secret-part'), false)
  assert.ok(hdrCont.includes('status=ok'))
  assert.equal(scrubFreeTextSecrets('password=&LeadingAmpPw99').includes('LeadingAmpPw99'), false)
  assert.equal(scrubFreeTextSecrets('password=&other=1'), 'password=&other=1')

  // 6. Delimiter-prefixed whitespace-formatted JWT + non-JOSE typ/kid-only preserved + Basic >4KiB fails closed
  const wsHdr = Buffer.from('   {"alg":"HS256"}').toString('base64url')
  const wsPrefJwt = `doc-${wsHdr}.eyJzdWIiOiJ1MSJ9.SigWsPref123456`
  assert.equal(scrubText(wsPrefJwt).text.includes('SigWsPref123456'), false)
  const typOnly = `${Buffer.from('{"typ":"page"}').toString('base64url')}.${Buffer.from('{"row":1}').toString('base64url')}.thumbnail`
  const kidOnly = `${Buffer.from('{"kid":"catalog"}').toString('base64url')}.${Buffer.from('{"row":1}').toString('base64url')}.thumbnail`
  assert.equal(scrubText(typOnly).text, typOnly)
  assert.equal(scrubText(kidOnly).text, kidOnly)
  const bigBasic = `Basic ${'A'.repeat(4200)}`
  assert.equal(scrubText(bigBasic).text, '[REDACTED]')

  // 7. Unclosed quoted assignment, JSON-like unquoted value, and unclosed XML tag all signal redactedUnquotedSpan
  assert.equal(scrubFreeTextSecretsDetailed('Approve. password="unclosed only after finance').redactedUnquotedSpan, true)
  assert.equal(scrubFreeTextSecretsDetailed('Approve. {"password": secret only after finance}').redactedUnquotedSpan, true)
  assert.equal(scrubFreeTextSecretsDetailed('Approve. <Password>secret only after finance').redactedUnquotedSpan, true)

  // 8. Mixed arrays preserve scalar entries alongside object fields
  const mixed = buildBodyShape({ entries: [{ name: 'a' }, 42] })
  assert.equal(mixed['entries[].name'], 'string')
  assert.equal(mixed['entries[]'], 'number')

  // 9. Compound ASP.NET cookieless modifier group redacted
  assert.equal(redactAuditTarget('/(X(1)S(lit3py55t21z5v55vlm25s55))/login.aspx'), '/[REDACTED:seg]/login.aspx')
})

test('Round 5 redaction hardening: sid, array JSON, XML key body, quoted JSON query, linear matrix/empty-form/cookieless, exact closing delimiters, non-canonical >4KiB Basic, enc-only non-JOSE', () => {
  // 1. Salesforce ?sid=... redacted in URLs and free text
  assert.equal(redactAuditTarget('https://acme.my.salesforce.com/secur/frontdoor.jsp?sid=00D000000000001!SecretSid99'), 'https://acme.my.salesforce.com/secur/frontdoor.jsp?sid=[REDACTED]')
  assert.equal(scrubFreeTextSecrets('login failed at https://acme.my.salesforce.com/secur/frontdoor.jsp?sid=00D000000000001!SecretSid99').includes('SecretSid99'), false)

  // 2. Serialized JSON inside JSON array + XML <entry key="password">body</entry>
  assert.equal(scrubFreeTextSecrets('["{\\"password\\":\\"ArrSecret99\\"}"]').includes('ArrSecret99'), false)
  assert.equal(scrubFreeTextSecrets('<entry key="password">XmlBodySecret99</entry><ok>keep</ok>'), '<entry>[REDACTED]</entry><ok>keep</ok>')

  // 3. Quoted JSON query containing '?' and compact password=secret? redacted
  const quotedJson = encodeURIComponent(JSON.stringify(JSON.stringify({ password: 'QuotedQueryPw99', q: 'why?' })))
  assert.equal(redactAuditTarget(`/api?payload=${quotedJson}`).includes('QuotedQueryPw99'), false)
  assert.equal(redactAuditTarget('/api?note=password=CompactQ99?').includes('CompactQ99'), false)

  // 4. Exact closing-delimiter tracking for signoff ambiguity (escaped quote, inner brace, unterminated PEM)
  assert.equal(scrubFreeTextSecretsDetailed('Approve. password="abc\\" only after review').redactedUnquotedSpan, true)
  assert.equal(scrubFreeTextSecretsDetailed('Approve. {"password": {"inner": {"a": 1} only after review').redactedUnquotedSpan, true)
  assert.equal(scrubFreeTextSecretsDetailed('Approve. -----BEGIN PRIVATE KEY-----\nMIIE_ONLY_AFTER').redactedUnquotedSpan, true)

  // 5. Punctuation-leading password=]secret scrubbed without corrupting nested empty brackets {{password=}}
  assert.equal(scrubFreeTextSecrets('password=]BracketPw99').includes('BracketPw99'), false)
  assert.equal(scrubFreeTextSecrets('{{password=}}'), '{{password=}}')

  // 6. Non-canonical length (4097 = 1 mod 4) Basic credential fails closed; enc-only non-JOSE preserved
  assert.equal(scrubText(`Basic ${'A'.repeat(4097)}`).text, '[REDACTED]')
  const encOnly = `${Buffer.from('{"enc":"utf8"}').toString('base64url')}.${Buffer.from('{"row":1}').toString('base64url')}.thumbnail`
  assert.equal(scrubText(encOnly).text, encOnly)

  // 7. Linear-time matrix %3B, unclosed quoted matrix tail, empty-form & fields, and compound cookieless segments
  const t0 = performance.now()
  const okMat = '/items;filter=' + encodeURIComponent(`{"labels":"${'a;'.repeat(2000)}"}`)
  assert.equal(redactAuditTarget(okMat), okMat)
  const bigMat = '/items;filter=' + encodeURIComponent(`{"labels":"${'a;'.repeat(5000)}"}`)
  assert.equal(redactAuditTarget(bigMat).includes('[REDACTED]'), true)
  assert.equal(redactAuditTarget('/items;filter="unclosed;token=UnclosedMatTok99').includes('UnclosedMatTok99'), false)
  const manyEmpty = 'password=&'.repeat(4000) + 'ok=1'
  assert.equal(scrubFreeTextSecrets(manyEmpty), manyEmpty)
  const longCookieless = `/(` + 'A(1)'.repeat(2000) + ')/page'
  assert.equal(redactAuditTarget(longCookieless), longCookieless)
  assert.ok(performance.now() - t0 < 200, `linear Round 5 checks took ${(performance.now() - t0).toFixed(1)}ms`)
})
