# rollforward-browser

Browsers for an agent's bounded task on one website or a person's open sign-in, then thrown away. Shared by [rollforward](https://github.com/spoj/rollforward) servers, each holding its own client key and seeing only its own sessions.

Each session is a podman container with Chromium, driven over CDP (Playwright `connectOverCDP`), with Noto fonts, Chinese, Japanese and Korean included, Liberation's and Carlito, Calibri's metric twin, so pages show, print and screenshot as written. The container has no network (`--network none`), its own read-only image, and its home and profile in memory (`/tmp`, tmpfs). Its only way out is a proxy in this service, reached over a unix socket: the proxy ends TLS itself (the browser accepts exactly this service's key), so it sees every request whole, keeps to the site's hosts (or public hosts for an open sign-in session) and logs each request. Chromium's own calls, such as its updaters', autofill's and its leak check of the passwords people sign in with, are switched off (`browser/`), so a log holds only what the session's pages asked for.

## Run

Needs Node 26 and rootless podman (tested with 6.1).

    podman build -t rollforward-browser browser
    npm install
    BROWSER_KEY=$(openssl rand -hex 32) node src/server.ts

Where the image can't be built, as on a host that can't reach Debian's mirrors, pull the one each tag publishes and give it the name the service runs: `podman pull ghcr.io/spoj/rollforward-browser:TAG && podman tag ghcr.io/spoj/rollforward-browser:TAG rollforward-browser`.

It listens on `BROWSER_HOST` (default 127.0.0.1), port `BROWSER_PORT` (default 8797). Each client's key is rollforward's `RF_BROWSER_KEY`, with `RF_BROWSER_URL` its address. `curl -H "authorization: Bearer $BROWSER_KEY" http://127.0.0.1:8797/sessions` answers `[]` when it's up. Leftovers of an earlier run on the same port (containers, runtime files) are removed at start. `NODE_EXTRA_CA_CERTS` adds CAs the proxy trusts upstream (an ERP with an internal CA).

`BROWSER_KEYS` is a whitespace-separated list of `name:key` pairs, such as `accounts:SECRET1 support:SECRET2`. Names use `a-z`, `0-9`, `-`; names and keys must be unique. When set, it replaces `BROWSER_KEY`; `BROWSER_KEY` alone is one client named `default`, unchanged for existing deployments. Keys are compared in constant time. The updater uses the first key.

`BROWSER_BLOCKLISTS` is a whitespace-separated list of URLs of text files, one domain per line (`#` comments and blank lines skipped). The default is [HaGeZi's threat intelligence list](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt). Lists are fetched at startup and every 24 hours, kept only in memory; a failed fetch keeps the previous combined set, and with none yet is tried again each minute. A file that is empty or has a line that isn't a domain, such as an HTML page, fails the fetch, as does a combined set under half the size of the one in use. A domain covers its subdomains, case-insensitively, with a trailing dot ignored.

Run it as a user of its own, next to rollforward's: CDP is close to code execution in the container, whose user is the service's user (`--userns keep-id`). As a systemd user service of that user, with lingering on (`loginctl enable-linger USER`):

    # ~/.config/systemd/user/rollforward-browser.service
    [Service]
    WorkingDirectory=%h/rollforward-browser
    EnvironmentFile=%h/.config/rollforward-browser.env
    ExecStart=/usr/bin/node src/server.ts
    Restart=on-failure

    [Install]
    WantedBy=default.target

with `BROWSER_KEY=...` (or `BROWSER_KEYS="accounts:... support:..."`) in `~/.config/rollforward-browser.env`, then `systemctl --user enable --now rollforward-browser`. `ExecStart` names Node 26 where it is, such as `/opt/node-v26/bin/node` beside an older system node.

**Updates come by themselves.** `scripts/update.ts` moves the checkout to the newest GitHub Release once every check on its commit has passed. CI makes one from each tag whose tests pass, after pushing its image; a tag with a `Manual:` line in its message makes a prerelease, which the updater stops before, for a person to deploy by hand. If the release changed `browser/`, the updater pulls its image first, however long that takes, and switches code and image together; otherwise the running image stays, so a new Chromium comes only with a change to `browser/`. Its packages are fetched first too, into npm's cache, so a failure there, as without the network, changes nothing and the next tick tries again. It drains the service first: on SIGUSR2 the service opens no session, and once every open one has been collected, its request log with it, or 30 minutes have passed, `GET /drained` answers 200. Then it moves code and image and restarts the service; if the service doesn't answer, code and image go back, and that release isn't tried again, and if going back fails too, the service restarts as the checkout is. A checkout on no release tag, as after a person's fix by hand, stops updates until one is checked out again. It asks GitHub without a token, so every 15 minutes, as a timer of the same user:

    # ~/.config/systemd/user/rollforward-browser-update.service
    [Service]
    Type=oneshot
    WorkingDirectory=%h/rollforward-browser
    EnvironmentFile=%h/.config/rollforward-browser.env
    Environment=PATH=/opt/node-v26/bin:/usr/bin
    ExecStart=/opt/node-v26/bin/node scripts/update.ts
    TimeoutStartSec=3h

    # ~/.config/systemd/user/rollforward-browser-update.timer
    [Timer]
    OnBootSec=5min
    OnUnitActiveSec=15min

    [Install]
    WantedBy=timers.target

then `systemctl --user enable --now rollforward-browser-update.timer`; `journalctl --user -u rollforward-browser-update` shows what it did. A restart without the drain ends the browsers open at the time, and their logs with them.

On a host of its own, such as a VM next to rollforward's:

- **Listen on the private interface:** `BROWSER_HOST`, an IPv4 address of this host, such as `10.0.0.5`.
- **Let only the rollforward host in:** a firewall rule allowing its address to `BROWSER_PORT`, and nothing else.
- **Encrypt the link:** CDP and the live view carry signed-in sessions, and the key goes with every request. Either listen on a private link, WireGuard or Tailscale, and give rollforward its `http://` address there; or keep `BROWSER_HOST` at 127.0.0.1 behind a reverse proxy that ends TLS and passes websockets, such as Caddy, and give rollforward its `https://` address (with `NODE_EXTRA_CA_CERTS` on the rollforward host for a private CA).
- **The sites are reached from here:** browsers' requests leave from this host, so it needs the routes to the sites (the ERP, the portals), or to their `via` proxy, and, for an internal CA, `NODE_EXTRA_CA_CERTS`; the rollforward host doesn't.
- **Sizing:** a browser container is capped at 2 GB, about 0.2 GB idle and more on heavy sites.

Tests: `npm test` (needs the image).

## API

Every request carries `Authorization: Bearer <client-key>`. Sessions belong to the client that opened them; another client's session is a 404 on every session route and websocket, even after its ttl. `/capabilities`, `/blocked` and `/drained` are shared, available to every client. Errors are `{error}` with a status: 400 (a site, hosts, or `auditV2` config the service can't use), 401, 404 (no such session, route or file), 410 (the session was sealed or its ttl ran out), 503 (the blocklists aren't loaded yet, memory ceiling reached, or a new session while the service drains for an update), 500.

`GET /capabilities` → 200 `{version: "0.4.1", auditV2: 2, seal: true, activity: true, ceiling: true, sessionsV4: true, guardV1: true}`.

`POST /v4/sessions` (v0.4.0 ceiling-enabled session creation with strict hostname admission/matching) and `POST /sessions` (legacy v0.3.8-compatible route; preserves permissive hostname matching when `disallow`, `hardExcept`, and `httpsOnlyExternal` are omitted) `{site: {hosts, internalHosts?, start_url?, siteName?, headers?, public?, open?, except?, hardExcept?, disallow?, httpsOnlyExternal?, via?}, state?, ttl_s?, audit?, auditV2?}` → 201 `{id, cdp, view, shots?, seal?, logV2?, cdpLog?, activity?}` (`shots` is present when `audit: true`; `seal`, `logV2`, `cdpLog` and `activity` are present when `auditV2: {v: 2, projection?: "semantic", cdp?: boolean, hud?: boolean, intent?}` is enabled). After `ttl_s` (default 3600) the session seals on its own and remains drainable until `DELETE` or post-TTL GC (`BROWSER_POST_TTL_GC_MS`, default 25 minutes).

- `hosts`: names the browser may reach, exact (`erp.example`) or `*.example` for any name under it, not the domain itself, as ASCII (punycode for an IDN) without a trailing dot, or an IPv6 literal in brackets. Anything else gets a 403 page unless `open` is true. Send `hosts: []` for an open session with no explicitly allowed hosts.
- `open: true`: a person's sign-in may reach unlisted names at public addresses, over https only, without allowing each SSO or CDN host by hand. Every request, even to a listed host, is refused with a 403 if the host or a parent domain is on a blocklist (`blocked: "on a blocklist"`). Before the first successful blocklist load, opening such a session answers 503 `{error: "blocklists not loaded yet"}`. The client should set a short `ttl_s` for a sign-in; the default is unchanged.
- `hardExcept`: exact names or `*.example` patterns refused on **every** session (`open` or closed) with 403 (`blocked: "host not on the list"`), evaluated above `disallow` exceptions so `!` allow rules can never override hard exclusions.
- `disallow`: deployment ceiling rules (up to 2000 rules) enforced on **every** session (`open` or closed) with 403 (`blocked: "disallowed by policy"`). Supports ASCII exact hosts, `*.domain` wildcards (multi-label base), and `!` allow-exceptions (`!host`, `!*.domain`); longest-suffix specificity wins, and deny wins on a tie.
- `httpsOnlyExternal: true`: enforces `https:` on every non-internal, non-`via` host (cleartext exemption comes strictly from explicit `internalHosts` membership or a configured `via` route).
- `siteName`: canonical website slug (up to 256 chars, no control characters) stamped into v2 log `target.site`.
- `except`: legacy open-session exclusions (exact names or `*.example`, 403 `blocked: "host not on the list"` on `open: true` sessions).
- `via`: `{url, token, hosts}`. Requests to these exact names or `*.example` patterns (matching as `except` does) use the upstream proxy at `url` (`http://host:port` or `https://host:port`); other hosts stay direct. Each connection sends `CONNECT host:port` with `Proxy-Authorization: Bearer <token>`, then TLS for https/wss, or plain HTTP for http/ws, inside the tunnel. The target name is resolved on the far side, never here, so local internal-address rules do not apply to these hosts, including for a `public` site. `via` grants no host permission: `hosts`/`open`, `except`, blocklists and https rules still apply, including after `PUT /hosts`; every request is logged as before, websockets too. A proxy refusal, a connection failure or no answer to `CONNECT` within 30 seconds gives the request a 502 with the reason in the log's `error`. The token is held only in the session's memory, never sent to the browser, logged or returned by a route; `via` is fixed when the session opens. A client's VPN held elsewhere, offered as a proxy; this service knows nothing of VPNs.
- For direct connections, internal addresses (private, CGNAT, unique-local) are reachable only through a name listed exactly, as an intranet's are, and through none for a `public` site, a person's own rather than an admin's: a name that may not reach them and resolves only to them gets a 502. Direct connections never reach a loopback or link-local address, or Azure's WireServer. IP literals must be listed exactly, and are held to the same rules, an address a listed one may not reach getting a 403 (`blocked: "internal address"`).
- Each direct connection goes to one address, IPv4 where the host has one, with no racing of IPv4 against IPv6: a machine with no IPv6 route needs nothing set, where Node's own happy eyeballs would fail requests whenever IPv4 answered slowly.
- `state`: a Playwright storageState (`{cookies, origins: [{origin, localStorage}]}`), loaded before the call returns. It lives only in the service's memory and the container's tmpfs.
- `start_url`: the first tab goes there before the call returns (until the response arrives, not the load).
- `headers`: `{name: value}`, added by the proxy to every request to `start_url`'s origin and no other, such as a token a site's sign-in needs that its pages never send. The browser never holds them, so nothing on its CDP can read them, and the log doesn't record headers.

`PUT /sessions/:id/hosts` `{hosts}` → 200 `{hosts}`: the session's hosts from then on, as a person allows another a page of it was refused. `POST /sessions/:id/reload` loads the newest tab again.

A `public` or `open` site's requests go over https only; any other gets a 403 (`blocked: "https only"`). IP literals are never allowed just by `open`: they must be in `hosts` exactly.

`GET /blocked?host=a.example&host=b.example` → 200 `{"a.example": true, "b.example": false}`: whether each host or a parent domain is on a blocklist, an IDN by its punycode, as the proxy sees it. Before the first successful load it answers 503 `{error: "blocklists not loaded yet"}`; ordinary sessions are unaffected.

`GET /sessions` → `[{id, expires, closed}]`: only this client's sessions, including those past their ttl until collected. A client may collect these at startup without disturbing another's.

`GET /sessions/:id/cdp` — websocket: CDP of the whole browser, for `chromium.connectOverCDP(url, {headers})`. Use `browser.contexts()[0]` (the saved login is there).

`GET /sessions/:id/view` — the live view page: the browser's tabs, screencast, an address bar. It watches until the person presses Take control, or from the start with `?drive`; then their mouse and keyboard go to the page. With `?watch` it only watches, with no control to take. While watching (unless manually pinned to an older tab), it auto-follows newly opened tabs and falls back to the newest remaining tab on close. The page connects to the websockets `view/watch` and `view/drive` relative to its own URL, so a proxy in front must pass those through, adding the key. `view/drive` is CDP like `cdp`, and what counts as a person driving. `view/watch` passes only what watching asks, the tabs and a screencast of one: `Target.setDiscoverTargets`, `Target.attachToTarget`, `Target.detachFromTarget`, `Page.startScreencast`, `Page.stopScreencast` and `Page.screencastFrameAck`, each sent on as its JSON parsed and written again, uncompressed. Anything else, such as input or a script, ends the socket, so a watcher, such as someone watching a run's browser, can't drive it.

`GET /sessions/:id/log` → `[{t, method, url, status, dest?, from?, blocked?, error?, live?}]`, every request the browser made, in order (legacy v0.2.2 field allowlist, filtering out `_summary` and `http_end` records). On `auditV2` sessions, `GET /sessions/:id/log?after=N&limit=500` (or `?v=2`) returns the paginated v2 envelope `{oldestCursor, nextCursor, hasMore, dropped, entries}` (capped at 4 MiB per page) with immutable cursor `n`, generic `actions[]`, double-scrubbed `bodyPreview` (<=2 KiB/entry, 256 KiB/session cap), completeness flags, late-outcome `http_end` records, and final `_summary`. Works after `seal` and TTL too.

`GET /sessions/:id/cdp-log?after=N&limit=500` → `{oldestCursor, nextCursor, hasMore, dropped, entries}` (capped at 4 MiB per page; returns an empty zero-cursor envelope on `auditV2` sessions with `cdp: false`, and 404 on legacy non-`auditV2` sessions): passively observed external client→Chromium CDP commands (internal Playwright connection excluded via per-session nonce), coalesced before cursor emission and finalized with `_tap.summary` on `seal`. Works after `seal` and TTL too.

`GET /sessions/:id/view/activity?after=N` → `{live, oldestCursor, nextCursor, dropped, writeCount, blockedCount, events}` (`Cache-Control: no-store`, 404 when `auditV2.hud` is disabled): 100-entry ring buffer for the collapsible Live View HUD ticker (zero bodies, query strings, or CDP expressions; live-control periods suppressed at insertion with `live_start`/`live_end` markers).

`GET /sessions/:id/screenshot` → PNG of the newest tab.

`GET /sessions/:id/shots?after=SEQ` → for legacy `audit: true` (non-`auditV2`) sessions, returns a plain JSON array `[{seq, at, url, jpeg}]` (up to 20 per call from an in-memory 60-shot ring buffer). On `auditV2` sessions (or with `?v=2`), returns `{oldestSeq, nextSeq, hasMore, dropped, items}` (capped at 8 MiB post-base64 per page, with `trigger`, `httpCursor`, and `cdpCursor` metadata). Works after `seal` and TTL too.

`POST /sessions/:id/seal` → idempotent `{sealed: true, state, logCursor, cdpCursor, shotCursor, gaps: {droppedGets, droppedCdp, droppedShots, refusedFull}}`: stops new proxy traffic, closes Chromium after capturing `storageState`, finalizes in-flight HTTP entries and CDP coalescing slots, appends `_summary` and `_tap.summary`, and freezes cursors so logs and shots can be drained reliably before `DELETE /sessions/:id?sealed=1`.

`GET /sessions/:id/page` → `{url, password}`: the newest tab once loaded, its address and whether it shows a password field, as a sign-in page does; for a client keeping a login alive, which loads a page in it and finds the session over if it shows a sign-in.

`GET|PUT /sessions/:id/files/<path>` — read or write a file in the container by absolute path (`PUT` makes the directories), such as `/files/tmp/x`. Downloads land where the agent's Playwright tells Chromium: `await download.path()` gives that path in the container (`/tmp/playwright-artifacts-…/<guid>`), so fetch `GET /sessions/:id/files/tmp/playwright-artifacts-…/<guid>`; `download.saveAs()` can't work, as the file isn't where the agent's Playwright runs.

`DELETE /sessions/:id` → `{state, log}`: seals if needed, returns the refreshed login (null if the browser was gone) and the legacy allowlisted request log, and reclaims session memory and container. With `?sealed=1`, returns `{deleted: true}` after reclaiming a drained sealed session. A second `DELETE` is a 404.

`GET /drained` → 200 once the service, sent SIGUSR2, has had every session collected or drained for 30 minutes; 503 before, with `{open}`, the total sessions not yet collected across all clients.

## Guarded website sessions

Only use `POST /v5/sessions` for a protected run. Do not retry on an older route. Send the v4 body with nonempty `site.hosts`, the website's catalog ID in `site.siteName`, `audit: true`, `auditV2: {v: 2}` and **top-level** `guard: {v: 1, mode: "enforce" | "observe"}`. Not for open sign-in or probes. Legacy routes refuse a guard. The response echoes `guard` and includes the usual session paths. The proxy is protected from construction, but the first navigation is deferred. Register the session, start polling, then `POST /sessions/:id/guard/start` with `{}` once. Wait for `{started: true}` before using CDP or live view. Failed initial navigation (including HTTP 4xx/5xx) seals the session. Guarded host updates may remove but not add patterns, and invalidate outstanding holds.

- `GET /sessions/:id/guard` waits up to 10 seconds for `{requests: [{id, remainingMs, request}]}`. Keep one poll outstanding. Each poll delivers up to eight requests once; answer in parallel, not by waiting for the whole batch. Each request is the v1 sanitized projection and sequence from the v2 audit extractor, including method overrides, templated URL, completeness and optional scrubbed preview (2 KiB per request, 256 KiB/session). No response or screenshot. Query values, secrets and other facts may be unavailable; never infer permission from missing evidence.
- `POST /sessions/:id/guard` with `{id, action: "allow" | "deny"}` → `{accepted: boolean}`. An answer applies only to this session and this single pending ID, never to another request with a similar projection. Stale/unknown answers are not accepted. Acceptance isn't proof of delivery upstream.
- V5 only offers exact, non-authentication targets. Credential routes, query-bearing URLs (the audit template hides the values), encoded or ambiguous paths and targets the sanitizer changes are withheld from offers, HTTP and CDP URL details, and shot capture. Enforce refuses these requests locally. This can stop sites that require query-based navigation; do not downgrade such a session.
- **Enforce:** even GETs and redirects require a decision. No upstream request until the entire body has been captured and allowed. The browser enforces 2,000 ms on its monotonic clock from the HTTP parser's request callback (including Expect checks) through body capture, queueing, receipt of the answer and handoff to Node's upstream request API. This is a decision deadline: it excludes receiving the initial headers and subsequent DNS, tunnel setup, transmission and response time. Already released traffic may still take effect after handoff. Every enforced request reserves audit room, including GET. Site policy, upstream capacity and expiry are rechecked at dispatch. Nonempty bodies require an explicit JSON or form content type, UTF-8, identity encoding and a scrubbed preview matching the typed source. Supported forms have simple unique names and unambiguous values; JSON objects/arrays require safe, round-tripping numeric literals. Use strings for exact identifiers or fixed-scale values. Redacted fields, embedded links, complex strings, missing media types, XML and free text are unsupported. Unsupported messages (including streaming uploads, over 64 KiB, opaque or truncated evidence, WebSocket upgrades), over-capacity holds (64 per session), cancellations and missing or late decisions fail closed. Hard host, transport and audit limits always apply.
- **Observe:** traffic streams normally. The proxy offers the request at upload completion, not after receiving a response. No business verdict can block or release network traffic. Unverifiable evidence is withheld from offers and body previews in both modes. Unsupported or late observations may be missing.
- Guarded session responses use `Cache-Control: no-store` and fixed public errors. Use `log?after=0` or `log?v=2` for full audit entries; plain `log` and DELETE return only the legacy HTTP fields.
- V2 HTTP rows include `guard: {mode, id?, result, ms}` (result: `allow`, `deny`, `timeout`, `cancelled`, `unsupported`, `observe` or `manual`). Check `dispatch` and status separately; an uncertain outcome requires reconciliation, not automatic resubmission.

If an incomplete guarded HTTP row precedes response headers, its dispatch is initially unknown. Match the later `http_end.ref` to the original `n`: `dispatch: "dispatched"` means the proxy received upstream headers, not that the business operation succeeded. A local error without those headers leaves delivery unknown.

### Full manual control

A host that already displays the takeover warning can embed the guarded page with `?drive&sid=ID&manual=1`. It still starts as a watcher. Only the same-origin parent can relay that specific click, once the frame loads, with `postMessage({type:'rf-manual-control', sid:ID}, location.origin)`. The frame binds its socket and activity requests to `sid` and adds `manual=1` on the drive socket. Neither a URL alone nor a message to a watch-only frame opts in. The host must recheck the signed-in person and session on upgrade.

Only the authorized owner should be offered `view/drive`. The caller authenticates that person and must stop agent input and bind the handoff to the exact session. The guarded view requires an explicit click even with `?drive`. A new drive attempt fences the agent's CDP connections, including pending opens, and cancels holds. While a file transfer or other page operation is in progress the service instead returns 409. Only a successful upgrade enters manual mode.

**Manual actions and page background activity on that same page skip business decisions.** This includes delayed work from scripts already running. Site restrictions still apply. No second driver, agent CDP, file operations, reload or other agent control is admitted. Watch-only connections still work. Manual traffic is excluded from guard offers and screenshots; the audit retains status and command kinds, not manual URLs, input or script fingerprints. After manual control, the service skips login capture and returns `state: null` on both seal and DELETE, even when sealing during the handoff. Do not overwrite the previous login. Disconnecting ends the session, including on an abrupt disconnect. For a silent partition the service sends WebSocket pings, requiring a matching pong within a rolling five-second lease. The relay must pass control frames end-to-end (not answer pings itself) and keep checking the owner's access. Traffic is refused at lease or session expiry even if a close timer runs late. Drain and reconcile the session before opening a fresh protected browser. There is no return to agent control in this one.

## Notes for clients

- Playwright's `page.request` / `context.request` run in the agent's own process, not in the browser: they would leave from the agent's sandbox, not through this proxy. To use the page's cookies, fetch inside the page: `page.evaluate(u => fetch(u).then(r => r.text()), url)`.
- Without an enforcing guard the proxy keeps to the site's host policy, not to reads: whatever the session's login may do on its site, the browser may do. Every request is in `log`, with `live` when a person drove it.
- Pages see a browser without passkeys: no `PublicKeyCredential`, and `navigator.credentials.get` or `create` with `publicKey` fails at once with `NotAllowedError`, as when a person cancels. A passkey needs a window of the browser's own, for Windows Hello, a security key or a phone, which a headless browser never shows, so a page asking for one, such as Microsoft's sign-in for an account that has one, would wait for good; this way it signs in another way, such as a password or an authenticator app.

## License

MIT, see [LICENSE](LICENSE).
