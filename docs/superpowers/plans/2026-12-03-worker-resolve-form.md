# Worker `/resolve` form — implementation plan

## Goal

Add a working form to the existing Worker example: the user types a target URL and an IP, submits,
and a new route sets up `request.setResolve([host:ip])`, sends the request through hellojs, and
shows status, dialled address and SNI/authority.

Approved design (from brainstorming): extend `examples/worker.ts`, not a separate Node server.
Each submission gets its **own named Durable Object** because `setResolve` is isolate-global; a
shared DO would leak the pin into concurrent `/proxy` / `/bench` traffic. The pin is removed in a
`finally` block. The target URL still goes through `resolveProxyTarget()` / `ALLOWED_HOSTS`, and
the IP is restricted to a public literal.

## Files

| File                             | Change                                        |
| -------------------------------- | --------------------------------------------- |
| `examples/proxy-policy.ts`       | Add pure `resolvePinAddress()` validator      |
| `test/unit/proxy-policy.test.ts` | Tests for the validator (write first)         |
| `examples/connection-do.ts`      | Add `/__resolve` internal handler             |
| `examples/worker.ts`             | Add form markup, browser JS, `/resolve` route |
| `README.md`                      | Document the route and the per-submission DO  |

No library code changes, no new npm script, no new wrangler binding.

## Task 1 — pure IP-pin validator (TDD)

In `examples/proxy-policy.ts`:

```ts
export type PinAddressResult = { ok: true; address: string } | { ok: false; status: number; message: string }
export function resolvePinAddress(raw: string | null): PinAddressResult
```

- Trim the input; accept IPv4 and IPv6 literals with or without surrounding `[...]`, using
  `node:net`'s `isIP()` (already available under `nodejs_compat` and in vitest).
- Normalise to the unbracketed literal, which is exactly what `setResolve()` accepts.
- Reject private/loopback/unspecified addresses by reusing `isPrivateHost()` on the literal;
  also reject `::` and IPv4-mapped forms such as `::ffff:127.0.0.1` (strip the `::ffff:` prefix
  before the private check).
- Return `400` for a missing/!non-literal value, `403` for a private address, mirroring
  `resolveProxyTarget`'s status codes.

Add cases to `test/unit/proxy-policy.test.ts` for: public IPv4 accepted, public IPv6 accepted with
and without brackets, missing/blank/non-IP rejected with 400, `127.0.0.1`, `10.0.0.5`,
`192.168.1.1`, `::1`, `::`, `fc00::1`, `::ffff:127.0.0.1` rejected with 403.

Run: `npx vitest run test/unit/proxy-policy.test.ts` (red before implementation, green after).

## Task 2 — Durable Object handler

In `examples/connection-do.ts`:

- Add `const RESOLVE_PATH = '/__resolve'` next to the other path constants.
- Add a `ResolveProbe` report type: `url`, `host`, `address`, `sni`, `authority`, `status`, `ms`,
  `bodyPreview` (first 200 chars of the response body).
- Route `RESOLVE_PATH` in `HelloConnectionDO.fetch()` before the fallback `this.proxy(req)`.
- Re-check both inputs in the DO (defence in depth): `resolveProxyTarget(params.get('url'),
this.env.ALLOWED_HOSTS)` and `resolvePinAddress(params.get('ip'))`.
- In `resolveProbe()`:
    - `const host = target.url.hostname` (brackets stripped for IPv6, though the allowlist normally
      uses DNS names).
    - `request.setResolve([`${host}:${address}`])`.
    - `try`: `await request(target.url.toString(), { keepalive: false })`, consume the body with
      `res.arrayBuffer()` (so the pin stays installed until the body is complete), then build the
      report.
    - `finally`: `request.setResolve(null)` on every path, success or failure.
    - Catch errors and return `Response.json({ error, code? }, { status: 400 })`; keep the
      `finally` cleanup outside the catch.

The DO is created per submission, so the global map has no other consumers to disturb.

## Task 3 — Worker form and route

In `examples/worker.ts`:

- Import `resolvePinAddress` from `./proxy-policy.ts` and the `ResolveProbe` type from
  `./connection-do.ts`.
- Add constants `RESOLVE_DO_NAME = 'resolve'`, `RESOLVE_DO_PATH = '/__resolve'`.
- Add `resolveRoute(query, env)`: validate `url` and `ip`, create
  `env.HELLO_POOL.getByName(`${RESOLVE_DO_NAME}-${crypto.randomUUID()}`)`, then forward
  `https://do/__resolve?url=…&ip=…` to that DO and return its response unchanged. Errors from
  the validators return their `status` + `message` as text, like the other routes.
- Add `/resolve` to `fetch()` before the 404 fallthrough.
- Add a third section to `RUN_TEST_PAGE` with two labelled inputs (`id="resolve-url"` default
  `https://example.com/`, `id="resolve-ip"` default `104.20.23.154`), a "Send pinned request"
  button, and a `<pre id="resolve-out">`. The click handler builds `?url=…&ip=…`, fetches
  `/resolve`, parses JSON and prints both the raw JSON and a one-line summary
  (`<status> · dial <address> · SNI/authority <host> · <ms>ms`). Never use `innerHTML` for the
  response.
- Update the header comment's route list with `/resolve?url=…&ip=…`.

`example.com` is already in `wrangler.jsonc`'s `ALLOWED_HOSTS`, so the default form values work
out of the box.

## Task 4 — README

Next to the keep-alive probes paragraph (~line 462), document:

```
**Origin IP pinning.** `GET /resolve?url=https%3A%2F%2Fexample.com%2F&ip=93.184.216.34`
validates the URL against ALLOWED_HOSTS, opens a **fresh named DO for that submission**, installs
`setResolve([host:ip])`, sends one request, and clears the pin in a `finally`. The JSON answer
reports status, dialled address and SNI/authority; the test page exposes it as a form.
```

Add one sentence to the Worker examples route list (~line 408–412) mentioning `/resolve`.

## Task 5 — verification

Run and confirm:

- `npx vitest run test/unit/proxy-policy.test.ts test/unit/resolve.test.ts`
- `npm run typecheck`
- `npm run test:types`
- `npm test`
- `git diff --check`
- `npx prettier --check examples/proxy-policy.ts examples/worker.ts examples/connection-do.ts
test/unit/proxy-policy.test.ts README.md docs/superpowers/plans/2026-12-03-worker-resolve-form.md`
- `npm run example` is a manual live-network tour; do not claim the form was exercised end-to-end
  unless the Worker was actually started and the route was called.

Commit on branch `worker` with a `feat(examples):` message once all checks pass.
