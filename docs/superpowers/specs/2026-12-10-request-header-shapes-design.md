# Request header shapes: per-scenario header sets and order

Status: approved in conversation on 2026-12-10. Reference model:
[netweir `chrome-156-macos.toml`](https://github.com/netweir/netweir/blob/6e0a402cb2da56283905b5875b88a04d0e158b09/profiles/chrome-156-macos.toml).

## Intent and why

hellojs sends one profile header set for every request. The Chrome 147 profile was
recently reduced to the script-request (fetch/XHR) set: `accept: */*`,
`sec-fetch-mode: cors`, `sec-fetch-dest: empty`. A real browser orders its headers
differently for a typed navigation, a link, a form submission, a script request, an
image, and after a redirect. One order is therefore a fingerprint tell in every
scenario except a script request, and caller overrides make it worse: overriding
`sec-fetch-dest: document` changes the value but keeps the fetch position, so the
result matches no real request.

We want the reference model: a profile carries a captured header shape per request
kind, plus the order used after a redirect.

## Goals

- A profile can carry a header shape (ordered names and values) per request kind:
  `navigate`, `link`, `form`, `fetch`, `image`, `afterFormRedirect`.
- The kind is chosen explicitly by the caller, or inferred from the caller's
  `Sec-Fetch-Dest` / `Sec-Fetch-Mode` and method/body; with no signal the default
  is `fetch`, so existing callers see no change.
- Redirect transitions are automatic: after a followed redirect a navigation uses
  the profile's redirect order; the GET after a form submission uses the
  `afterFormRedirect` shape.
- Per-request headers (`Cookie`, `Content-Length`, `Content-Type`, `Origin`,
  `Referer`, `Authorization`, `Sec-Fetch-User`) keep a position in the shape and are
  filled per request, as in the reference.
- HTTP/1.1 emits the profile's real capitalization; HTTP/2 and HTTP/3 lowercase
  names and drop connection-specific headers as before.
- `chrome147-mac` ships all six shapes.

## Non-goals

- Deriving `Origin` or `Referer` from the URL (a netweir-style `referer=` option).
  Callers keep supplying those values; shapes only fix their position and provide
  defaults where a static value is right. `Sec-Fetch-Site` is derived only from a
  caller-supplied `Origin` (see below), never from `Referer`.
- Moving `priority` to an HTTP/2-only list. It stays in the shape's headers, so
  HTTP/1.1 keeps sending it as today. Known gap, separate change.
- Adding `Connection: keep-alive` to HTTP/1.1.
- Chrome 156 profile, a live capture tool, or re-capturing form/fetch/image.
- Safari-specific shapes (`formResent`, `fetchWithoutBody`).
- Teaching `fromPeet()` about shapes. A profile with only `headers` keeps working
  exactly as today.

## Anti-goals

A change that looks right but:

- changes the wire bytes of a bare `request(url)` (no `kind`, no `Sec-Fetch-*`
  overrides), or
- presents shapes ported from netweir's Chrome 156 capture as locally captured
  Chrome 147 values, or
- silently reorders caller-only headers that the profile does not name.

## Constraints

- `buildH2Headers`, `buildH1Headers` and `mergeProfileHeaders` are exported and
  used directly by tests and benchmarks; new inputs must be optional.
- `Profile` is a public shape (`profiles.register()`, inline profiles). Existing
  profiles with only `headers` must keep working.
- HTTP/2 must not emit `connection`, `keep-alive`, `transfer-encoding`, `upgrade`
  or `proxy-connection` (RFC 7540 §8.1.2.2). `buildH2Headers` already enforces it.
- Pseudo-header order (`http2.pseudoHeaderOrder`) and HTTP/3 pseudo-headers are
  untouched.
- The only local capture is `test/fixtures/chrome147-peet.json`, a cross-site
  navigation. Only the navigate shape can be checked against it.

## Approaches considered

1. **Explicit `kind` only.** `request(url, { kind: 'navigate' })` with default
   `fetch`. Predictable, but every caller must know the scenario, including
   callers who already describe it with `Sec-Fetch-*`.
2. **Inference only.** Derive the kind from `Sec-Fetch-Dest` / `Sec-Fetch-Mode`.
   No new API, but ambiguous (`dest: empty` covers fetch and XHR) and has no
   escape hatch for `link` or for profiles whose shapes differ in ways headers
   cannot express.
3. **Hybrid (chosen).** Explicit `kind` wins; otherwise infer from `Sec-Fetch-*`;
   otherwise `fetch`. Zero change for existing callers, one knob for the cases
   inference cannot see.

Approach 1 was rejected for the extra caller burden; approach 2 for the missing
escape hatch and silent inference in partial-header cases.

## Design

### Public API

```ts
kind?: 'navigate' | 'link' | 'form' | 'fetch' | 'image'
```

- New hellojs-specific field on `RequestOptions` / `FetchInit`, documented as such
  (it is not a fetch field). It survives `request.defaults()` merging.
- An unknown value rejects with `EBADOPTS` before any socket opens.
- `link` is never inferred when the caller passes `kind` explicitly; inference
  maps `document` + `navigate` to `link` when a `Referer` header is present and to
  `navigate` otherwise.

### Profile model (`lib/profiles/types.ts`)

```ts
export type RequestKind = 'navigate' | 'link' | 'form' | 'fetch' | 'image'

export interface HeaderShape {
	/** Ordered. HTTP/1.1 capitalization is preserved; H2/H3 lowercase. '' holds a position. */
	headers: Record<string, string>
}

export interface Profile {
	// ...existing fields
	/** Single-set profiles keep working; used when the kind has no shape. */
	headers?: Record<string, string>
	shapes?: Partial<Record<RequestKind | 'afterFormRedirect', HeaderShape>>
	/** Name order for navigate/link after a followed redirect. Unknown names are ignored. */
	redirectHeaderOrder?: string[]
}
```

Rules:

- `shapes` is optional. Selection falls back to `headers`, then to no injection.
- Empty string values are position markers. They are emitted only when a value for
  that name exists in the per-request headers (caller, cookie jar, body prep, or
  `Alt-Used`). This is how `Cookie`, `Content-Length`, `Content-Type`, `Origin`,
  `Referer`, `Authorization` and `Sec-Fetch-User` keep their captured position.
  `Sec-Fetch-User` is always a marker: browsers send `?1` only for a user-activated
  navigation, so the caller supplies it when the action is user-initiated.
  Placeholder dropping applies only to profiles that define `shapes`; a legacy
  headers-only profile emits its values verbatim, empty ones included.
- Names a shape does not mention append after the shape in caller order (existing
  behaviour). `Host` and `Connection` are builder-managed; shape entries with those
  names are ignored.
- `fixedHeaders` is unchanged and is checked against the selected shape's value.
- `priority` stays a normal shape header (HTTP/2 and HTTP/3 send it; HTTP/1.1 also
  sends it today, unchanged).

### Kind selection

Pure helper, unit-testable, in `lib/headers.ts`:

```ts
resolveRequestKind({ explicitKind, method, hasBody, headers }): RequestKind
```

Order of precedence:

1. `explicitKind` when given.
2. Inference from the **caller-supplied** headers (case-insensitive), never from
   the profile's own defaults:

    | signal                                                            | body | kind                                            |
    | ----------------------------------------------------------------- | ---- | ----------------------------------------------- |
    | `sec-fetch-dest: document`, `iframe`, `frame`                     | no   | `link` if caller set `referer`, else `navigate` |
    | `sec-fetch-dest: document`, `iframe`, `frame`                     | yes  | `form`                                          |
    | `sec-fetch-dest: image`                                           | —    | `image`                                         |
    | `sec-fetch-dest: empty`, `script`, `style`, `font`, anything else | —    | `fetch`                                         |
    | only `sec-fetch-mode: navigate`                                   | no   | `link` if `referer`, else `navigate`            |
    | only `sec-fetch-mode: navigate`                                   | yes  | `form`                                          |
    | no signal                                                         | —    | `fetch`                                         |

"Has a body" means `opts.body != null` **or** the method is one a navigation
cannot send without a body (`POST`, `PUT`, `PATCH`, `DELETE`). A bodyless POST with
`sec-fetch-dest: document` is still a form submission and must get the form shape's
`Cache-Control`, `Content-Length` and `Content-Type` positions. Header values are
compared lowercase; arrays use the first value.

### `Sec-Fetch-Site` derivation

When the merged headers have `Sec-Fetch-Mode: cors`, the profile's
`Sec-Fetch-Site` value is recomputed from the caller's `Origin` and the current
request URL:

1. A caller-supplied `Sec-Fetch-Site` always wins; no derivation runs.
2. No/empty `Origin` → `same-origin` (the request is same-origin by construction).
3. `Origin: null` (opaque) → `cross-site`.
4. Same scheme, host and effective port → `same-origin`.
5. Same scheme and same base domain → `same-site`.
6. Otherwise → `cross-site`.

The base domain is the registrable-domain approximation: drop the subdomain labels
and keep the last two (`api.example.com` → `example.com`), except for IP literals
and single-label hosts. This is not a Public Suffix List: multi-part public
suffixes (`example.co.uk`, `foo.com.tr`) are treated as their last two labels.
The derivation re-runs for every redirect hop against that hop's URL.

### Shape selection

```ts
selectShape(profile, { kind, redirected, afterForm })
```

1. `afterForm === true` and `shapes.afterFormRedirect` exists → that shape.
2. `(kind === 'navigate' || kind === 'link')` and `redirected` and
   `profile.redirectHeaderOrder?.length` → the kind's shape, entries reordered by
   `redirectHeaderOrder` (listed names in that order, remaining shape entries in
   their original order).
3. The kind's shape.
4. `profile.headers`.
5. No injection.

### Redirect transitions (`lib/client.ts`)

The effective kind is stored on the normalized options as `_kind` so redirects do
not depend on re-inference. `handleResponse()` sets:

- navigate/link + redirect: `_redirected` already set → redirect order applies.
- form + 301/302/303 (downgraded to GET): next hop `_kind = 'navigate'`,
  `_afterForm = true` → `afterFormRedirect` shape.
- `_afterForm` is sticky for the rest of the chain: a later hop of that navigation
  keeps the `afterFormRedirect` shape even if it redirects again or crosses an
  origin. It is cleared only when the request resolves. The shape already encodes
  the post-redirect order, so `redirectHeaderOrder` never needs to apply to it.
- form + 307/308: `_kind` stays `form` (Chrome uses the form shape again).
- fetch/image + redirect: shape unchanged (`_redirected` does not affect them).
- If the caller forced `kind` explicitly, the downgrade updates `kind` too, so a
  forced `form` does not survive as a bodyless GET.

### HTTP/1.1 capitalization

Shape entries keep the reference's real mixed casing (`User-Agent`,
`Sec-Fetch-Site`, `Upgrade-Insecure-Requests` capitalized; `sec-ch-ua*` lowercase).
`buildH1Headers` emits keys as stored; `buildH2Headers` and `lib/h3/h3.ts` already
lowercase. This changes current HTTP/1.1 output from lowercase names to Chrome's
casing.

### `chrome147-mac` shapes

Values use the existing Chrome 147 constants (UA, `sec-ch-ua`, `accept-language`,
`accept-encoding`). `''` is a position marker. `priority` stays last.

**navigate** (same order as the fixture; the fixture itself is a link, so its
`Referer` slot is filled):

| name                        | value                                                                                                                                     |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `Authorization`             | `''`                                                                                                                                      |
| `sec-ch-ua`                 | Chrome 147                                                                                                                                |
| `sec-ch-ua-mobile`          | `?0`                                                                                                                                      |
| `sec-ch-ua-platform`        | `"macOS"`                                                                                                                                 |
| `Upgrade-Insecure-Requests` | `1`                                                                                                                                       |
| `User-Agent`                | Chrome 147                                                                                                                                |
| `Accept`                    | `text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7` |
| `Sec-Fetch-Site`            | `none`                                                                                                                                    |
| `Sec-Fetch-Mode`            | `navigate`                                                                                                                                |
| `Sec-Fetch-User`            | `''`                                                                                                                                      |
| `Sec-Fetch-Dest`            | `document`                                                                                                                                |
| `Referer`                   | `''`                                                                                                                                      |
| `Accept-Encoding`           | `gzip, deflate, br, zstd`                                                                                                                 |
| `Accept-Language`           | `en-US,en;q=0.9,es;q=0.8`                                                                                                                 |
| `Cookie`                    | `''`                                                                                                                                      |
| `priority`                  | `u=0, i`                                                                                                                                  |

**link**: identical to navigate except that `Sec-Fetch-Site: same-origin` is the
default.

**form** (`document` navigation that sends a body):

| name                                  | value             |
| ------------------------------------- | ----------------- |
| `Content-Length`                      | `''`              |
| `Cache-Control`                       | `max-age=0`       |
| `Authorization`                       | `''`              |
| `sec-ch-ua` / `-mobile` / `-platform` | Chrome 147        |
| `Upgrade-Insecure-Requests`           | `1`               |
| `Content-Type`                        | `''`              |
| `User-Agent`                          | Chrome 147        |
| `Origin`                              | `''`              |
| `Accept`                              | navigation Accept |
| `Sec-Fetch-Site`                      | `same-origin`     |
| `Sec-Fetch-Mode`                      | `navigate`        |
| `Sec-Fetch-User`                      | `''`              |
| `Sec-Fetch-Dest`                      | `document`        |
| `Referer`                             | `''`              |
| `Accept-Encoding` / `Accept-Language` | profile           |
| `Cookie`                              | `''`              |
| `priority`                            | `u=0, i`          |

**fetch**:

| name                                  | value         |
| ------------------------------------- | ------------- |
| `Content-Length`                      | `''`          |
| `Authorization`                       | `''`          |
| `sec-ch-ua-platform`                  | `"macOS"`     |
| `User-Agent`                          | Chrome 147    |
| `sec-ch-ua`                           | Chrome 147    |
| `Content-Type`                        | `''`          |
| `sec-ch-ua-mobile`                    | `?0`          |
| `Accept`                              | `*/*`         |
| `Origin`                              | `''`          |
| `Sec-Fetch-Site`                      | `same-origin` |
| `Sec-Fetch-Mode`                      | `cors`        |
| `Sec-Fetch-Dest`                      | `empty`       |
| `Referer`                             | `''`          |
| `Accept-Encoding` / `Accept-Language` | profile       |
| `Cookie`                              | `''`          |
| `priority`                            | `u=1, i`      |

**image**:

| name                                  | value                                                              |
| ------------------------------------- | ------------------------------------------------------------------ |
| `Authorization`                       | `''`                                                               |
| `sec-ch-ua-platform`                  | `"macOS"`                                                          |
| `User-Agent`                          | Chrome 147                                                         |
| `sec-ch-ua`                           | Chrome 147                                                         |
| `sec-ch-ua-mobile`                    | `?0`                                                               |
| `Accept`                              | `image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8` |
| `Sec-Fetch-Site`                      | `same-origin`                                                      |
| `Sec-Fetch-Mode`                      | `no-cors`                                                          |
| `Sec-Fetch-Dest`                      | `image`                                                            |
| `Referer`                             | `''`                                                               |
| `Accept-Encoding` / `Accept-Language` | profile                                                            |
| `Cookie`                              | `''`                                                               |
| `priority`                            | `u=2, i`                                                           |

**afterFormRedirect**:

| name                                  | value             |
| ------------------------------------- | ----------------- |
| `Cache-Control`                       | `max-age=0`       |
| `Authorization`                       | `''`              |
| `Upgrade-Insecure-Requests`           | `1`               |
| `User-Agent`                          | Chrome 147        |
| `Accept`                              | navigation Accept |
| `Sec-Fetch-Site`                      | `same-origin`     |
| `Sec-Fetch-Mode`                      | `navigate`        |
| `Sec-Fetch-User`                      | `''`              |
| `Sec-Fetch-Dest`                      | `document`        |
| `sec-ch-ua` / `-mobile` / `-platform` | Chrome 147        |
| `Referer`                             | `''`              |
| `Accept-Encoding` / `Accept-Language` | profile           |
| `Cookie`                              | `''`              |
| `priority`                            | `u=0, i`          |

**redirect order** for navigate/link:

```
Authorization, Upgrade-Insecure-Requests, User-Agent, Accept, Sec-Fetch-Site,
Sec-Fetch-Mode, Sec-Fetch-User, Sec-Fetch-Dest, sec-ch-ua, sec-ch-ua-mobile,
sec-ch-ua-platform, Referer, Accept-Encoding, Accept-Language, Cookie
```

`chrome147-mac.headers` becomes a reference to the fetch shape's headers, so a
profile-only caller (and `mergeProfileHeaders` fallback) sees today's set.

### Provenance

- `link` is verified against `test/fixtures/chrome147-peet.json`: the capture is a
  cross-site navigation that carries a `Referer`, so the test builds `kind: 'link'`
  and overrides `Sec-Fetch-Site: cross-site`. `navigate` has the same order with the
  `Referer` slot empty.
- `navigate`, `form`, `fetch`, `image`, `afterFormRedirect` and
  `redirectHeaderOrder` are ported from netweir's Chrome 156 capture, with values
  adapted to Chrome 147 constants. A comment above each marks this; tests assert the
  pinned order and values, not a live capture.
- `firefox147` keeps its single `headers` set; no firewall-friendly claims are made
  for the kinds it has no capture of.

### Files

- `lib/profiles/types.ts` — `RequestKind`, `HeaderShape`, `shapes`, `redirectHeaderOrder`.
- `lib/headers.ts` — `resolveRequestKind`, `selectShape`, reorder helper, placeholder
  emission, optional inputs on the three builders, mixed-case preservation.
- `lib/client.ts` — `RequestOptions.kind`, runtime validation, `RequestContext`
  fields, `_kind` / `_afterForm`, redirect transitions, H3 call site.
- `lib/profiles/chrome147-mac.ts` — shapes and redirect order.
- `index.d.ts` — `kind` on the init type; profile docs.
- `README.md` — headers/profiles section and inference table.
- Tests: kind inference table (including a bodyless POST), shape order per kind
  (`link` vs fixture, `navigate` order), placeholder position and skipping,
  override-in-place, fixed-header rejection across shapes, redirect order and
  multi-hop after-form transitions, H1 capitalization, back-compat for a profile
  with only `headers`.

## Calls made after the builder check

- The fixture is a `link`, not a typed navigation; `navigate` still carries a
  `Referer` position so a caller-supplied referer cannot fall past `priority`.
- `_afterForm` is sticky for the rest of the redirect chain, not consumed by the
  first hop, matching netweir's `Outgoing::after_form` and Chrome keeping the
  form's `Cache-Control` across hops.
- A body-carrying method counts as "has a body" for inference, so a bodyless POST
  navigation gets the form shape.

## What is left to the builder

Test file organization and names; the exact wording of README tables; whether to
share helper constants between the Chrome 147 profile and its tests. Everything
that changes behaviour is decided above.
