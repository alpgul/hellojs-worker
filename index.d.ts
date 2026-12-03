// TypeScript declarations for @unreleased/hellojs.
//
// Public surface: a fetch-shape `request(input, init)` function plus the lower-level
// `TLS` export.

/// <reference types="node" />

import { EventEmitter } from 'node:events'

import type { Duplex } from 'node:stream'

/** Methods registered with IANA (RFC 9110 §9, RFC 5789). */
export type RegisteredHttpMethod =
	'GET' | 'HEAD' | 'POST' | 'PUT' | 'DELETE' | 'CONNECT' | 'OPTIONS' | 'TRACE' | 'PATCH'

/**
 * The method may be given in either case; `request()` uppercases it before use. The type
 * is deliberately closed to the registered set; the runtime still accepts any HTTP token.
 */
export type HttpMethod = RegisteredHttpMethod | Lowercase<RegisteredHttpMethod>

/** Status codes registered with IANA. Unknown codes are accepted (servers invent them). */
export type RegisteredHttpStatusCode =
	| 100
	| 101
	| 102
	| 103
	| 200
	| 201
	| 202
	| 203
	| 204
	| 205
	| 206
	| 207
	| 208
	| 226
	| 300
	| 301
	| 302
	| 303
	| 304
	| 305
	| 307
	| 308
	| 400
	| 401
	| 402
	| 403
	| 404
	| 405
	| 406
	| 407
	| 408
	| 409
	| 410
	| 411
	| 412
	| 413
	| 414
	| 415
	| 416
	| 417
	| 418
	| 421
	| 422
	| 423
	| 424
	| 425
	| 426
	| 428
	| 429
	| 431
	| 451
	| 500
	| 501
	| 502
	| 503
	| 504
	| 505
	| 506
	| 507
	| 508
	| 509
	| 510
	| 511

export type HttpStatusCode = RegisteredHttpStatusCode | (number & {})

/**
 * Redirect handling, as the Fetch standard defines the mode. `'follow'` (default) follows
 * 3xx with a `Location` up to the fixed 20-hop Fetch limit; `'manual'` stops and returns the
 * 3xx response itself; `'error'` rejects the request when a redirect is seen.
 */
export type RedirectMode = 'follow' | 'manual' | 'error'

/** ALPN identifiers this client can negotiate. */
export type AlpnProtocol = 'h2' | 'http/1.1'

/** Request bodies are exactly fetch's `BodyInit` — serialize JSON/forms before calling. */
export type RequestBodyValue = BodyInit

/**
 * Header field names registered for HTTP requests (RFC 9110 + the IANA registry, plus the
 * `sec-*` set the fingerprint profiles send). Field names are case-insensitive; the library
 * lowercases them on the wire.
 */
export type KnownHttpRequestHeader =
	| 'accept'
	| 'accept-charset'
	| 'accept-encoding'
	| 'accept-language'
	| 'accept-ranges'
	| 'authorization'
	| 'cache-control'
	| 'connection'
	| 'content-encoding'
	| 'content-language'
	| 'content-length'
	| 'content-location'
	| 'content-range'
	| 'content-type'
	| 'cookie'
	| 'date'
	| 'expect'
	| 'forwarded'
	| 'from'
	| 'host'
	| 'if-match'
	| 'if-modified-since'
	| 'if-none-match'
	| 'if-range'
	| 'if-unmodified-since'
	| 'max-forwards'
	| 'pragma'
	| 'proxy-authorization'
	| 'range'
	| 'referer'
	| 'te'
	| 'trailer'
	| 'transfer-encoding'
	| 'upgrade'
	| 'upgrade-insecure-requests'
	| 'user-agent'
	| 'via'
	| 'warning'
	| 'x-forwarded-for'
	| 'x-forwarded-host'
	| 'sec-ch-ua'
	| 'sec-ch-ua-mobile'
	| 'sec-ch-ua-platform'
	| 'sec-fetch-dest'
	| 'sec-fetch-mode'
	| 'sec-fetch-site'
	| 'sec-fetch-user'
	| 'sec-websocket-accept'
	| 'sec-websocket-extensions'
	| 'sec-websocket-key'
	| 'sec-websocket-version'

/** Known names autocomplete; any other field name is allowed, since HTTP defines extensions. */
export type HttpRequestHeaders = { [name: string]: string | string[] } & Partial<
	Record<KnownHttpRequestHeader, string | string[]>
>

/** Profiles this build ships with. `default` aliases `chrome147-mac`; `register()` adds more. */
export type BuiltInProfileName = 'default' | 'chrome147-mac' | 'firefox147'
export type ProfileName = BuiltInProfileName | (string & {})

export interface CookieJar {
	getCookieString(requestUrlOrHost: string): string
	setCookie(setCookieHeader: string | string[], requestUrlOrHost: string): void
}

/** `request.jar()`'s own jar: the CookieJar seam plus the maintenance hooks it exposes. */
export interface Jar extends CookieJar {
	/** Narrow which hosts count as public suffixes; `null` restores the bundled list. */
	setPublicSuffixList(list: Set<string> | ((host: string) => boolean) | null): void
	/** Drop expired cookies — call periodically on a long-lived jar. */
	gc(): void
}

export interface RetryPolicy {
	limit?: number
	methods?: HttpMethod[]
	statusCodes?: HttpStatusCode[]
	baseDelayMs?: number
}

/** Per-request proxy configuration. Every CONNECT detail lives under `proxy`. */
export interface ProxyOptions {
	/**
	 * Proxy URL. `http://`/`ws://` sends CONNECT over plaintext TCP (default port 80),
	 * `https://`/`wss://` first opens a TLS session to the proxy and sends CONNECT inside
	 * it (default port 443), `socks5://`/`socks5h://` does the SOCKS5 handshake (default
	 * port 1080) and authenticates with the URL's username/password only. Credentials in
	 * the URL become `Proxy-Authorization: Basic` unless `authorization` is set; a failed
	 * CONNECT or an untrusted proxy certificate rejects with `EPROXY`. Required.
	 */
	url: string
	/**
	 * Full CONNECT `Proxy-Authorization` value (e.g. `Bearer <jwt>`). Overrides URL Basic
	 * auth: any value, including `''`, suppresses the URL-derived header, so `''` sends no
	 * `Proxy-Authorization` at all. Not supported with `socks5://`. Rejects CR, LF, control
	 * and non-ASCII characters with `EBADOPTS` before the proxy is dialled.
	 */
	authorization?: string | null
	/**
	 * Extra headers sent on the CONNECT request to the proxy. `proxy-authorization` fills
	 * the auth slot when `authorization` is unset, ahead of URL Basic auth. Names managed
	 * by the CONNECT builder (`host`, `connection`, `proxy-connection`, `te`, `trailer`,
	 * `transfer-encoding`, `upgrade`, `keep-alive`) and any value outside printable ASCII
	 * reject with `EBADOPTS`. Not supported with `socks5://`.
	 */
	headers?: Record<string, string> | null
	/**
	 * Keep the connection to an `http(s)`/`ws(s)` proxy alive so later requests can open
	 * another CONNECT tunnel over the same socket (default `true`; pass `false` for one-shot
	 * hops). Bounded by the process-wide pool config (`request.setPoolConfig()`). No-op for
	 * `socks5://` and h3.
	 */
	keepAlive?: boolean
}

/**
 * Options accepted as the second argument of `request(input, init)`. Deliberately not an
 * extension of `RequestInit`: inherited fields such as `cache`, `integrity`, `mode`,
 * `credentials` and `priority` are never consulted by the transports, so accepting them
 * would promise behavior that does not exist. The URL always comes from `input`.
 */
export interface RequestOptions {
	method?: HttpMethod
	/** `Headers`, tuple lists and plain records are normalized to a lowercase record internally. */
	headers?: HeadersInit | Record<string, string | string[]> | null
	body?: RequestBodyValue | null
	redirect?: RedirectMode
	signal?: AbortSignal | null
	jar?: CookieJar | null
	proxy?: ProxyOptions | null
	/** TLS-only: turn on cert chain validation (default `true`). */
	verifyTLS?: boolean
	/** Hellojs-specific: reuse a pooled h2 socket (default `true`); `false` forces a fresh connection. Unrelated to fetch's same-named flag. */
	keepalive?: boolean
	retry?: RetryPolicy
	/** Profile name, or an inline profile object shaped like lib/profiles/types.ts `Profile`. */
	profile?: ProfileName | Record<string, unknown>
}

/** Fetch-style init accepted as the second argument. */
export type FetchInit = RequestOptions

/** One slot of the process-wide proxy pool, as reported by `request.getProxyList()`. */
export interface ProxyPoolEntry {
	/** Normalised proxy URL — the pool's identity for this proxy. */
	url: string
	/** Requests this proxy carried to a response. */
	success: number
	/** Requests whose connection through this proxy failed before the response. */
	fail: number
	/** Ranking score in `0..1` (Wilson lower bound). `0.5` while the slot has no history. */
	score: number
	lastOutcome: 'ok' | 'fail' | null
	/** Derived, never probed: a slot stays live until its most recent request failed. */
	live: boolean
}

/** One installed host → address pin, as reported by `request.getResolve()`. */
export interface ResolveEntry {
	/** Canonical hostname: lowercase, no trailing dot, IDN in punycode form. */
	host: string
	/** IPv4 or IPv6 literal the hostname dials. */
	address: string
}

export interface PoolConfig {
	maxSockets: number
	maxPerOrigin: number
	idleMs: number
}

/**
 * The result of `request()`: the platform's own fetch `Response`. On Node that is undici's
 * `Response`; on Workers it is the runtime's. Either way `ok`, `status`, `statusText`,
 * `headers`, `body`, `url`, `redirected` and `clone()` behave exactly as they do after `fetch()`.
 */
export type Response = globalThis.Response

export type HellojsErrorCategory = 'usage' | 'transport' | 'tls' | 'protocol' | 'http' | 'body' | 'timeout'

/**
 * The stable taxonomy in `lib/errors.ts`. `code` is typed with a `(string & {})` escape so
 * a newer runtime can introduce codes without breaking compilation, while the known set still
 * autocompletes and narrows.
 */
export type HellojsErrorCode =
	| 'EBADOPTS'
	| 'EBADARG'
	| 'EHEADERFIXED'
	| 'ECONNREFUSED'
	| 'ECONNRESET'
	| 'ENOTFOUND'
	| 'EPROXY'
	| 'ENOPROXY'
	| 'EPROXYFAILED'
	| 'ECFIPBLOCKED'
	| 'EUDPUNAVAILABLE'
	| 'ETLS_ALERT'
	| 'ETLS_HANDSHAKE'
	| 'ETLS_CERT_VERIFY'
	| 'ETLS_VERSION'
	| 'ECERTPARSE'
	| 'ECERTVALIDATION'
	| 'ECERTVERIFY'
	| 'ETLSPSK'
	| 'ETLS12'
	| 'EHRR'
	| 'EH2STREAM'
	| 'EH2GOAWAY'
	| 'EH2COMPRESS'
	| 'EH2KEEPALIVE'
	| 'EH3STREAM'
	| 'EH3CONN'
	| 'EH3PARSE'
	| 'EPROTO'
	| 'EHTTP'
	| 'EBADRESP'
	| 'EDECOMPRESS'
	| 'EBODYSTREAM'
	| 'EBODYBACKPRESSURE'
	| 'ETOOMANYREDIRECTS'
	| 'ETIMEDOUT'

/**
 * Codes the low-level `TLS` class puts on the `Error` it emits for its `'error'` event. Every
 * one of them is also a `HellojsErrorCode`, so `request()` preserves the specific diagnosis
 * instead of collapsing it to `EPROTO`.
 */
export type TLSErrorCode =
	| 'ETLS_ALERT'
	| 'ETLS_HANDSHAKE'
	| 'ETLS_VERSION'
	| 'ETLS_CERT_VERIFY'
	| 'ECERTPARSE'
	| 'ECERTVALIDATION'
	| 'ECERTVERIFY'
	| 'ETLSPSK'
	| 'ETLS12'
	| 'EHRR'
	| 'ECONNRESET'
	| 'ECONNREFUSED'
	| 'ETIMEDOUT'

export interface TLSError extends Error {
	code?: TLSErrorCode | (string & {})
}

export class HellojsError extends Error {
	code: HellojsErrorCode | (string & {})
	category: HellojsErrorCategory
	cause?: unknown
}

// The root export and every `defaults()`-derived entry point share fetch's `(input, init)`
// call shape. The result is always a real `Response`.
interface Invokable {
	(input: string | URL | Request, init?: FetchInit): Promise<Response>
}

interface Shortcuts {
	get: Invokable
	post: Invokable
	put: Invokable
	del: Invokable
	delete: Invokable
	patch: Invokable
	head: Invokable
	options: Invokable
	jar(): Jar
}

/** What `request.defaults(...)` returns: the callable, its shortcuts and a further `defaults()`. */
export interface DefaultsFn extends Invokable, Shortcuts {
	defaults(more?: Partial<RequestOptions>): DefaultsFn
}

export interface RequestFn extends Invokable, Shortcuts {
	defaults(defaults?: Partial<RequestOptions>): DefaultsFn

	HellojsError: typeof HellojsError

	/** Exported for advanced users. */
	TLS: typeof TLS

	/** Install a Mozilla/NSS PEM bundle when the runtime has no built-in roots. */
	setTrustedRoots(pems: string[]): void

	/** Drop every cached TLS 1.3 session ticket. Resumption is always driven by the internal store. */
	clearSessionTickets(): void

	/** Set the process-wide keep-alive pool caps; each call starts from the defaults. */
	setPoolConfig(config?: Partial<PoolConfig>): void

	/** Close and forget every pooled h2/h3/h1 connection (test/shutdown helper). */
	clearPool(reason?: string): void

	/**
	 * Replace the process-wide proxy pool. Hosts that resolve only to Cloudflare-owned addresses
	 * are dialled through this pool when the request does not name a proxy of its own.
	 * Process-wide on Node; per-isolate on Workers.
	 */
	setProxyPool(proxies?: ProxyOptions[]): void

	/** Add one proxy, keeping the tally of a URL that is already in the pool. */
	addProxy(proxy: ProxyOptions): void

	/** Remove a proxy by URL. Returns whether anything was removed. */
	removeProxy(url: string): boolean

	/** The pool as the caller sees it, best score first. */
	getProxyList(): ProxyPoolEntry[]

	/**
	 * Pin hostnames to fixed addresses — the equivalent of curl's `--resolve`, and of
	 * `--connect-to` for the origin. The URL's host still drives SNI, certificate validation,
	 * `:authority`/`Host`, cookies and the pool origin; only the dial target moves. `null`
	 * clears every pin. A malformed entry throws `EBADOPTS` and leaves the previous set intact.
	 *
	 * Process-wide on Node; per-isolate on Workers. Applies to every request and every redirect
	 * hop. A pinned host skips DNS, Alt-Svc and automatic proxy routing, and cannot be combined
	 * with a caller-supplied `proxy` (the proxy owns DNS) — that combination rejects with
	 * `EBADOPTS`.
	 */
	setResolve(entries: readonly string[] | null): void

	/** The installed pins, in insertion order. */
	getResolve(): ResolveEntry[]

	/** Request lifecycle events — see [Observability](README.md#observability). */
	observability: Observability

	/** Fingerprint profile registry. */
	profiles: ProfileRegistry

	/** QUIC's UDP seam — see [UDP transport](README.md#udp-transport). */
	udp: UdpTransport
}

declare const request: RequestFn
export default request

/** Lifecycle events the library emits — see README → Observability. */
export type ObservabilityEvent =
	'request:start' | 'request:headersSent' | 'request:firstByte' | 'request:end' | 'request:error'

export interface ProfileRegistry {
	get(name?: ProfileName): unknown
	list(): string[]
	register(name: string, profile: unknown): void
	registerFromPeet(name: string, peet: unknown): unknown
	fromPeet(peet: unknown, opts?: unknown): unknown
	profiles: Record<string, unknown>
}

export interface Observability {
	safeEmit(event: ObservabilityEvent, payload?: unknown): void
	on(event: ObservabilityEvent, listener: (...args: unknown[]) => void): unknown
	off(event: ObservabilityEvent, listener: (...args: unknown[]) => void): unknown
}

export const observability: Observability
export const profiles: ProfileRegistry
export const udp: UdpTransport
export function setTrustedRoots(pems: string[]): void
export function clearSessionTickets(): void
export function setPoolConfig(config?: Partial<PoolConfig>): void
export function clearPool(reason?: string): void
export function setProxyPool(proxies?: ProxyOptions[]): void
export function addProxy(proxy: ProxyOptions): void
export function removeProxy(url: string): boolean
export function getProxyList(): ProxyPoolEntry[]
export function setResolve(entries: readonly string[] | null): void
export function getResolve(): ResolveEntry[]

export interface TLSOptions {
	verifyTLS?: boolean
}

/** The subset of `node:dgram.Socket` that the QUIC client depends on. */
export interface UdpSocket {
	on(
		event: 'message',
		listener: (buf: Buffer, rinfo: { address: string; family: string; port: number }) => void
	): unknown
	on(event: 'error', listener: (err: Error) => void): unknown
	bind(port: number, callback: () => void): unknown
	send(buf: Buffer, port: number, host: string, callback?: () => void): unknown
	close(): unknown
	readonly destroyed: boolean
}

export interface UdpTransport {
	/** Open a datagram socket; throws `code === 'EUDPUNAVAILABLE'` when no provider is set. */
	createSocket(type?: 'udp4' | 'udp6'): UdpSocket
	/** Install a provider, or pass `null` to take HTTP/3 out of reach (requests fall back to TCP). */
	setUdpProvider(factory: ((type: 'udp4' | 'udp6') => UdpSocket) | null): void
	udpAvailable(): boolean
}

export class TLS extends EventEmitter {
	constructor(host: string, port?: number, proxy?: string | null, options?: TLSOptions)
	host: string
	port: number
	alpn: AlpnProtocol | null
	h2Transport: Duplex | null
	h2Session: unknown | null
	/** JA3/JA4 of the ClientHello this session put on the wire; unset on a proxy hop. */
	actualFingerprint?: unknown
	/** True while the session is the outer hop of a CONNECT-over-TLS tunnel. */
	proxyTunnel: boolean
	/** True once bytes can flow: TCP connected, SOCKS5 opened, or the CONNECT tunnel is up. */
	transportEstablished: boolean
	server: {
		legacyVersion: number
		sessionId: Buffer
		cipherSuite: number
		selVersion: number | null
		serverKShare?: { group: number; key: Buffer }
	} | null
	connect(): Promise<void>

	on(event: 'ready', listener: () => void): this
	on(event: 'ready-http1', listener: () => void): this
	on(event: 'transport-ready', listener: () => void): this
	on(event: 'fingerprint', listener: (fp: { ja3: string; ja3_str: string; ja4: string }) => void): this
	on(event: 'error', listener: (err: TLSError) => void): this
}
