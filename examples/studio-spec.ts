// Shared types and pure validation for the hellojs REST Studio.
//
// No Worker, no sockets, no network: everything here is unit-testable. The
// Worker / Durable Object layer imports only the types and the validate/build
// functions, never the UI.

import { isPrivateHost } from './proxy-policy.ts'

import type { HttpMethod, RedirectMode, ProxyOptions, RetryPolicy, RequestOptions } from '../index.ts'
import type { RequestKind } from '../lib/profiles/types.ts'

/** One editable header row. */
export interface HeaderEntry {
	name: string
	value: string
	enabled: boolean
}

/** How a request reaches the origin. */
export interface ProxyConfig {
	mode: 'direct' | 'auto' | 'manual'
	url?: string | null
	authorization?: string | null
	headers?: Record<string, string> | null
	keepAlive?: boolean
}

/** One per-request resolve pin: dial `ip` (literal or domain) at `port` instead of the URL host's DNS. */
export interface StudioResolveEntry {
	/** IPv4/IPv6 literal, or a hostname dialled as-is. */
	ip: string
	/** Dial port; when omitted the request URL's port is used. */
	port?: number
	source?: string // e.g. 'manual', 'ip-list:NL:443'
}

export interface StudioRequestPayload {
	url: string
	method: HttpMethod
	headers: HeaderEntry[]
	body?: string | null
	bodyType: 'none' | 'json' | 'text' | 'form'
	profile?: string | null
	/** Header shape; null/omitted lets hellojs infer it from Sec-Fetch-* headers. */
	kind?: RequestKind | null
	keepalive?: boolean | null
	redirect?: RedirectMode | null
	verifyTLS?: boolean | null
	timeoutMs?: number | null
	retry?: RetryPolicy | null
	proxy?: ProxyConfig | null
	resolve?: StudioResolveEntry | null
}

export interface StudioResponsePayload {
	status: number
	statusText: string
	headers: [string, string][]
	body: string
	encoding: 'text' | 'json' | 'base64'
	bytes: number
	truncated: boolean
}

export interface StudioTimingPayload {
	queueMs: number
	headersMs: number
	ttfbMs: number
	downloadMs: number
	totalMs: number
}

export interface StudioCertPayload {
	subject: string
	issuer: string
	validFrom: string
	validTo: string
	sanList: string[]
	fingerprint256: string
}

export interface StudioConnectionPayload {
	alpn: string | null
	protocol: string | null
	cipher: string | null
	keyExchange: string | null
	serverIPAddress: string | null
	serverPort: number | null
	connectionId: string | null
	ja3: string | null
	ja3Str: string | null
	ja4: string | null
	usedSession: boolean
	usedEarlyData: boolean
	cert: StudioCertPayload | null
}

export interface StudioEffectiveRequest {
	url: string
	method: string
	headers: [string, string][]
	body: string | null
	bodyType: string
	proxy: { mode: string; url: string | null } | null
	resolve: StudioResolveEntry | null
	profile: string | null
	kind: RequestKind | null
	keepalive: boolean
}

export interface StudioExecuteResult {
	request: StudioEffectiveRequest
	response: StudioResponsePayload | null
	timing: StudioTimingPayload
	connection: StudioConnectionPayload
	notes: string[]
	error: { code: string; message: string } | null
}

export interface StudioMeta {
	profiles: string[]
	defaultProfile: string
	allowedAnyHost: boolean
	ipListUrl: string | null
	pool: { maxSockets: number; maxPerOrigin: number; idleMs: number }
	limits: {
		maxRequestBodyMb: number
		maxResponseBodyMb: number
		maxTimeoutMs: number
		maxHeaders: number
	}
}

/** Thrown when the caller payload fails validation. */
export class StudioValidationError extends Error {
	code = 'EVALIDATION'
	constructor(message: string) {
		super(message)
		this.name = 'StudioValidationError'
	}
}

const MAX_REQUEST_BODY_MB = 1
const MAX_RESPONSE_BODY_MB = 2
const MAX_TIMEOUT_MS = 120_000
const MAX_HEADERS = 50
const DEFAULT_PROFILE = 'chrome147-mac'

const TEXT_BODY_METHODS = new Set(['POST', 'PUT', 'PATCH'])

const CONTENT_TYPE_HEADER = 'content-type'

function isBlank(value: unknown): value is null | undefined | '' {
	return value === null || value === undefined || value === ''
}

function isHttpMethod(value: unknown): value is HttpMethod {
	return (
		typeof value === 'string' &&
		['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'CONNECT', 'OPTIONS', 'TRACE', 'PATCH'].includes(value.toUpperCase())
	)
}

function isRedirectMode(value: unknown): value is RedirectMode {
	return value === 'follow' || value === 'manual' || value === 'error'
}

const REQUEST_KINDS = ['navigate', 'link', 'form', 'fetch', 'image'] as const

function isRequestKind(value: unknown): value is RequestKind {
	return typeof value === 'string' && (REQUEST_KINDS as readonly string[]).includes(value)
}

/** Parse and validate the caller payload. Throws StudioValidationError on problems. */
export function validatePayload(raw: unknown): StudioRequestPayload {
	if (!raw || typeof raw !== 'object') {
		throw new StudioValidationError('request body must be a JSON object')
	}
	const p = raw as Record<string, unknown>

	if (isBlank(p.url)) {
		throw new StudioValidationError('url is required')
	}
	let url: URL
	try {
		url = new URL(String(p.url))
	} catch {
		throw new StudioValidationError('url is not a valid URL')
	}
	if (url.protocol !== 'http:' && url.protocol !== 'https:') {
		throw new StudioValidationError('only http and https URLs are allowed')
	}
	if (url.username || url.password) {
		throw new StudioValidationError('credentials in the URL are not allowed')
	}

	const method = isHttpMethod(p.method) ? (p.method.toUpperCase() as HttpMethod) : 'GET'

	const rawHeaders = p.headers
	const headers: HeaderEntry[] = []
	if (Array.isArray(rawHeaders)) {
		if (rawHeaders.length > MAX_HEADERS) {
			throw new StudioValidationError(`too many headers (max ${MAX_HEADERS})`)
		}
		for (const entry of rawHeaders) {
			if (!entry || typeof entry !== 'object') continue
			const e = entry as Record<string, unknown>
			const name = String(e.name ?? '').trim()
			if (!name) continue
			headers.push({
				name,
				value: String(e.value ?? ''),
				enabled: e.enabled !== false
			})
		}
	}

	const rawBodyType = String(p.bodyType ?? 'none')
	const bodyType = ['none', 'json', 'text', 'form'].includes(rawBodyType)
		? (rawBodyType as StudioRequestPayload['bodyType'])
		: 'none'

	let body: string | null = null
	if (!isBlank(p.body)) {
		body = String(p.body)
		if (bodyType === 'json') {
			try {
				JSON.parse(body)
			} catch {
				throw new StudioValidationError('body is not valid JSON')
			}
		}
		if (Buffer.from(body).length > MAX_REQUEST_BODY_MB * 1024 * 1024) {
			throw new StudioValidationError(`request body too large (max ${MAX_REQUEST_BODY_MB} MB)`)
		}
	}

	const profile = isBlank(p.profile) ? null : String(p.profile)
	// An unknown kind is ignored so the request falls back to inference.
	const kind = isRequestKind(p.kind) ? p.kind : null
	const keepalive = p.keepalive === undefined ? true : Boolean(p.keepalive)
	const redirect = isRedirectMode(p.redirect) ? p.redirect : 'follow'
	const verifyTLS = p.verifyTLS === undefined ? true : Boolean(p.verifyTLS)

	let timeoutMs: number | undefined
	if (!isBlank(p.timeoutMs)) {
		timeoutMs = Number(p.timeoutMs)
		if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
			throw new StudioValidationError('timeoutMs must be a positive number')
		}
		if (timeoutMs > MAX_TIMEOUT_MS) {
			throw new StudioValidationError(`timeoutMs too large (max ${MAX_TIMEOUT_MS} ms)`)
		}
	}

	const proxy = normalizeProxyConfig(p.proxy)
	const resolve = normalizeResolve(p.resolve)

	return {
		url: url.toString(),
		method,
		headers,
		body,
		bodyType,
		profile: profile ?? DEFAULT_PROFILE,
		kind,
		keepalive,
		redirect,
		verifyTLS,
		timeoutMs,
		retry: p.retry && typeof p.retry === 'object' ? (p.retry as RetryPolicy) : undefined,
		proxy,
		resolve
	}
}

function normalizeProxyConfig(raw: unknown): ProxyConfig | null {
	if (!raw || typeof raw !== 'object') return null
	const p = raw as Record<string, unknown>
	const mode = ['direct', 'auto', 'manual'].includes(String(p.mode ?? 'direct'))
		? (p.mode as ProxyConfig['mode'])
		: 'direct'
	const config: ProxyConfig = { mode }
	if (mode === 'manual') {
		if (!isBlank(p.url)) config.url = String(p.url)
		if (!isBlank(p.authorization)) config.authorization = String(p.authorization)
		if (p.headers && typeof p.headers === 'object' && !Array.isArray(p.headers)) {
			config.headers = p.headers as Record<string, string>
		}
		config.keepAlive = p.keepAlive === undefined ? true : Boolean(p.keepAlive)
	}
	return config
}

function normalizeResolve(raw: unknown): StudioResolveEntry | null {
	if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
	const e = raw as Record<string, unknown>
	const ip = String(e.ip ?? '').trim()
	if (!ip) return null
	const port = e.port !== undefined ? Number(e.port) : undefined
	const source = isBlank(e.source) ? undefined : String(e.source)
	return { ip, port, source }
}

/** Build hellojs RequestOptions + effective request description + notes. */
export function buildRequestOptions(p: StudioRequestPayload): {
	options: RequestOptions
	effective: StudioEffectiveRequest
	notes: string[]
} {
	const notes: string[] = []
	const headers: Record<string, string | string[]> = {}

	const enabled = p.headers.filter((h) => h.enabled)
	for (const h of enabled) {
		headers[h.name] = h.value
	}

	// Content-Type from body type when the caller did not set it.
	const hasContentType = enabled.some((h) => h.name.toLowerCase() === CONTENT_TYPE_HEADER)
	if (bodyNeedsContentType(p) && !hasContentType) {
		switch (p.bodyType) {
			case 'json': {
				headers['content-type'] = 'application/json'
				break
			}
			case 'form': {
				headers['content-type'] = 'application/x-www-form-urlencoded'
				break
			}
		}
	}

	// Warn about profile-managed headers: hellojs strips them on the wire.
	const profileManaged = new Set(['user-agent', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform'])
	for (const h of enabled) {
		if (profileManaged.has(h.name.toLowerCase())) {
			notes.push(`${h.name} is managed by the ${p.profile} profile and may be overridden on the wire`)
		}
	}

	const proxyConfig = p.proxy ?? null
	const proxyMode = proxyConfig?.mode ?? 'direct'
	const proxy = resolveProxy(proxyConfig, notes)
	let resolve = normalizeResolve(p.resolve)
	if (resolve != null && resolve.port !== undefined) {
		if (!Number.isInteger(resolve.port) || resolve.port < 1 || resolve.port > 65535) {
			notes.push(`resolve port must be an integer in 1..65535, got ${String(resolve.port)}`)
			resolve = null
		}
	}

	const options: RequestOptions = {
		method: p.method,
		headers,
		body: p.body ?? undefined,
		redirect: p.redirect ?? 'follow',
		verifyTLS: p.verifyTLS ?? true,
		keepalive: p.keepalive ?? true,
		proxy,
		profile: p.profile ?? DEFAULT_PROFILE,
		kind: p.kind ?? undefined,
		retry: p.retry ?? undefined,
		resolve: resolve ? { ip: resolve.ip, ...(resolve.port !== undefined ? { port: resolve.port } : {}) } : undefined
	}

	const effective: StudioEffectiveRequest = {
		url: p.url,
		method: p.method,
		headers: enabled.map((h) => [h.name, h.value]),
		body: p.body ?? null,
		bodyType: p.bodyType,
		proxy: proxy ? { mode: proxyMode, url: proxy.url ?? null } : { mode: 'direct', url: null },
		resolve: resolve,
		profile: p.profile ?? DEFAULT_PROFILE,
		kind: p.kind ?? null,
		keepalive: p.keepalive ?? true
	}

	return { options, effective, notes }
}

function bodyNeedsContentType(p: StudioRequestPayload): boolean {
	return p.body != null && TEXT_BODY_METHODS.has(p.method) && p.bodyType !== 'none'
}

function resolveProxy(config: ProxyConfig | null, notes: string[]): ProxyOptions | null | undefined {
	if (!config) return null
	if (config.mode === 'direct') return null
	if (config.mode === 'auto') return undefined // hellojs auto-routing decides
	if (config.mode === 'manual') {
		if (!config.url) {
			notes.push('manual proxy selected but no URL given — using direct')
			return null
		}
		let proxyUrl: URL
		try {
			proxyUrl = new URL(config.url)
		} catch {
			notes.push('manual proxy URL is invalid — using direct')
			return null
		}
		if (
			proxyUrl.protocol !== 'http:' &&
			proxyUrl.protocol !== 'https:' &&
			!proxyUrl.protocol.startsWith('socks5')
		) {
			notes.push('manual proxy scheme is not supported — using direct')
			return null
		}
		const proxy: ProxyOptions = { url: config.url }
		if (!isBlank(config.authorization)) proxy.authorization = config.authorization
		if (config.headers) proxy.headers = config.headers
		proxy.keepAlive = config.keepAlive ?? true
		return proxy
	}
	return null
}

/** Validate the target URL for a studio request: public hosts only, no private/loopback. */
export function resolveStudioTarget(
	raw: string | null
): { ok: true; url: URL } | { ok: false; status: number; message: string } {
	if (!raw) return { ok: false, status: 400, message: 'missing url' }
	let url: URL
	try {
		url = new URL(raw)
	} catch {
		return { ok: false, status: 400, message: 'invalid url' }
	}
	if (url.protocol !== 'http:' && url.protocol !== 'https:') {
		return { ok: false, status: 403, message: 'only http and https targets are allowed' }
	}
	if (url.username || url.password) {
		return { ok: false, status: 403, message: 'credentials in the target URL are not allowed' }
	}
	if (isPrivateHost(url.hostname)) {
		return { ok: false, status: 403, message: 'private or loopback targets are not allowed' }
	}
	return { ok: true, url }
}

/** Convert a ConnSummary from lib/tls-s.ts to the studio connection payload. */
export function connectionFromSummary(
	summary: {
		alpn?: string | null
		protocol?: string | null
		cipher?: string | null
		keyExchange?: string | null
		serverIPAddress?: string | null
		serverPort?: number | null
		connectionId?: string | null
		ja3?: string | null
		ja3_str?: string | null
		ja4?: string | null
		usedSession?: boolean
		usedEarlyData?: boolean
		cert?: {
			subject?: string
			issuer?: string
			validFrom?: string
			validTo?: string
			sanList?: string[]
			fingerprint256?: string
		} | null
	} | null
): StudioConnectionPayload {
	const s = summary ?? {}
	const cert = s.cert
	return {
		alpn: s.alpn ?? null,
		protocol: s.protocol ?? null,
		cipher: s.cipher ?? null,
		keyExchange: s.keyExchange ?? null,
		serverIPAddress: s.serverIPAddress ?? null,
		serverPort: s.serverPort ?? null,
		connectionId: s.connectionId ?? null,
		ja3: s.ja3 ?? null,
		ja3Str: s.ja3_str ?? null,
		ja4: s.ja4 ?? null,
		usedSession: Boolean(s.usedSession),
		usedEarlyData: Boolean(s.usedEarlyData),
		cert: cert
			? {
					subject: cert.subject ?? '',
					issuer: cert.issuer ?? '',
					validFrom: cert.validFrom ?? '',
					validTo: cert.validTo ?? '',
					sanList: cert.sanList ?? [],
					fingerprint256: cert.fingerprint256 ?? ''
				}
			: null
	}
}

export { MAX_REQUEST_BODY_MB, MAX_RESPONSE_BODY_MB, MAX_TIMEOUT_MS, DEFAULT_PROFILE }
