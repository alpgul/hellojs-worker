// Profile-driven request header builders. HTTP/2 sends headers in the order keys are
// inserted into the JS object, so order is controllable from JS. Each profile owns its
// header set (see lib/profiles/*); this file only merges and emits it.
//
// POLICY: a profile pins both the TLS/H2 fingerprint and the request header set. When a
// profile is resolved, its `.headers` block is injected in the profile's declared order.
// Caller headers may override non-identity values in place (keeping the profile's position);
// headers that are not in the profile append after the profile block. Identity headers
// (user-agent and the sec-ch-ua client hints) are fixed by the profile: passing a different
// value is a usage error instead of silently changing the browser fingerprint.
//
// A profile can override the fixed set with a `fixedHeaders` array of lowercase names; when
// present it replaces the defaults rather than adding to them.

import { HellojsError } from './errors.ts'

import type { HeaderShape, Profile, RequestKind } from './profiles/types.ts'

export type HeaderValue = string | string[] | number | boolean | null | undefined
export type HeaderMap = Record<string, HeaderValue>

const DEFAULT_FIXED_HEADERS = ['user-agent', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform']

const DEFAULT_PSEUDO_ORDER = [':method', ':authority', ':scheme', ':path']
const BODY_METHODS = new Set(['post', 'put', 'patch', 'delete'])

export interface RequestKindInput {
	explicitKind?: RequestKind | null
	method?: string
	hasBody?: boolean
	headers?: HeaderMap | null
}

export interface ShapeSelectInput {
	kind: RequestKind
	redirected?: boolean
	afterForm?: boolean
}

function pseudoOrderFromProfile(profile?: Profile | null): string[] {
	const o = profile?.http2?.pseudoHeaderOrder
	return Array.isArray(o) && o.length ? o : DEFAULT_PSEUDO_ORDER
}

function fixedHeadersFor(profile?: Profile | null): Set<string> {
	const names = profile && Array.isArray(profile.fixedHeaders) ? profile.fixedHeaders : DEFAULT_FIXED_HEADERS
	return new Set(names.map((n) => String(n).toLowerCase()))
}

function headerValue(input: HeaderValue): string {
	return Array.isArray(input) ? String(input[0] ?? '') : String(input ?? '')
}

function callerHeaderValue(userHeaders: HeaderMap | null | undefined, name: string): string | undefined {
	if (!userHeaders) return undefined
	for (const [k, v] of Object.entries<HeaderValue>(userHeaders)) {
		if (k.toLowerCase() === name) return headerValue(v)
	}
	return undefined
}

function callerHeaderNames(userHeaders: HeaderMap | null | undefined): Set<string> {
	const out = new Set<string>()
	for (const k of Object.keys(userHeaders || {})) out.add(k.toLowerCase())
	return out
}

function resolveRequestKind({ explicitKind, method, hasBody, headers }: RequestKindInput): RequestKind {
	if (explicitKind != null) return explicitKind
	const m = (method || 'GET').toLowerCase()
	const body = hasBody === true || BODY_METHODS.has(m)
	const dest = callerHeaderValue(headers, 'sec-fetch-dest')?.toLowerCase()
	const mode = callerHeaderValue(headers, 'sec-fetch-mode')?.toLowerCase()
	const hasReferer = callerHeaderNames(headers).has('referer')

	if (dest === 'document' || dest === 'iframe' || dest === 'frame') {
		if (body) return 'form'
		return hasReferer ? 'link' : 'navigate'
	}
	if (dest === 'image') return 'image'
	if (dest) return 'fetch'
	if (mode === 'navigate') {
		if (body) return 'form'
		return hasReferer ? 'link' : 'navigate'
	}
	return 'fetch'
}

function reorderByNameOrder(headers: Record<string, string>, order: string[]): Record<string, string> {
	const lower = new Map<string, string[]>()
	for (const k of Object.keys(headers)) {
		const lk = k.toLowerCase()
		const list = lower.get(lk) || []
		list.push(k)
		lower.set(lk, list)
	}
	const out: Record<string, string> = {}
	const used = new Set<string>()
	for (const name of order) {
		const list = lower.get(name.toLowerCase())
		if (!list) continue
		while (list.length) {
			const k = list.shift()!
			if (used.has(k)) continue
			used.add(k)
			out[k] = headers[k]
			break
		}
	}
	for (const [k, v] of Object.entries(headers)) if (!used.has(k)) out[k] = v
	return out
}

function resolveShape(profile: Profile | null | undefined, input: ShapeSelectInput): HeaderShape | null {
	if (!profile) return null
	const kindShape = profile.shapes?.[input.kind]
	if (input.afterForm && profile.shapes?.afterFormRedirect) return profile.shapes.afterFormRedirect
	if (
		(input.kind === 'navigate' || input.kind === 'link') &&
		input.redirected &&
		profile.redirectHeaderOrder?.length
	) {
		return {
			headers: reorderByNameOrder(
				(kindShape || { headers: profile.headers || {} }).headers,
				profile.redirectHeaderOrder
			)
		}
	}
	if (kindShape) return kindShape
	if (profile.headers) return { headers: profile.headers }
	return null
}

function siteKey(host: string): string {
	const h = host.toLowerCase().replace(/\.$/, '')
	// IP literals and single-label hosts are their own site.
	if (h.startsWith('[') || h.includes(':') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return h
	const labels = h.split('.')
	// Approximate registrable domain: drop the subdomain labels, keep the last two. Without a
	// public-suffix list this is the usual eTLD+1 for common TLDs.
	return labels.length <= 2 ? h : labels.slice(-2).join('.')
}

function effectivePort(url: URL): string {
	if (url.port) return url.port
	if (url.protocol === 'https:') return '443'
	if (url.protocol === 'http:') return '80'
	return ''
}

// The browser computes Sec-Fetch-Site for a CORS request by comparing the initiator's Origin
// with the request URL. Empty Origin (a same-origin request) is `same-origin`; an exact origin
// match is `same-origin`; a shared scheme + registrable domain is `same-site`; otherwise
// `cross-site`. A literal `null` Origin is opaque and therefore cross-site.
function deriveSecFetchSite(originHeader: string, requestUrl: URL | string): string | null {
	let target: URL
	try {
		target = typeof requestUrl === 'string' ? new URL(requestUrl) : requestUrl
	} catch {
		return null
	}
	const raw = originHeader.trim()
	if (!raw) return 'same-origin'
	if (raw.toLowerCase() === 'null') return 'cross-site'
	let origin: URL
	try {
		origin = new URL(raw)
	} catch {
		return null
	}
	if (origin.protocol !== 'http:' && origin.protocol !== 'https:') return null
	if (
		origin.protocol === target.protocol &&
		origin.hostname.toLowerCase() === target.hostname.toLowerCase() &&
		effectivePort(origin) === effectivePort(target)
	) {
		return 'same-origin'
	}
	if (origin.protocol === target.protocol && siteKey(origin.hostname) === siteKey(target.hostname)) {
		return 'same-site'
	}
	return 'cross-site'
}

function applyDerivedSecFetchSite(
	out: HeaderMap,
	userHeaders: HeaderMap | null | undefined,
	requestUrl?: URL | string | null,
	fixed?: Set<string>
): void {
	if (!requestUrl) return
	// A profile-fixed value is the fingerprint contract; derivation never overrides it.
	if (fixed?.has('sec-fetch-site')) return
	// An explicit caller value always wins.
	if (callerHeaderNames(userHeaders).has('sec-fetch-site')) return
	const modeKey = Object.keys(out).find((k) => k.toLowerCase() === 'sec-fetch-mode')
	if (!modeKey || String(out[modeKey]).toLowerCase() !== 'cors') return
	const originKey = Object.keys(out).find((k) => k.toLowerCase() === 'origin')
	const derived = deriveSecFetchSite(originKey == null ? '' : headerValue(out[originKey]), requestUrl)
	if (!derived) return
	const site = Object.keys(out).find((k) => k.toLowerCase() === 'sec-fetch-site')
	if (site != null) out[site] = derived
	else out['Sec-Fetch-Site'] = derived
}

// Merge caller headers into the profile's header block. Profile headers keep their declared
// order; overriding an existing name updates its value in place. Names the profile does not
// define append in caller order, except Cookie, which Chrome emits just before `priority`.
// In shapes profiles, placeholder entries (empty value) are emitted only when the
// caller/jar/body supplies a value; legacy headers-only profiles emit values verbatim.
function mergeProfileHeaders(
	userHeaders: HeaderMap | null | undefined,
	profile?: Profile | null,
	shapeInput?: ShapeSelectInput,
	requestUrl?: URL | string | null
): HeaderMap {
	const shape = shapeInput ? resolveShape(profile, shapeInput) : null
	const defaults = shape ? shape.headers : (profile && profile.headers) || {}
	const fixed = fixedHeadersFor(profile)
	const out: HeaderMap = {}
	const index = new Map<string, string>()
	const filled = new Set<string>()
	for (const [k, v] of Object.entries<HeaderValue>(defaults)) {
		const lk = k.toLowerCase()
		// Host is framed by the builder; Connection is connection-specific (and illegal in h2).
		if (lk === 'host' || lk === 'connection') continue
		out[k] = v
		index.set(lk, k)
		if (v !== '') filled.add(lk)
	}
	for (const [k, v] of Object.entries<HeaderValue>(userHeaders || {})) {
		const lk = k.toLowerCase()
		if (lk === 'host') continue
		const existing = index.get(lk)
		if (existing != null) {
			const old = String(out[existing])
			if (fixed.has(lk) && String(v) !== old) {
				throw new HellojsError(
					`header "${k}" is fixed by profile ${(profile && profile.name) || 'unknown'}: ${JSON.stringify(out[existing])}`,
					'EHEADERFIXED'
				)
			}
			out[existing] = v
			filled.add(lk)
			continue
		}
		const priorityKey = index.get('priority')
		if (lk === 'cookie' && priorityKey != null) {
			const entries = Object.entries(out)
			for (const key of Object.keys(out)) delete out[key]
			for (const [ek, ev] of entries) {
				if (ek === priorityKey) out[k] = v
				out[ek] = ev
			}
		} else {
			out[k] = v
		}
		index.set(lk, k)
		filled.add(lk)
	}
	applyDerivedSecFetchSite(out, userHeaders, requestUrl, fixed)
	// Unfilled placeholders are a shapes-model concept: shapes profiles drop
	// them unless a value was supplied. Legacy headers-only profiles emit
	// their values verbatim, including empties, exactly as before shapes.
	if (profile?.shapes != null) {
		for (const [k, v] of Object.entries(out)) {
			if (v === '' && Object.prototype.hasOwnProperty.call(defaults, k) && !filled.has(k.toLowerCase()))
				delete out[k]
		}
	}
	return out
}

// Build the H/2 headers map for an outgoing request. Pseudo-headers come first in the
// profile-defined order, then the profile header block (caller overrides applied in place),
// then caller-only headers. Connection-specific headers are illegal in H2 (RFC 7540 §8.1.2.2)
// and are dropped even if the caller passes them.
export interface H2HeaderInput {
	method: string
	host: string
	path: string
	/** Current request URL; used to derive Sec-Fetch-Site from a caller Origin. */
	url?: URL | string
	userHeaders?: HeaderMap | null
	profile?: Profile | null
	kind?: RequestKind
	redirected?: boolean
	afterForm?: boolean
}

function buildH2Headers({
	method,
	host,
	path,
	url,
	userHeaders,
	profile,
	kind,
	redirected,
	afterForm
}: H2HeaderInput): HeaderMap {
	const order = pseudoOrderFromProfile(profile)
	// A caller-supplied Host header overrides :authority and is NEVER emitted as a regular h2
	// header — Chrome carries the origin only in :authority, so a stray `host` header is a tell.
	let hostOverride: HeaderValue
	if (userHeaders)
		for (const k of Object.keys(userHeaders)) if (k.toLowerCase() === 'host') hostOverride = userHeaders[k]
	const pseudoVals: Record<string, HeaderValue> = {
		':method': method,
		':authority': hostOverride ?? host,
		':scheme': 'https',
		':path': path
	}
	const h: HeaderMap = {}
	for (const k of order) {
		if (pseudoVals[k] != null) h[k] = pseudoVals[k]
	}
	// Any pseudo we know about but isn't in the profile's order — append for safety.
	for (const [k, v] of Object.entries(pseudoVals)) {
		if (h[k] == null) h[k] = v
	}
	const FORBIDDEN_H2 = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-connection'])
	const shapeInput = kind ? { kind, redirected, afterForm } : undefined
	for (const [k, v] of Object.entries(mergeProfileHeaders(userHeaders, profile, shapeInput, url))) {
		const lk = k.toLowerCase()
		if (FORBIDDEN_H2.has(lk)) continue
		h[lk] = v
	}
	return h
}

// HTTP/1.1 header block builder. Returns a CRLF-joined header section (no leading request line).
// Host is builder-managed (RFC 7230 §5.4 — exactly one Host, first) so a caller-supplied Host
// overrides the URL-derived value rather than producing a duplicate line.
export interface H1HeaderInput {
	host: string
	/** Current request URL; used to derive Sec-Fetch-Site from a caller Origin. */
	url?: URL | string
	userHeaders?: HeaderMap | null
	profile?: Profile | null
	kind?: RequestKind
	redirected?: boolean
	afterForm?: boolean
}

function buildH1Headers({ host, url, userHeaders, profile, kind, redirected, afterForm }: H1HeaderInput): string {
	let hostOverride: HeaderValue
	if (userHeaders)
		for (const [k, v] of Object.entries<HeaderValue>(userHeaders)) {
			if (k.toLowerCase() === 'host') {
				hostOverride = v
				break
			}
		}
	const hostValue = hostOverride ?? host
	const lines = [`Host: ${hostValue}`]
	const shapeInput = kind ? { kind, redirected, afterForm } : undefined
	for (const [k, v] of Object.entries(mergeProfileHeaders(userHeaders, profile, shapeInput, url))) {
		lines.push(`${k}: ${v}`)
	}
	return lines.join('\r\n')
}

// CONNECT request validation. The proxy-bound CONNECT block is framed by hand in
// lib/tls/tls.ts's sendConnectRequest, so `proxy.authorization` and `proxy.headers` are the only
// caller-controlled bytes that reach it — anything unchecked there can inject CONNECT lines or
// end the request early and desynchronize the tunnel. Stricter than RFC 9110 on purpose: field
// values are printable ASCII only, because the JWT/Basic/bearer grammars never need more and the
// request is written as a UTF-8 string, so a code point above 0xFF would split into multi-byte
// sequences a proxy's Latin-1 framing parser reads as garbage. Reserved names are rejected rather
// than silently dropped (the FORBIDDEN_H2 path above): these two options are new, so no working
// request degrades, and a credential that would have been dropped belongs at the option boundary.
const FIELD_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const PRINTABLE_ASCII = /^[\x20-\x7E]*$/
const RESERVED_CONNECT_NAMES = new Set([
	'host',
	'connection',
	'proxy-connection',
	'te',
	'trailer',
	'transfer-encoding',
	'upgrade',
	'keep-alive'
])

function assertFieldValue(value: string, what: string): void {
	if (!PRINTABLE_ASCII.test(value)) {
		throw new HellojsError(
			`${what} must be printable ASCII: no CR, LF, control or non-ASCII characters`,
			'EBADOPTS'
		)
	}
}

export function assertProxyConnectHeaders(
	proxyAuthorization?: string | null,
	proxyHeaders?: Record<string, string> | null
): void {
	if (proxyAuthorization != null) assertFieldValue(String(proxyAuthorization), 'proxy.authorization')
	if (!proxyHeaders) return
	for (const [name, value] of Object.entries(proxyHeaders)) {
		if (value == null) continue
		if (!FIELD_NAME.test(name)) {
			throw new HellojsError(
				`proxy.headers name ${JSON.stringify(name)} is not a valid HTTP field name`,
				'EBADOPTS'
			)
		}
		const lower = name.toLowerCase()
		// `proxy-authorization` is routed to the auth slot by the CONNECT builder, not reserved.
		if (lower !== 'proxy-authorization' && RESERVED_CONNECT_NAMES.has(lower)) {
			throw new HellojsError(`proxy.headers name "${name}" is managed by the CONNECT request builder`, 'EBADOPTS')
		}
		assertFieldValue(String(value), `proxy.headers[${JSON.stringify(name)}]`)
	}
}

export { buildH2Headers, buildH1Headers, mergeProfileHeaders, resolveRequestKind, selectShape }

function selectShape(profile: Profile | null | undefined, input: ShapeSelectInput): HeaderShape | null {
	return resolveShape(profile, input)
}
