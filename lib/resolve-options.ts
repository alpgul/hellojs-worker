// Per-request resolve option validation: pure, no state.
// Mirrors the host/address validation that used to live in lib/address-resolve.ts,
// but for a single per-request { ip, port? } object instead of a global host→address map.

import * as net from 'node:net'
import { URL } from 'node:url'

import { HellojsError } from './errors.ts'

/** One per-request resolve pin: dial this `ip` (literal or domain) instead of the URL host's DNS. */
export interface ResolveOptions {
	/** IPv4/IPv6 literal, or a hostname dialled as-is. */
	ip: string
	/** Dial port; when omitted the request URL's port is used. */
	port?: number
}

// A hostname key may not contain anything that would turn it into a URL component.
const HOST_CHARS = /^[^\s/?#@:[\]]+$/

function invalid(ip: unknown, why: string): HellojsError {
	return new HellojsError(`resolve.ip ${JSON.stringify(ip)} ${why}`, 'EBADOPTS')
}

/** Canonical hostname: lowercase, no trailing dot, IDN converted to its ASCII (punycode) form. */
function normalizeHost(raw: string, ip: unknown): string {
	const host = raw.trim().replace(/\.$/, '')
	if (!host || !HOST_CHARS.test(host)) throw invalid(ip, 'has an invalid hostname')
	let ascii: string
	try {
		ascii = new URL(`https://${host}`).hostname.replace(/\.$/, '')
	} catch {
		throw invalid(ip, 'has an invalid hostname')
	}
	if (!ascii || !HOST_CHARS.test(ascii)) throw invalid(ip, 'has an invalid hostname')
	return ascii
}

/**
 * Canonical dial target: unbracketed IP literal, or a canonicalised hostname.
 * Throws EBADOPTS on anything that is neither an IPv4/IPv6 literal nor a valid hostname.
 */
export function normalizeDialHost(raw: string): string {
	const address = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw
	const family = net.isIP(address)
	if (family === 4 || family === 6) return address
	return normalizeHost(address, raw)
}

/**
 * Validate a per-request `resolve` option. `null`/`undefined` mean "no pin" and are fine;
 * anything else must be a plain object `{ ip, port? }` with a valid ip and an optional
 * port in `1..65535`. Throws EBADOPTS on any malformed value and changes nothing.
 */
export function assertResolveOptions(resolve: ResolveOptions | null | undefined): void {
	if (resolve == null) return
	if (typeof resolve !== 'object' || resolve === null || Array.isArray(resolve)) {
		throw invalid(resolve, 'must be a "{ ip, port? }" object')
	}
	const ip = (resolve as ResolveOptions).ip
	if (typeof ip !== 'string' || !ip.trim()) throw invalid(ip, 'must be a non-empty string')
	normalizeDialHost(ip)
	const port = (resolve as ResolveOptions).port
	if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) {
		throw invalid(port, 'must be an integer port in 1..65535')
	}
}
