// Process-wide host → address pinning, the equivalent of curl's `--resolve`.
//
// A pinned host keeps its name for everything that identifies the request — SNI, certificate
// hostname validation, `:authority` / `Host`, cookie scope, the TLS session-ticket key and the
// pool's origin bucket — and only the DIAL target moves to the address. That is the part a
// "URL with an IP plus a Host header" spelling cannot do: it puts the IP in the ClientHello and
// in the certificate check, so it breaks SNI-based vhosts and IP-SAN-less certificates.
//
// `resolve` is a global setting, not a per-request option: process-wide on Node and per-isolate
// on Workers, exactly like `setProxyPool`. lib/client.ts consults it once per hop, so redirects
// and retries always see the map as it is at that moment. An empty map changes nothing.

import * as net from 'node:net'
import { URL } from 'node:url'

import { HellojsError } from './errors.ts'

/** One installed mapping, as reported by `getResolve()`. */
export interface ResolveEntry {
	host: string
	address: string
}

let pinned: ReadonlyMap<string, string> = new Map()

// A hostname key may not contain anything that would turn it into a URL component: no scheme
// separator, no port delimiter (the address follows the first colon), no path/query/fragment.
const HOST_CHARS = /^[^\s/?#@:[\]]+$/

function invalid(entry: unknown, why: string): HellojsError {
	return new HellojsError(`resolve entry ${JSON.stringify(entry)} ${why}`, 'EBADOPTS')
}

/** Canonical hostname: lowercase, no trailing dot, IDN converted to its ASCII (punycode) form. */
function normalizeHost(raw: string, entry: unknown): string {
	const host = raw.trim().replace(/\.$/, '')
	if (!host || !HOST_CHARS.test(host)) throw invalid(entry, 'has an invalid hostname')
	let ascii: string
	try {
		ascii = new URL(`https://${host}`).hostname.replace(/\.$/, '')
	} catch {
		throw invalid(entry, 'has an invalid hostname')
	}
	// `URL` lowercases and punycodes, but it also accepts a few spellings a hostname key must
	// not hide (an all-numeric host is read as IPv4, for instance). Re-check the result.
	if (!ascii || !HOST_CHARS.test(ascii)) throw invalid(entry, 'has an invalid hostname')
	return ascii
}

/** One address literal. Brackets are accepted around IPv6; nothing else is a valid address. */
function normalizeAddress(raw: string, entry: unknown): string {
	const address = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw
	const family = net.isIP(address)
	if (family !== 4 && family !== 6) throw invalid(entry, 'must end with an IPv4 or IPv6 address')
	return address
}

/** Parse one `host:address` entry. The first colon separates them, so IPv6 needs no brackets. */
function parseEntry(entry: unknown): { host: string; address: string } {
	if (typeof entry !== 'string') throw invalid(entry, 'must be a "host:address" string')
	const colon = entry.indexOf(':')
	if (colon <= 0) throw invalid(entry, 'must be a "host:address" string')
	const host = normalizeHost(entry.slice(0, colon), entry)
	const address = normalizeAddress(entry.slice(colon + 1).trim(), entry)
	return { host, address }
}

/**
 * Install the pins, replacing any previous set. `null` clears them. Validation is all-or-nothing:
 * a bad entry throws `EBADOPTS` and leaves the previous map in place, so a typo can never become
 * a silent second DNS lookup.
 */
function setResolve(entries: readonly string[] | null): void {
	if (entries == null) {
		pinned = new Map()
		return
	}
	if (!Array.isArray(entries)) {
		throw new HellojsError('resolve must be an array of "host:address" strings, or null', 'EBADOPTS')
	}
	const next = new Map<string, string>()
	for (const entry of entries) {
		const { host, address } = parseEntry(entry)
		if (next.has(host)) throw new HellojsError(`resolve lists ${host} more than once`, 'EBADOPTS')
		next.set(host, address)
	}
	pinned = next
}

/** The pins as a plain array, in insertion order. */
function getResolve(): ResolveEntry[] {
	return [...pinned].map(([host, address]) => ({ host, address }))
}

/**
 * The address pinned for `host`, or `undefined`. Callers pass a URL hostname (already ASCII and
 * lowercase); the lookup also tolerates the trailing-dot form a URL may preserve.
 */
function resolveAddress(host: string): string | undefined {
	if (pinned.size === 0) return undefined
	return pinned.get(host.toLowerCase().replace(/\.$/, ''))
}

export { setResolve, getResolve, resolveAddress }
