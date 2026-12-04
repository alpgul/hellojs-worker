// Parser for https://zip.cm.edu.kg/all.txt
//
// Format: `IP:PORT#COUNTRY`  (e.g. `101.108.49.121:443#TH`)
// Lines that do not match are skipped. The same IP may appear under several
// ports; ports are merged into one entry. Private/loopback addresses are
// filtered out so the list can only ever be used for public resolve pins.
//
// No Worker, no sockets, no network — pure string handling, unit-testable.

export interface IpEntry {
	ip: string
	country: string
	ports: number[]
	raw: string
}

export interface IpListResult {
	source: string
	fetchedAt: string
	totalLines: number
	entries: IpEntry[]
	countries: { code: string; count: number }[]
}

const LINE = /^(\d{1,3}(?:\.\d{1,3}){3}|\[?[0-9a-fA-F:]+\]?):(\d{1,5})#([A-Za-z]{2}|Unknown)$/

const PRIVATE_V4 = /^(?:0|10|127|169\.254|172\.(?:1[6-9]|2\d|3[01])|192\.168)\./
const PRIVATE_V6 = /^(?:::1|fc[0-9a-f]*:|fd[0-9a-f]*:|fe80:)/i

function isPrivateIp(ip: string): boolean {
	const host = ip.replaceAll(/^\[|\]$/g, '').toLowerCase()
	if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true
	if (PRIVATE_V4.test(host)) return true
	if (PRIVATE_V6.test(host)) return true
	// IPv4-mapped IPv6: ::ffff:a.b.c.d
	const mapped = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
	if (mapped) return PRIVATE_V4.test(mapped[1])
	return false
}

function isValidPort(port: number): boolean {
	return port >= 1 && port <= 65535
}

/** Parse the raw all.txt text into entries. */
export function parseIpList(text: string): IpEntry[] {
	const byIp = new Map<string, { country: string; ports: Set<number>; raw: string }>()

	for (const rawLine of text.split(/\r?\n/)) {
		const line = rawLine.trim()
		if (!line) continue
		const m = line.match(LINE)
		if (!m) continue
		const [, ip, portStr, country] = m
		const port = Number.parseInt(portStr, 10)
		if (!isValidPort(port)) continue
		if (isPrivateIp(ip)) continue

		const existing = byIp.get(ip)
		if (existing) {
			existing.ports.add(port)
			// Keep the first-seen country for the IP.
		} else {
			byIp.set(ip, { country, ports: new Set([port]), raw: line })
		}
	}

	const entries: IpEntry[] = []
	for (const [ip, data] of byIp) {
		entries.push({
			ip,
			country: data.country,
			ports: [...data.ports].sort((a, b) => a - b),
			raw: data.raw
		})
	}
	// Stable order: country asc, then ip asc.
	entries.sort((a, b) => {
		if (a.country !== b.country) return a.country.localeCompare(b.country)
		return a.ip.localeCompare(b.ip)
	})
	return entries
}

/** Aggregate entries into per-country counts. */
export function countryStats(entries: IpEntry[]): { code: string; count: number }[] {
	const counts = new Map<string, number>()
	for (const e of entries) {
		counts.set(e.country, (counts.get(e.country) ?? 0) + 1)
	}
	const out = [...counts.entries()].map(([code, count]) => ({ code, count }))
	out.sort((a, b) => b.count - a.count || a.code.localeCompare(b.code))
	return out
}

/** Filter entries by country code (or 'Unknown') or 'all'. */
export function filterByCountry(entries: IpEntry[], country: string | null): IpEntry[] {
	if (!country || country === 'all') return entries
	return entries.filter((e) => e.country === country)
}

/** Search entries by IP substring or port. */
export function searchEntries(entries: IpEntry[], query: string): IpEntry[] {
	const q = query.trim().toLowerCase()
	if (!q) return entries
	return entries.filter((e) => e.ip.includes(q) || e.ports.some((p) => String(p).includes(q)))
}

/** Build a studio resolve entry from a selected IP entry. */
export function resolveFromEntry(entry: IpEntry, host: string, useListPort: boolean): StudioResolveEntryLike {
	return {
		host,
		address: entry.ip,
		source: `ip-list:${entry.country}:${entry.ports[0] ?? 443}`
	}
}

export interface StudioResolveEntryLike {
	host: string
	address: string
	source?: string
}
