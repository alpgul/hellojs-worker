import { describe, expect, it } from 'vitest'

import { parseIpList, countryStats, filterByCountry, searchEntries } from '../../examples/ip-list.ts'

const SAMPLE = `101.108.49.121:443#TH
101.33.68.172:443#KR
101.99.75.101:8443#NL
103.11.76.116:443#US
103.11.76.116:8443#US
127.0.0.1:443#US
10.0.0.5:443#US
[::1]:443#US
not a valid line
93.184.216.34:443#Unknown
bad ip line
1.2.3.4:99999#US
`

describe('parseIpList', () => {
	it('parses valid lines and merges ports per IP', () => {
		const entries = parseIpList(SAMPLE)
		const us = entries.find((e) => e.ip === '103.11.76.116')
		expect(us).toBeDefined()
		expect(us!.ports).toEqual([443, 8443])
		expect(us!.country).toBe('US')
	})

	it('filters private/loopback addresses', () => {
		const entries = parseIpList(SAMPLE)
		expect(entries.some((e) => e.ip === '127.0.0.1')).toBe(false)
		expect(entries.some((e) => e.ip === '10.0.0.5')).toBe(false)
		expect(entries.some((e) => e.ip === '::1')).toBe(false)
	})

	it('skips malformed lines and bad ports', () => {
		const entries = parseIpList(SAMPLE)
		expect(entries.some((e) => e.ip === '1.2.3.4')).toBe(false) // port 99999 invalid
		expect(entries.length).toBeGreaterThan(0)
	})

	it('keeps Unknown country', () => {
		const entries = parseIpList(SAMPLE)
		expect(entries.find((e) => e.ip === '93.184.216.34')?.country).toBe('Unknown')
	})

	it('sorts by country then ip', () => {
		const entries = parseIpList(SAMPLE)
		const countries = entries.map((e) => e.country)
		expect(countries).toEqual(
			[...countries].sort(
				(a, b) =>
					a.localeCompare(b) ||
					entries[countries.indexOf(a)].ip.localeCompare(entries[countries.indexOf(b)].ip)
			)
		)
	})
})

describe('countryStats', () => {
	it('counts entries per country', () => {
		const entries = parseIpList(SAMPLE)
		const stats = countryStats(entries)
		const us = stats.find((s) => s.code === 'US')
		expect(us).toBeDefined()
		expect(us!.count).toBe(1) // parseIpList deduplicates by IP, so US appears once
		expect(stats[0].count).toBeGreaterThanOrEqual(stats[1]!.count)
	})
})

describe('filterByCountry', () => {
	it('filters by country', () => {
		const entries = parseIpList(SAMPLE)
		const nl = filterByCountry(entries, 'NL')
		expect(nl.every((e) => e.country === 'NL')).toBe(true)
		expect(filterByCountry(entries, 'all')).toEqual(entries)
	})
})

describe('searchEntries', () => {
	it('searches by ip and port', () => {
		const entries = parseIpList(SAMPLE)
		const byIp = searchEntries(entries, '103.11.76.116')
		expect(byIp.length).toBe(1)
		const byPort = searchEntries(entries, '8443')
		expect(byPort.length).toBe(2) // 101.99.75.101 and 103.11.76.116 both use 8443
		expect(searchEntries(entries, 'zzz')).toEqual([])
	})
})
