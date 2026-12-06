// Per-request resolve option validation: pure, no state.
// `assertResolveOptions` throws EBADOPTS on any malformed value;
// `normalizeDialHost` canonicalises an IP literal or hostname.
import { describe, expect, it } from 'vitest'

import { assertResolveOptions, normalizeDialHost, type ResolveOptions } from '../../lib/resolve-options.ts'
import { HellojsError } from '../../lib/errors.ts'

function codeOf(fn: () => void): string | undefined {
	try {
		fn()
	} catch (e) {
		return e instanceof HellojsError ? e.code : undefined
	}
	return undefined
}

describe('assertResolveOptions', () => {
	it('accepts IPv4, IPv6 (both spellings) and a domain ip', () => {
		expect(() => assertResolveOptions(undefined)).not.toThrow()
		expect(() => assertResolveOptions(null)).not.toThrow()
		expect(() => assertResolveOptions({ ip: '93.184.216.34' })).not.toThrow()
		expect(() => assertResolveOptions({ ip: '2001:db8::1' })).not.toThrow()
		expect(() => assertResolveOptions({ ip: '[2001:db8::2]', port: 8443 })).not.toThrow()
		expect(() => assertResolveOptions({ ip: 'edge.cdn.example' })).not.toThrow()
		expect(() => assertResolveOptions({ ip: 'EXAMPLE.com.' })).not.toThrow()
	})

	it('rejects malformed ips and ports with EBADOPTS', () => {
		for (const bad of [
			{},
			{ ip: '' },
			{ ip: ' ' },
			{ ip: 42 },
			{ ip: 'has space' },
			{ ip: 'https://x' },
			{ ip: 'x:443' },
			{ ip: 'x/path' },
			{ ip: 'x#frag' },
			{ ip: 'x%.y' } // HOST_CHARS'ı geçer ama URL parse'ını bozar -> catch bloğu
		]) {
			expect(
				codeOf(() => assertResolveOptions(bad as ResolveOptions)),
				JSON.stringify(bad)
			).toBe('EBADOPTS')
		}
		for (const bad of ['443', 0, -1, 65536, 1.5]) {
			expect(
				codeOf(() => assertResolveOptions({ ip: '1.2.3.4', port: bad as never })),
				`port=${String(bad)}`
			).toBe('EBADOPTS')
		}
		expect(codeOf(() => assertResolveOptions([] as unknown as ResolveOptions))).toBe('EBADOPTS')
	})
})

describe('normalizeDialHost', () => {
	it('canonicalises hostnames and strips IPv6 brackets', () => {
		expect(normalizeDialHost('93.184.216.34')).toBe('93.184.216.34')
		expect(normalizeDialHost('[2001:db8::2]')).toBe('2001:db8::2')
		expect(normalizeDialHost('EXAMPLE.com.')).toBe('example.com')
		expect(normalizeDialHost('münchen.example')).toBe('xn--mnchen-3ya.example')
	})
})
