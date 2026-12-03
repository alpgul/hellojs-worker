// Host → address pinning (curl's `--resolve`): parsing, canonicalisation and the all-or-nothing
// contract. The socket behaviour — SNI stays the name, the certificate is checked against the
// name, redirects and pooling keep the pin — needs real TLS servers and lives in
// test/node/resolve.test.ts.

import { afterEach, describe, expect, it } from 'vitest'

import { getResolve, resolveAddress, setResolve } from '../../lib/address-resolve.ts'
import { HellojsError } from '../../lib/errors.ts'

function codeOf(fn: () => void): string | undefined {
	try {
		fn()
	} catch (e) {
		return e instanceof HellojsError ? e.code : undefined
	}
	return undefined
}

describe('setResolve', () => {
	afterEach(() => setResolve(null))

	it('starts with no pins', () => {
		expect(getResolve()).toEqual([])
		expect(resolveAddress('example.com')).toBeUndefined()
	})

	it('accepts IPv4 and both IPv6 spellings', () => {
		setResolve(['example.com:93.184.216.34', 'v6.example:2001:db8::1', 'bracketed.example:[2001:db8::2]'])
		expect(resolveAddress('example.com')).toBe('93.184.216.34')
		expect(resolveAddress('v6.example')).toBe('2001:db8::1')
		expect(resolveAddress('bracketed.example')).toBe('2001:db8::2')
	})

	it('canonicalises host keys and reports them in insertion order', () => {
		setResolve(['EXAMPLE.com.:93.184.216.34', 'münchen.example:93.184.216.35'])
		expect(getResolve()).toEqual([
			{ host: 'example.com', address: '93.184.216.34' },
			{ host: 'xn--mnchen-3ya.example', address: '93.184.216.35' }
		])
		expect(resolveAddress('Example.COM.')).toBe('93.184.216.34')
	})

	it('rejects malformed entries with EBADOPTS', () => {
		const entries: unknown[] = [
			42,
			'',
			'example.com',
			':1.2.3.4',
			'example.com:',
			'example.com:not-an-ip',
			'example.com:1.2.3.999',
			'exa mple.com:1.2.3.4',
			'example.com:1.2.3.4/path',
			'https://example.com:1.2.3.4'
		]
		for (const entry of entries) {
			expect(
				codeOf(() => setResolve([entry as string])),
				JSON.stringify(entry)
			).toBe('EBADOPTS')
		}
		expect(
			codeOf(() => setResolve('example.com:1.2.3.4' as unknown as string[])),
			'not an array'
		).toBe('EBADOPTS')
		expect(
			codeOf(() => setResolve(['a.example:1.2.3.4', 'a.example:5.6.7.8'])),
			'duplicate host'
		).toBe('EBADOPTS')
	})

	it('leaves the previous map intact when a later set fails', () => {
		setResolve(['a.example:1.2.3.4'])
		expect(codeOf(() => setResolve(['b.example:9.9.9.9', 'broken']))).toBe('EBADOPTS')
		expect(getResolve()).toEqual([{ host: 'a.example', address: '1.2.3.4' }])
	})

	it('null clears every pin', () => {
		setResolve(['a.example:1.2.3.4'])
		setResolve(null)
		expect(getResolve()).toEqual([])
		expect(resolveAddress('a.example')).toBeUndefined()
	})
})
