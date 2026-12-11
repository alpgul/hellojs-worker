import { describe, expect, it } from 'vitest'

import {
	validatePayload,
	buildRequestOptions,
	resolveStudioTarget,
	connectionFromSummary,
	StudioValidationError
} from '../../examples/studio-spec.ts'

describe('validatePayload', () => {
	it('accepts a minimal GET request', () => {
		const p = validatePayload({ url: 'https://example.com/' })
		expect(p.url).toBe('https://example.com/')
		expect(p.method).toBe('GET')
		expect(p.headers).toEqual([])
		expect(p.body).toBeNull()
		expect(p.bodyType).toBe('none')
		expect(p.profile).toBe('chrome147-mac')
		expect(p.kind).toBeNull()
		expect(p.keepalive).toBe(true)
		expect(p.redirect).toBe('follow')
		expect(p.verifyTLS).toBe(true)
	})

	it('uppercases the method', () => {
		const p = validatePayload({ url: 'https://example.com/', method: 'post' })
		expect(p.method).toBe('POST')
	})

	it('requires a url', () => {
		expect(() => validatePayload({})).toThrow(StudioValidationError)
		expect(() => validatePayload({ url: '' })).toThrow(StudioValidationError)
	})

	it('rejects non http(s) URLs', () => {
		expect(() => validatePayload({ url: 'ftp://example.com/' })).toThrow(StudioValidationError)
		expect(() => validatePayload({ url: 'javascript:alert(1)' })).toThrow(StudioValidationError)
	})

	it('rejects credentials in the URL', () => {
		expect(() => validatePayload({ url: 'https://user:pass@example.com/' })).toThrow(StudioValidationError)
	})

	it('rejects invalid JSON body', () => {
		expect(() => validatePayload({ url: 'https://example.com/', body: '{not json', bodyType: 'json' })).toThrow(
			StudioValidationError
		)
	})

	it('rejects too many headers', () => {
		const headers = Array.from({ length: 51 }, (_, i) => ({ name: `h${i}`, value: 'v', enabled: true }))
		expect(() => validatePayload({ url: 'https://example.com/', headers })).toThrow(StudioValidationError)
	})

	it('parses headers with enabled flag', () => {
		const p = validatePayload({
			url: 'https://example.com/',
			headers: [
				{ name: 'x-a', value: '1', enabled: true },
				{ name: 'x-b', value: '2', enabled: false }
			]
		})
		expect(p.headers).toEqual([
			{ name: 'x-a', value: '1', enabled: true },
			{ name: 'x-b', value: '2', enabled: false }
		])
	})

	it('applies timeout and retry', () => {
		const p = validatePayload({ url: 'https://example.com/', timeoutMs: 5000, retry: { limit: 3 } })
		expect(p.timeoutMs).toBe(5000)
		expect(p.retry).toEqual({ limit: 3 })
	})

	it('rejects oversized timeout', () => {
		expect(() => validatePayload({ url: 'https://example.com/', timeoutMs: 999999 })).toThrow(StudioValidationError)
	})

	it('accepts a known header kind and ignores an unknown one', () => {
		for (const kind of ['navigate', 'link', 'form', 'fetch', 'image']) {
			expect(validatePayload({ url: 'https://example.com/', kind }).kind).toBe(kind)
		}
		expect(validatePayload({ url: 'https://example.com/', kind: 'bogus' }).kind).toBeNull()
		expect(validatePayload({ url: 'https://example.com/', kind: '' }).kind).toBeNull()
	})
})

describe('buildRequestOptions', () => {
	const base = { url: 'https://example.com/', method: 'GET', headers: [], bodyType: 'none', body: null }

	it('sets content-type for json body', () => {
		const p = validatePayload({ ...base, method: 'POST', bodyType: 'json', body: '{}' })
		const { options } = buildRequestOptions(p)
		expect((options.headers as Record<string, string>)['content-type']).toBe('application/json')
	})

	it('sets content-type for form body', () => {
		const p = validatePayload({ ...base, method: 'POST', bodyType: 'form', body: 'a=1' })
		const { options } = buildRequestOptions(p)
		expect((options.headers as Record<string, string>)['content-type']).toBe('application/x-www-form-urlencoded')
	})

	it('does not override caller content-type', () => {
		const p = validatePayload({
			...base,
			method: 'POST',
			bodyType: 'json',
			body: '{}',
			headers: [{ name: 'content-type', value: 'text/plain', enabled: true }]
		})
		const { options } = buildRequestOptions(p)
		expect((options.headers as Record<string, string>)['content-type']).toBe('text/plain')
	})

	it('warns on profile-managed headers', () => {
		const p = validatePayload({
			...base,
			headers: [{ name: 'user-agent', value: 'custom', enabled: true }]
		})
		const { notes } = buildRequestOptions(p)
		expect(notes.some((n) => n.includes('user-agent'))).toBe(true)
	})

	it('maps manual proxy', () => {
		const p = validatePayload({
			...base,
			proxy: { mode: 'manual', url: 'http://proxy:8080', authorization: 'Bearer x' }
		})
		const { options } = buildRequestOptions(p)
		expect(options.proxy?.url).toBe('http://proxy:8080')
		expect(options.proxy?.authorization).toBe('Bearer x')
	})

	it('manual proxy without url falls back to direct', () => {
		const p = validatePayload({ ...base, proxy: { mode: 'manual', url: '' } })
		const { options, notes } = buildRequestOptions(p)
		expect(options.proxy).toBeNull()
		expect(notes.some((n) => n.includes('no URL given'))).toBe(true)
	})

	it('passes a single resolve through to options.resolve', () => {
		const p = validatePayload({
			...base,
			resolve: { ip: '93.184.216.34', source: 'manual' }
		})
		const { options, effective } = buildRequestOptions(p)
		expect(options.resolve).toEqual({ ip: '93.184.216.34' })
		expect(effective.resolve).toEqual({ ip: '93.184.216.34', source: 'manual' })
	})

	it('passes kind through to options and the effective request', () => {
		const p = validatePayload({ ...base, kind: 'form' })
		const { options, effective } = buildRequestOptions(p)
		expect(options.kind).toBe('form')
		expect(effective.kind).toBe('form')
	})

	it('omits kind when the shape is left to inference', () => {
		const { options, effective } = buildRequestOptions(validatePayload(base))
		expect(options.kind).toBeUndefined()
		expect(effective.kind).toBeNull()
	})

	it('ignores an empty resolve and a resolve with a bad port', () => {
		const empty = buildRequestOptions(validatePayload({ ...base, resolve: { ip: '  ' } }))
		expect(empty.options.resolve).toBeUndefined()
		const bad = buildRequestOptions(validatePayload({ ...base, resolve: { ip: '1.2.3.4', port: 70000 } }))
		expect(bad.options.resolve).toBeUndefined()
		expect(bad.notes.some((n) => n.includes('port'))).toBe(true)
	})
})

describe('resolveStudioTarget', () => {
	it('accepts https', () => {
		const r = resolveStudioTarget('https://example.com/path?q=1')
		expect(r.ok).toBe(true)
		if (r.ok) expect(r.url.hostname).toBe('example.com')
	})

	it('accepts http', () => {
		const r = resolveStudioTarget('http://example.com/')
		expect(r.ok).toBe(true)
	})

	it('rejects private/loopback hosts', () => {
		expect(resolveStudioTarget('http://127.0.0.1/').ok).toBe(false)
		expect(resolveStudioTarget('http://localhost/').ok).toBe(false)
		expect(resolveStudioTarget('http://10.0.0.5/').ok).toBe(false)
		expect(resolveStudioTarget('http://192.168.1.1/').ok).toBe(false)
		expect(resolveStudioTarget('http://[::1]/').ok).toBe(false)
	})

	it('rejects credentials and bad schemes', () => {
		expect(resolveStudioTarget('https://u:p@example.com/').ok).toBe(false)
		expect(resolveStudioTarget('ftp://example.com/').ok).toBe(false)
		expect(resolveStudioTarget(null)).toMatchObject({ ok: false, status: 400 })
	})
})

describe('connectionFromSummary', () => {
	it('maps a conn summary', () => {
		const out = connectionFromSummary({
			alpn: 'h2',
			protocol: 'TLS 1.3',
			cipher: 'TLS_AES_128_GCM_SHA256',
			keyExchange: 'X25519MLKEM768',
			serverIPAddress: '93.184.216.34',
			serverPort: 443,
			connectionId: 'abc',
			ja3: 'ja3',
			ja3_str: 'ja3_str',
			ja4: 'ja4',
			usedSession: true,
			usedEarlyData: false,
			cert: {
				subject: 'CN=example',
				issuer: 'CN=CA',
				validFrom: 'Jan 1 00:00:00 2026 GMT',
				validTo: 'Jan 1 00:00:00 2027 GMT',
				sanList: ['example.com'],
				fingerprint256: 'fp'
			}
		})
		expect(out.alpn).toBe('h2')
		expect(out.protocol).toBe('TLS 1.3')
		expect(out.ja4).toBe('ja4')
		expect(out.cert?.subject).toBe('CN=example')
		expect(out.cert?.sanList).toEqual(['example.com'])
	})

	it('handles null summary', () => {
		const out = connectionFromSummary(null)
		expect(out.alpn).toBeNull()
		expect(out.cert).toBeNull()
		expect(out.serverIPAddress).toBeNull()
	})
})
