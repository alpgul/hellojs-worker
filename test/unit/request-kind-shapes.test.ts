// Request header shapes: kind inference, per-kind order, placeholders, redirect order,
// HTTP/1.1 capitalization, and fallback for profiles that only carry `headers`.

import { expect, it } from 'vitest'

import { buildH1Headers, buildH2Headers, resolveRequestKind, selectShape } from '../../lib/headers.ts'
import chrome from '../../lib/profiles/chrome147-mac.ts'
import firefox from '../../lib/profiles/firefox147.ts'

const navHeaders = (over: Record<string, string> = {}) =>
	buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/',
		userHeaders: over,
		profile: chrome,
		kind: 'navigate'
	})

it('resolveRequestKind prefers explicit kind', () => {
	expect(resolveRequestKind({ explicitKind: 'image', headers: { 'sec-fetch-dest': 'document' } })).toBe('image')
})

it('infers navigate/link/form from sec-fetch headers', () => {
	expect(resolveRequestKind({ headers: { 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate' } })).toBe(
		'navigate'
	)
	expect(
		resolveRequestKind({
			headers: { 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate', referer: 'https://a.test/' }
		})
	).toBe('link')
	expect(
		resolveRequestKind({ headers: { 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate' }, hasBody: true })
	).toBe('form')
	// A bodyless POST document navigation is still a form submission.
	expect(resolveRequestKind({ headers: { 'sec-fetch-dest': 'document' }, method: 'POST' })).toBe('form')
	// Without a document/navigate signal a POST (even with a body) stays a fetch.
	expect(resolveRequestKind({ method: 'POST', hasBody: true })).toBe('fetch')
	expect(resolveRequestKind({ headers: { 'sec-fetch-dest': 'image' } })).toBe('image')
	expect(resolveRequestKind({ headers: { 'sec-fetch-dest': 'empty', 'sec-fetch-mode': 'cors' } })).toBe('fetch')
	expect(resolveRequestKind({ headers: {} })).toBe('fetch')
})

it('navigate shape keeps a referer slot before accept-encoding', () => {
	const h = navHeaders({ Referer: 'https://www.reddit.com/' })
	const keys = Object.keys(h)
	expect(keys.slice(0, 4)).toStrictEqual([':method', ':authority', ':scheme', ':path'])
	expect(keys.indexOf('sec-fetch-dest')).toBeLessThan(keys.indexOf('referer'))
	expect(keys.indexOf('referer')).toBeLessThan(keys.indexOf('accept-encoding'))
})

it('form shape keeps content-length/content-type positions when filled', () => {
	const h = buildH2Headers({
		method: 'POST',
		host: 'example.com',
		path: '/submit',
		profile: chrome,
		kind: 'form',
		userHeaders: {
			'Content-Type': 'application/x-www-form-urlencoded',
			'Content-Length': '7',
			Origin: 'https://example.com',
			Referer: 'https://example.com/'
		}
	})
	const keys = Object.keys(h)
	expect(keys.indexOf('content-length')).toBeLessThan(keys.indexOf('cache-control'))
	expect(keys.indexOf('origin')).toBeLessThan(keys.indexOf('accept'))
	expect(keys.indexOf('referer')).toBeLessThan(keys.indexOf('accept-encoding'))
	expect(h['cache-control']).toBe('max-age=0')
})

it('image shape uses image accept and priority', () => {
	const h = buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/img.png',
		profile: chrome,
		kind: 'image',
		userHeaders: {}
	})
	expect(String(h.accept)).toContain('image/avif')
	expect(h['sec-fetch-dest']).toBe('image')
	expect(h.priority).toBe('u=2, i')
})

it('unfilled placeholders are omitted, filled ones keep their position', () => {
	const empty = buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/',
		profile: chrome,
		kind: 'form',
		userHeaders: {}
	})
	for (const name of ['content-length', 'content-type', 'origin', 'referer', 'cookie', 'authorization']) {
		expect(empty[name], `${name} placeholder should be omitted`).toBeUndefined()
	}
	const filled = buildH2Headers({
		method: 'POST',
		host: 'example.com',
		path: '/submit',
		profile: chrome,
		kind: 'form',
		userHeaders: { Cookie: 'sid=abc' }
	})
	const keys = Object.keys(filled)
	expect(filled.cookie).toBe('sid=abc')
	expect(keys.indexOf('cookie')).toBeLessThan(keys.indexOf('priority'))
})

it('fixed headers are rejected in every shape', () => {
	for (const kind of ['navigate', 'link', 'form', 'fetch', 'image'] as const) {
		expect(
			() =>
				buildH2Headers({
					method: 'POST',
					host: 'example.com',
					path: '/',
					userHeaders: { 'User-Agent': 'spoofed' },
					profile: chrome,
					kind
				}),
			`${kind} should reject a spoofed User-Agent`
		).toThrow(expect.objectContaining({ code: 'EHEADERFIXED', category: 'usage' }))
	}
})

it('h1 emits the shape capitalization while h2 lowercases', () => {
	const args = {
		host: 'example.com',
		userHeaders: { Referer: 'https://example.com/' },
		profile: chrome,
		kind: 'navigate' as const
	}
	const lines = buildH1Headers(args).split('\r\n')
	expect(lines[0]).toBe('Host: example.com')
	expect(lines).toContain(`User-Agent: ${chrome.headers['User-Agent']}`)
	expect(lines).toContain('Upgrade-Insecure-Requests: 1')
	expect(lines).toContain('Sec-Fetch-Site: none')
	expect(lines.some((line) => line.startsWith('user-agent:'))).toBe(false)
	expect(Object.keys(buildH2Headers({ method: 'GET', path: '/', ...args }))).toContain('user-agent')
})

it('selectShape applies redirect order for navigations', () => {
	const shape = selectShape(chrome, { kind: 'navigate', redirected: true, afterForm: false })
	expect(shape).not.toBeNull()
	const keys = Object.keys(shape!.headers)
	expect(keys.indexOf('Upgrade-Insecure-Requests')).toBeLessThan(keys.indexOf('sec-ch-ua'))
	expect(keys.indexOf('Referer')).toBeLessThan(keys.indexOf('Accept-Encoding'))
})

it('afterFormRedirect is selected when afterForm is true', () => {
	const shape = selectShape(chrome, { kind: 'navigate', redirected: true, afterForm: true })
	expect(shape).not.toBeNull()
	const keys = Object.keys(shape!.headers)
	expect(keys[0]).toBe('Cache-Control')
	expect(keys.indexOf('Upgrade-Insecure-Requests')).toBeLessThan(keys.indexOf('User-Agent'))
})

it('a profile with only headers falls back to that set for every kind', () => {
	const h = buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/',
		userHeaders: {},
		profile: firefox,
		kind: 'navigate'
	})
	expect(h['user-agent']).toBe(firefox.headers!['user-agent'])
	expect(Object.keys(h).slice(4)).toStrictEqual(Object.keys(firefox.headers!))
})
