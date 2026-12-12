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

it('sec-fetch-user is a placeholder filled only by user activation', () => {
	const idle = navHeaders()
	expect(idle['sec-fetch-user']).toBeUndefined()

	const activated = navHeaders({ 'Sec-Fetch-User': '?1' })
	expect(activated['sec-fetch-user']).toBe('?1')
	const keys = Object.keys(activated)
	expect(keys.indexOf('sec-fetch-user')).toBeGreaterThan(keys.indexOf('sec-fetch-mode'))
	expect(keys.indexOf('sec-fetch-user')).toBeLessThan(keys.indexOf('sec-fetch-dest'))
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
	for (const name of [
		'content-length',
		'content-type',
		'origin',
		'referer',
		'cookie',
		'authorization',
		'sec-fetch-user'
	]) {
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

it('derives sec-fetch-site from caller origin for cors requests', () => {
	// Same origin (scheme, host and effective port all match).
	const sameOrigin = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com:443/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { Origin: 'https://api.example.com', 'Sec-Fetch-Mode': 'cors' }
	})
	expect(sameOrigin['sec-fetch-site']).toBe('same-origin')

	// Sibling subdomains share the base domain.
	const sameSite = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { Origin: 'https://app.example.com', 'Sec-Fetch-Mode': 'cors' }
	})
	expect(sameSite['sec-fetch-site']).toBe('same-site')

	// A different base domain is cross-site.
	const crossSite = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { Origin: 'https://app.other.com', 'Sec-Fetch-Mode': 'cors' }
	})
	expect(crossSite['sec-fetch-site']).toBe('cross-site')

	// Same host and port but a different scheme is a different site.
	const otherScheme = buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/',
		url: new URL('https://example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { Origin: 'http://example.com', 'Sec-Fetch-Mode': 'cors' }
	})
	expect(otherScheme['sec-fetch-site']).toBe('cross-site')
})

it('keeps a caller-supplied sec-fetch-site and defaults to same-origin without origin', () => {
	const explicit = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: {
			Origin: 'https://app.other.com',
			'Sec-Fetch-Mode': 'cors',
			'Sec-Fetch-Site': 'same-site'
		}
	})
	expect(explicit['sec-fetch-site']).toBe('same-site')

	const noOrigin = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { 'Sec-Fetch-Mode': 'cors' }
	})
	expect(noOrigin['sec-fetch-site']).toBe('same-origin')
})

it('only derives sec-fetch-site for cors mode', () => {
	const h = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { Origin: 'https://app.other.com', 'Sec-Fetch-Mode': 'navigate' }
	})
	expect(h['sec-fetch-site']).toBe('same-origin')
})

it('never derives over a profile-fixed sec-fetch-site', () => {
	const profile = {
		name: 'fixed-site-test',
		tls: { ciphers: [] },
		http2: {},
		fixedHeaders: ['sec-fetch-site'],
		shapes: {
			fetch: {
				headers: {
					'User-Agent': 'FixedSite/1.0',
					Origin: '',
					'Sec-Fetch-Site': 'same-site',
					'Sec-Fetch-Mode': 'cors',
					'Sec-Fetch-Dest': 'empty'
				}
			}
		},
		headers: { 'User-Agent': 'FixedSite/1.0' }
	}
	// Origin equals the target origin, so derivation would say same-origin;
	// the fixed profile value must survive.
	const h = buildH2Headers({
		method: 'GET',
		host: 'api.example.com',
		path: '/',
		url: new URL('https://api.example.com/'),
		profile,
		kind: 'fetch',
		userHeaders: { Origin: 'https://api.example.com' }
	})
	expect(h['sec-fetch-site']).toBe('same-site')
})

it('h1 derives sec-fetch-site with the shape capitalization', () => {
	const block = buildH1Headers({
		host: 'api.example.com',
		url: new URL('https://api.example.com/'),
		profile: chrome,
		kind: 'fetch',
		userHeaders: { Origin: 'https://app.other.com', 'Sec-Fetch-Mode': 'cors' }
	})
	expect(block.split('\r\n')).toContain('Sec-Fetch-Site: cross-site')
})

it('a legacy headers-only profile is used verbatim for every kind, empty values included', () => {
	const legacy = {
		name: 'legacy-test',
		tls: { ciphers: [] },
		http2: {},
		headers: { 'User-Agent': 'Legacy/1.0', 'x-empty': '', 'sec-fetch-mode': 'navigate' }
	}
	for (const kind of ['navigate', 'link', 'form', 'fetch', 'image'] as const) {
		const h = buildH2Headers({
			method: 'GET',
			host: 'example.com',
			path: '/',
			userHeaders: {},
			profile: legacy,
			kind
		})
		// No shapes on the profile: the single set applies and empty values are sent verbatim.
		expect(Object.keys(h).slice(4), kind).toStrictEqual(['user-agent', 'x-empty', 'sec-fetch-mode'])
		expect(h['x-empty'], kind).toBe('')
	}
})

it('firefox sec-fetch-user placeholder drops unless filled, keeping its position', () => {
	const h = buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/',
		userHeaders: {},
		profile: firefox,
		kind: 'navigate'
	})
	expect(h['user-agent']).toBe(firefox.headers!['user-agent'])
	expect(h['sec-fetch-user']).toBeUndefined()

	const activated = buildH2Headers({
		method: 'GET',
		host: 'example.com',
		path: '/',
		userHeaders: { 'sec-fetch-user': '?1' },
		profile: firefox,
		kind: 'navigate'
	})
	const keys = Object.keys(activated)
	expect(activated['sec-fetch-user']).toBe('?1')
	expect(keys.indexOf('sec-fetch-user')).toBeLessThan(keys.indexOf('priority'))
})
