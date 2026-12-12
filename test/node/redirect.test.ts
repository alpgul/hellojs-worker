// Redirect handling: cross-origin credential stripping, same-origin retention, and method/body
// downgrade (303 -> GET, and POST -> GET on 301/302) per RFC 9110 §15.4 / browser behavior.

import { execSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as http2 from 'node:http2'
import * as os from 'node:os'
import * as path from 'node:path'

import { expect, it } from 'vitest'

import request from '../../index.ts'
import { listenOnLoopback } from '../helpers/tcp.ts'

import type { IncomingHttpHeaders } from 'node:http2'

function genServerCert(): { key: Buffer; cert: Buffer } {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hjrd-'))
	const k = path.join(dir, 'k.pem'),
		c = path.join(dir, 'c.pem')
	try {
		// Fixed tmpdir paths, no user input reaches the shell string.
		execSync(
			`openssl req -x509 -nodes -newkey rsa:2048 -keyout ${k} -out ${c} -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null`
		)
		return { key: fs.readFileSync(k), cert: fs.readFileSync(c) }
	} finally {
		fs.rmSync(dir, { recursive: true, force: true })
	}
}

interface Harness {
	server: http2.Http2SecureServer
	port: number
}
type StreamHandler = (stream: http2.ServerHttp2Stream, headers: IncomingHttpHeaders, body: string) => void

async function startServer(onReq: StreamHandler): Promise<Harness> {
	const { key, cert } = genServerCert()
	const server = http2.createSecureServer({ key, cert })
	server.on('stream', (stream, headers) => {
		let body = ''
		stream.on('data', (c) => {
			body += c
		})
		stream.on('end', () => onReq(stream, headers, body))
		stream.on('error', () => {
			/* the client half-closes; nothing to report */
		})
	})
	return { server, port: await listenOnLoopback(server) }
}

// What the server side of a test saw, recorded from inside the stream callback. A holder object
// rather than a `let`, because TS control flow cannot see an assignment that happens in a
// callback and would narrow the variable back to its initial null at the read.
interface Seen {
	headers?: IncomingHttpHeaders
	body?: string
}

it('cross-origin redirect strips Authorization and Cookie', async () => {
	const landed: Seen = {}
	const target = await startServer((stream, h) => {
		landed.headers = h
		stream.respond({ ':status': 200 })
		stream.end('landed')
	})
	const origin = await startServer((stream) => {
		stream.respond({ ':status': 302, location: `https://127.0.0.1:${target.port}/landing` })
		stream.end()
	})
	try {
		const res = await request(`https://127.0.0.1:${origin.port}/`, {
			headers: { authorization: 'Bearer secret', cookie: 'sid=abc' },
			verifyTLS: false
		})
		expect(await res.text()).toBe('landed')
		expect(landed.headers?.authorization, 'Authorization must not cross origins').toBeUndefined()
		expect(landed.headers?.cookie, 'Cookie must not cross origins').toBeUndefined()
	} finally {
		origin.server.close()
		target.server.close()
	}
}, 10_000)

it('same-origin redirect keeps Authorization', async () => {
	const next: Seen = {}
	const s = await startServer((stream, h) => {
		if (h[':path'] === '/start') {
			stream.respond({ ':status': 302, location: '/next' })
			stream.end()
		} else {
			next.headers = h
			stream.respond({ ':status': 200 })
			stream.end('ok')
		}
	})
	try {
		await request(`https://127.0.0.1:${s.port}/start`, {
			headers: { authorization: 'Bearer secret' },
			verifyTLS: false
		})
		expect(next.headers?.authorization, 'Authorization should follow a same-origin redirect').toBe('Bearer secret')
	} finally {
		s.server.close()
	}
}, 10_000)

it('303 downgrades POST to a bodyless GET', async () => {
	const done: Seen = {}
	const s = await startServer((stream, h, body) => {
		if (h[':path'] === '/submit') {
			stream.respond({ ':status': 303, location: '/done' })
			stream.end()
		} else {
			done.headers = h
			done.body = body
			stream.respond({ ':status': 200 })
			stream.end('done')
		}
	})
	try {
		await request(`https://127.0.0.1:${s.port}/submit`, {
			method: 'POST',
			body: 'payload=1',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			verifyTLS: false
		})
		expect(done.headers?.[':method'], '303 must redirect as GET').toBe('GET')
		expect(done.body, 'redirected GET must carry no body').toBe('')
		expect(done.headers?.['content-type'], 'body-framing headers should be dropped').toBeUndefined()
	} finally {
		s.server.close()
	}
}, 10_000)

it('a form POST redirected with 303 switches to the after-form shape and keeps it', async () => {
	const landed: Seen = {}
	const s = await startServer((stream, h) => {
		if (h[':path'] === '/submit') {
			stream.respond({ ':status': 303, location: '/step' })
			stream.end()
		} else if (h[':path'] === '/step') {
			stream.respond({ ':status': 302, location: '/done' })
			stream.end()
		} else {
			landed.headers = h
			stream.respond({ ':status': 200 })
			stream.end('done')
		}
	})
	try {
		await request(`https://127.0.0.1:${s.port}/submit`, {
			method: 'POST',
			body: 'a=1',
			kind: 'form',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				'sec-fetch-user': '?1'
			},
			profile: 'chrome147-mac',
			verifyTLS: false
		})
		expect(landed.headers?.[':method'], 'after-form hop must be a GET').toBe('GET')
		expect(landed.headers?.['cache-control'], 'after-form shape is sticky across a second hop').toBe('max-age=0')
		expect(landed.headers?.['sec-fetch-user'], 'a caller ?1 keeps its shape position').toBe('?1')
		expect(landed.headers?.['content-type'], 'downgrade drops body framing').toBeUndefined()
	} finally {
		s.server.close()
	}
}, 10_000)

it('a form POST redirected with 307 keeps the form shape', async () => {
	const landed: Seen = {}
	const s = await startServer((stream, h, body) => {
		if (h[':path'] === '/submit') {
			stream.respond({ ':status': 307, location: '/again' })
			stream.end()
		} else {
			landed.headers = h
			landed.body = body
			stream.respond({ ':status': 200 })
			stream.end('ok')
		}
	})
	try {
		await request(`https://127.0.0.1:${s.port}/submit`, {
			method: 'POST',
			body: 'a=1',
			kind: 'form',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			profile: 'chrome147-mac',
			verifyTLS: false
		})
		expect(landed.headers?.[':method'], '307 preserves the method').toBe('POST')
		expect(landed.headers?.['content-type']).toBe('application/x-www-form-urlencoded')
		expect(landed.headers?.['cache-control'], 'form shape keeps Cache-Control').toBe('max-age=0')
		expect(landed.body).toBe('a=1')
	} finally {
		s.server.close()
	}
}, 10_000)

it('a followed navigation switches to the redirect header order', async () => {
	const landed: Seen = {}
	const s = await startServer((stream, h) => {
		if (h[':path'] === '/start') {
			stream.respond({ ':status': 302, location: '/next' })
			stream.end()
		} else {
			landed.headers = h
			stream.respond({ ':status': 200 })
			stream.end('ok')
		}
	})
	try {
		await request(`https://127.0.0.1:${s.port}/start`, {
			kind: 'navigate',
			profile: 'chrome147-mac',
			verifyTLS: false
		})
		const names = Object.keys(landed.headers ?? {})
		// Before a redirect the client hints precede Sec-Fetch-*; in the redirect order they follow.
		expect(names.indexOf('sec-fetch-dest'), JSON.stringify(names)).toBeLessThan(names.indexOf('sec-ch-ua'))
		expect(names.indexOf('upgrade-insecure-requests')).toBeLessThan(names.indexOf('user-agent'))
	} finally {
		s.server.close()
	}
}, 10_000)

it('derives sec-fetch-site per hop from the caller Origin', async () => {
	const first: Seen = {}
	const second: Seen = {}
	const target = await startServer((stream, h) => {
		second.headers = h
		stream.respond({ ':status': 200 })
		stream.end('ok')
	})
	const origin = await startServer((stream, h) => {
		first.headers = h
		stream.respond({ ':status': 302, location: `https://127.0.0.1:${target.port}/next` })
		stream.end()
	})
	try {
		await request(`https://127.0.0.1:${origin.port}/start`, {
			headers: { origin: `https://127.0.0.1:${origin.port}`, 'sec-fetch-mode': 'cors' },
			verifyTLS: false
		})
		expect(first.headers?.['sec-fetch-site'], 'the first hop is exactly the Origin').toBe('same-origin')
		expect(second.headers?.['sec-fetch-site'], 'same host, different port is same-site').toBe('same-site')
	} finally {
		origin.server.close()
		target.server.close()
	}
}, 10_000)

it('an unknown kind is rejected before a socket opens', async () => {
	await expect(request('https://127.0.0.1:1/', { kind: 'bogus' as never })).rejects.toMatchObject({
		code: 'EBADOPTS'
	})
})
