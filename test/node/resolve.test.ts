// Host → address pinning at the socket level, now per-request via `options.resolve`.
// The URL keeps its name for SNI, certificate validation, :authority and pooling;
// only the TCP/QUIC dial target moves to the `ip` (+ optional `port`) in `resolve`.
// These cases need real loopback TLS servers and UDP, so they live in the node project.

import { execSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as http2 from 'node:http2'
import * as os from 'node:os'
import * as path from 'node:path'
import * as tls from 'node:tls'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import request, { setProxyPool } from '../../index.ts'
import { setResolverForTests } from '../../lib/dns-cache.ts'
import * as udp from '../../lib/h3/udp.ts'
import { setTrustedRoots } from '../../lib/tls/cert-validate.ts'
import { rejection } from '../helpers/errors.ts'
import { listenOnLoopback } from '../helpers/tcp.ts'

import type { UdpSocket } from '../../lib/h3/udp.ts'
import type { Server } from 'node:net'

function genCert(names: string[]): { key: Buffer; cert: Buffer; pem: string } {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hjres-'))
	const k = path.join(dir, 'k.pem')
	const c = path.join(dir, 'c.pem')
	try {
		const san = names.map((name) => `DNS:${name}`).join(',')
		execSync(
			`openssl req -x509 -nodes -newkey rsa:2048 -keyout ${k} -out ${c} -days 1 -subj "/CN=${names[0]}" -addext "subjectAltName=${san}" 2>/dev/null`
		)
		return { key: fs.readFileSync(k), cert: fs.readFileSync(c), pem: fs.readFileSync(c, 'utf8') }
	} finally {
		fs.rmSync(dir, { recursive: true, force: true })
	}
}

interface Origin {
	port: number
	pem: string
	sni: string[]
	connections: number
	close: () => Promise<void>
}

/** An h2 TLS origin on loopback that records the SNI of every handshake and answers `body`. */
async function startOrigin(
	names: string[],
	handler: (stream: http2.ServerHttp2Stream, headers: http2.IncomingHttpHeaders) => void
): Promise<Origin> {
	const { key, cert, pem } = genCert(names)
	const server = http2.createSecureServer({ key, cert })
	const sni: string[] = []
	let connections = 0
	server.on('secureConnection', (socket) => {
		sni.push(socket.servername)
		connections += 1
	})
	server.on('stream', handler)
	const port = await listenOnLoopback(server as unknown as Server)
	return {
		port,
		pem,
		sni,
		get connections() {
			return connections
		},
		close: () =>
			new Promise<void>((resolve) => {
				server.close(() => resolve())
			})
	}
}

function h2Body(body: string): (stream: http2.ServerHttp2Stream) => void {
	return (stream) => {
		stream.respond({ ':status': 200, 'content-type': 'text/plain' })
		stream.end(body)
	}
}

describe('resolve pins the dial target', () => {
	beforeEach(() => {
		// HTTP/3 is raced on Node by default; these cases are about the TCP pin unless a case
		// installs its own UDP provider.
		udp.setUdpProvider(null)
	})

	afterEach(() => {
		setResolverForTests(null)
		setTrustedRoots(tls.rootCertificates)
		setProxyPool()
	})

	it('dials the pinned address and keeps the name for SNI and the response URL', async () => {
		const origin = await startOrigin(['pinned.test'], h2Body('pinned'))
		try {
			const res = await request(`https://pinned.test:${origin.port}/`, {
				resolve: { ip: '127.0.0.1' },
				verifyTLS: false
			})
			expect(await res.text()).toBe('pinned')
			expect(res.url).toBe(`https://pinned.test:${origin.port}/`)
			expect(origin.sni).toEqual(['pinned.test'])
		} finally {
			await origin.close()
		}
	})

	it('never resolves a pinned host through DNS', async () => {
		const origin = await startOrigin(['pinned.test'], h2Body('pinned'))
		setResolverForTests(async (hostname) => {
			throw Object.assign(new Error(`unexpected DNS lookup for ${hostname}`), {
				code: 'ENOTFOUND'
			})
		})
		try {
			// The pinned request never looks up pinned.test.
			const pinned = await request(`https://pinned.test:${origin.port}/`, {
				resolve: { ip: '127.0.0.1' },
				verifyTLS: false
			})
			expect(await pinned.text()).toBe('pinned')

			// Control: the resolver really is armed, so an unpinned host cannot be dialled.
			const error = await rejection(request(`https://unpinned.test:${origin.port}/`, { verifyTLS: false }))
			expect(error.message).toMatch(/unexpected DNS lookup for unpinned\.test/)
		} finally {
			await origin.close()
		}
	})

	it('validates the certificate against the name, not the pinned address', async () => {
		const origin = await startOrigin(['secure.test'], h2Body('secure'))
		setTrustedRoots([origin.pem])
		try {
			// Same pinned address, cert matches secure.test.
			const ok = await request(`https://secure.test:${origin.port}/`, {
				resolve: { ip: '127.0.0.1' }
			})
			expect(await ok.text()).toBe('secure')

			// Same address, same certificate, different name: only the hostname check can fail.
			const error = await rejection(
				request(`https://wrong.test:${origin.port}/`, {
					resolve: { ip: '127.0.0.1' }
				})
			)
			expect(error.code).toBe('ECERTVALIDATION')
			expect(error.message).toMatch(/hostname/)
		} finally {
			await origin.close()
		}
	})

	it('keeps the pin on a same-host redirect', async () => {
		let port = 0
		const origin = await startOrigin(['first.test'], (stream, headers) => {
			if (headers[':path'] === '/start') {
				stream.respond({ ':status': 302, location: `https://first.test:${port}/end` })
				stream.end()
				return
			}
			stream.respond({ ':status': 200, 'content-type': 'text/plain' })
			stream.end('end')
		})
		port = origin.port
		try {
			const res = await request(`https://first.test:${origin.port}/start`, {
				resolve: { ip: '127.0.0.1' },
				verifyTLS: false
			})
			expect(await res.text()).toBe('end')
			expect(res.url).toBe(`https://first.test:${origin.port}/end`)
			// Same host → h2 connection reused, one TLS handshake/SNI.
			expect(origin.sni).toEqual(['first.test'])
		} finally {
			await origin.close()
		}
	})

	it('drops the pin on a cross-host redirect', async () => {
		let port = 0
		const origin = await startOrigin(['first.test', 'other.test'], (stream, headers) => {
			if (headers[':path'] === '/start') {
				stream.respond({ ':status': 302, location: `https://other.test:${port}/end` })
				stream.end()
				return
			}
			stream.respond({ ':status': 200, 'content-type': 'text/plain' })
			stream.end('end')
		})
		port = origin.port
		setResolverForTests(async (hostname) => {
			if (hostname === 'other.test') return [{ address: '127.0.0.1', family: 4 }]
			throw Object.assign(new Error(`unexpected DNS lookup for ${hostname}`), {
				code: 'ENOTFOUND'
			})
		})
		try {
			const res = await request(`https://first.test:${origin.port}/start`, {
				resolve: { ip: '127.0.0.1' },
				verifyTLS: false
			})
			expect(await res.text()).toBe('end')
			expect(res.url).toBe(`https://other.test:${origin.port}/end`)
			// Hop 1 pins first.test; hop 2 to other.test drops the pin and resolves via DNS.
			expect(origin.sni).toEqual(['first.test', 'other.test'])
		} finally {
			await origin.close()
		}
	})

	it('dials resolve.port on every same-host hop, not the URL port', async () => {
		const urlServer = await startOrigin(['port.test'], h2Body('url-port'))
		const pinServer = await startOrigin(['port.test'], h2Body('pin-port'))
		try {
			const res = await request(`https://port.test:${urlServer.port}/start`, {
				resolve: { ip: '127.0.0.1', port: pinServer.port },
				verifyTLS: false
			})
			expect(await res.text()).toBe('pin-port')
			expect(urlServer.connections).toBe(0) // both hops dialled pinServer.port
			expect(pinServer.connections).toBeGreaterThan(0)
		} finally {
			await urlServer.close()
			await pinServer.close()
		}
	})

	it('keeps pinned and unpinned sockets in separate pool buckets', async () => {
		setResolverForTests(async () => [{ address: '127.0.0.1', family: 4 }])
		const origin = await startOrigin(['pooled.test'], h2Body('pooled'))
		const get = async (resolve: { ip: string } | null) => {
			const res = await request(`https://pooled.test:${origin.port}/`, {
				...(resolve ? { resolve } : {}),
				verifyTLS: false
			})
			return res.text()
		}
		try {
			expect(await get({ ip: '127.0.0.1' })).toBe('pooled')
			expect(origin.connections, 'pinned request opened one socket').toBe(1)

			// Same origin, reached through DNS instead of the pin: different dial target,
			// so the pinned socket must not answer for it.
			expect(await get(null)).toBe('pooled')
			expect(origin.connections, 'unpinned request opens its own socket').toBe(2)

			// The pinned bucket is still live and is reused.
			expect(await get({ ip: '127.0.0.1' })).toBe('pooled')
			expect(origin.connections, 'the pinned socket was pooled').toBe(2)
		} finally {
			await origin.close()
		}
	})

	it('rejects a pinned host combined with a caller-supplied proxy', async () => {
		const error = await rejection(
			request('https://pinned.test/', {
				resolve: { ip: '127.0.0.1' },
				proxy: { url: 'http://127.0.0.1:9' }
			})
		)
		expect(error.code).toBe('EBADOPTS')
		expect(error.message).toMatch(/cannot be combined with a proxy/)
	})

	it('sends the QUIC Initial packet to the pinned address', async () => {
		const sent: { address: string; port: number }[] = []
		const blackHole: UdpSocket = {
			destroyed: false,
			on() {},
			bind(_port, callback) {
				queueMicrotask(callback)
			},
			send(_buf, port, host) {
				sent.push({ address: host, port })
			},
			close() {}
		}
		udp.setUdpProvider(() => blackHole)
		setResolverForTests(async (hostname) => {
			throw new Error(`unexpected DNS lookup for ${hostname}`)
		})
		// Nothing listens on TCP/UDP port 1: TCP fails fast and QUIC ends on its 2s budget, but
		// not before the pinned destination has received Initial packets.
		const error = await rejection(
			request('https://h3.test:1/', {
				resolve: { ip: '127.0.0.1' },
				verifyTLS: false
			})
		)
		expect(error).toBeTruthy()
		expect(sent.length).toBeGreaterThan(0)
		expect(sent.every((packet) => packet.address === '127.0.0.1' && packet.port === 1)).toBe(true)
	})

	it('dials a domain ip as-is and keeps the URL host for SNI', async () => {
		const origin = await startOrigin(['origin.test'], (stream, headers) => {
			stream.respond({ ':status': 200, 'content-type': 'text/plain' })
			stream.end('dialed:' + String(headers[':authority'] ?? ''))
		})
		setResolverForTests(async (hostname) => {
			if (hostname === 'dial.test') return [{ address: '127.0.0.1', family: 4 }]
			throw Object.assign(new Error(`unexpected DNS lookup for ${hostname}`), {
				code: 'ENOTFOUND'
			})
		})
		try {
			const res = await request(`https://origin.test:${origin.port}/`, {
				resolve: { ip: 'dial.test' },
				verifyTLS: false
			})
			expect(await res.text()).toContain('dialed:origin.test')
			expect(origin.sni).toEqual(['origin.test'])
		} finally {
			await origin.close()
		}
	})

	it('a resolved request never auto-selects or reroutes through a pool proxy', async () => {
		setProxyPool([{ url: 'http://127.0.0.1:9' }])
		setResolverForTests(async (hostname) => {
			throw Object.assign(new Error(`unexpected DNS lookup for ${hostname}`), {
				code: 'ENOTFOUND'
			})
		})
		const origin = await startOrigin(['directed.test'], h2Body('pinned'))
		try {
			const res = await request(`https://directed.test:${origin.port}/`, {
				resolve: { ip: '127.0.0.1' },
				verifyTLS: false
			})
			expect(await res.text()).toBe('pinned')
			expect(origin.connections).toBe(1) // direct dial to the pin; the proxy pool was never consulted
		} finally {
			await origin.close()
		}
	})
})
