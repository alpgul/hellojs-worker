import { env } from 'cloudflare:workers'
import { describe, expect, it } from 'vitest'

import { type Env } from '../../examples/connection-do.ts'

const bindings = env as unknown as Env

async function json<T = Record<string, unknown>>(
	stub: DurableObjectStub,
	path: string,
	init?: RequestInit
): Promise<T> {
	const res = await stub.fetch(`http://do${path}`, init ?? { method: 'GET' })
	expect(res.status).toBe(200)
	return (await res.json()) as T
}

type ProxyView = {
	url: string
	score: number
	success: number
	fail: number
	lastOutcome: string | null
	live: boolean
}

describe('StudioDO', () => {
	it('returns meta with profiles, limits and pool config', async () => {
		const stub = bindings.STUDIO_DO.getByName('meta')
		const meta = await json(stub, '/api/meta')

		expect(Array.isArray(meta.profiles)).toBe(true)
		expect(meta.profiles).toContain('chrome147-mac')
		expect(meta.defaultProfile).toBe('chrome147-mac')
		expect(meta.allowedAnyHost).toBe(true)
		expect(meta.limits).toEqual({
			maxRequestBodyMb: 1,
			maxResponseBodyMb: 2,
			maxTimeoutMs: 120_000,
			maxHeaders: 50
		})
		expect(meta.pool).toEqual({ maxSockets: 16, maxPerOrigin: 1, idleMs: 60_000 })
	})

	it('reports pool stats', async () => {
		const stub = bindings.STUDIO_DO.getByName('stats')
		const stats = await json(stub, '/api/stats')
		expect(stats).toHaveProperty('pooledSockets')
		expect(stats).toHaveProperty('poolStats')
		expect(stats.poolStats).toEqual({ pooled: 0, created: 0, hits: 0 })
	})

	it('starts with an empty proxy pool', async () => {
		const stub = bindings.STUDIO_DO.getByName('proxies-empty')
		const proxies = await json<ProxyView[]>(stub, '/api/proxies')
		expect(proxies).toEqual([])
	})

	it('adds, lists and removes proxies', async () => {
		const stub = bindings.STUDIO_DO.getByName('proxies-crud')

		const add = await stub.fetch(`http://do/api/proxies`, {
			method: 'POST',
			body: JSON.stringify({ url: 'http://proxy:8080', authorization: 'Bearer x', keepAlive: true })
		})
		expect(add.status).toBe(200)

		const list = await json<ProxyView[]>(stub, '/api/proxies')
		expect(list.length).toBe(1)
		expect(list[0].url).toBe('http://proxy:8080')
		expect(list[0].score).toBe(0.5)
		expect(list[0].live).toBe(true)

		const del = await stub.fetch(`http://do/api/proxies`, {
			method: 'DELETE',
			body: JSON.stringify({ url: 'http://proxy:8080' })
		})
		expect(del.status).toBe(200)

		const list2 = await json<ProxyView[]>(stub, '/api/proxies')
		expect(list2).toEqual([])
	})

	it('replaces the whole pool via PUT', async () => {
		const stub = bindings.STUDIO_DO.getByName('proxies-put')

		await stub.fetch(`http://do/api/proxies`, {
			method: 'POST',
			body: JSON.stringify({ url: 'http://proxy:8080' })
		})
		await stub.fetch(`http://do/api/proxies`, {
			method: 'POST',
			body: JSON.stringify({ url: 'http://proxy:9090' })
		})

		const replaced = await stub.fetch(`http://do/api/proxies`, {
			method: 'PUT',
			body: JSON.stringify({ proxies: [{ url: 'http://proxy:7070' }] })
		})
		expect(replaced.status).toBe(200)

		const list = await json<ProxyView[]>(stub, '/api/proxies')
		expect(list.map((p) => p.url)).toEqual(['http://proxy:7070'])
	})

	it('rejects proxy add without url', async () => {
		const stub = bindings.STUDIO_DO.getByName('proxies-bad')
		const res = await stub.fetch(`http://do/api/proxies`, {
			method: 'POST',
			body: JSON.stringify({})
		})
		expect(res.status).toBe(400)
	})

	it('returns 404 for unknown routes', async () => {
		const stub = bindings.STUDIO_DO.getByName('notfound')
		const res = await stub.fetch(`http://do/api/nope`)
		expect(res.status).toBe(404)
	})
})
