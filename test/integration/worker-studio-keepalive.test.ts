// End-to-end proof that the Studio Durable Object keeps hellojs' keep-alive pool alive.
// Run `npm run example` first, then point WORKER_URL at that local wrangler dev instance.
// Live origin latency is jittery, so assertions read the cumulative pool counters, not timings.

import { describe, expect, it } from 'vitest'

const WORKER_URL = process.env.WORKER_URL ?? 'http://127.0.0.1:8787'
const TARGET = process.env.KEEPALIVE_TARGET ?? 'https://httpbingo.org/get'

async function stats(): Promise<{
	pooledSockets: number
	poolStats: { pooled: number; created: number; hits: number }
}> {
	const res = await fetch(`${WORKER_URL}/api/stats`, { signal: AbortSignal.timeout(30_000) })
	expect(res.status).toBe(200)
	return await res.json()
}

async function requestOnce(): Promise<{ status: number; ok: boolean }> {
	const res = await fetch(`${WORKER_URL}/api/request`, {
		method: 'POST',
		signal: AbortSignal.timeout(90_000),
		body: JSON.stringify({
			url: TARGET,
			method: 'GET',
			headers: [],
			body: null,
			bodyType: 'none',
			profile: 'chrome147-mac',
			keepalive: true,
			redirect: 'follow',
			verifyTLS: true
		})
	})
	expect(res.status).toBe(200)
	const body = (await res.json()) as { response?: { status?: number } | null; error?: unknown }
	return { status: body.response?.status ?? -1, ok: !body.error }
}

describe('hellojs keep-alive in the Studio DO', () => {
	it('reuses one connection for two requests to the same origin', async () => {
		const before = await stats()

		const r1 = await requestOnce()
		expect(r1.ok).toBe(true)

		const after1 = await stats()
		const opened1 = after1.poolStats.created - before.poolStats.created
		expect(opened1).toBeGreaterThanOrEqual(1)

		const r2 = await requestOnce()
		expect(r2.ok).toBe(true)

		const after2 = await stats()
		const hits2 = after2.poolStats.hits - after1.poolStats.hits
		expect(hits2).toBeGreaterThanOrEqual(1)
	}, 120_000)
})
