// Studio Durable Object — owns the hellojs client, keep-alive pool, proxy pool
// and per-request resolve pins for the hellojs REST Studio.
//
// Worker (stateless) ──stub.fetch()──▶ StudioDO (hellojs + pool) ──▶ origin
//
// The Worker is intentionally dumb: it validates nothing and only routes
// /api/meta, /api/request and /api/proxies to this DO. All policy, validation
// and timing live here.

import { DurableObject } from 'cloudflare:workers'

import request, { setPoolConfig } from '../index.ts'
import { observability } from '../lib/observability.ts'
import { getPoolConfig, pooledCount, poolStats } from '../lib/pool.ts'
import { wilsonLower } from '../lib/proxy-score.ts'
import { type ConnSummary } from '../lib/tls-summary.ts'

import roots from './root-certificates.ts'
import {
	validatePayload,
	buildRequestOptions,
	resolveStudioTarget,
	connectionFromSummary,
	type StudioRequestPayload,
	type StudioExecuteResult,
	type StudioMeta,
	DEFAULT_PROFILE,
	MAX_RESPONSE_BODY_MB
} from './studio-spec.ts'

// One named DO holds the keep-alive pool so socket reuse is deterministic across
// Worker calls. Set once per isolate.
request.udp.setUdpProvider(null)
request.setTrustedRoots(roots)
setPoolConfig({ idleMs: 60_000 })

/** One persisted proxy slot. */
interface StoredProxy {
	url: string
	authorization?: string | null
	headers?: Record<string, string> | null
	keepAlive: boolean
	success: number
	fail: number
	lastOutcome: 'ok' | 'fail' | null
	addedAt: string
}

/** Public view of one proxy slot, as returned by GET /api/proxies. */
interface ProxyView {
	url: string
	success: number
	fail: number
	score: number
	lastOutcome: 'ok' | 'fail' | null
	live: boolean
}

export interface Env {
	STUDIO_DO: DurableObjectNamespace<StudioDO>
	ALLOW_ANY_HOST?: string
	IP_LIST_URL?: string
}

export class StudioDO extends DurableObject<Env> {
	private proxies: StoredProxy[] = []

	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env)
		ctx.blockConcurrencyWhile(async () => {
			const stored = await this.ctx.storage.get<StoredProxy[]>('proxies')
			this.proxies = stored ?? []
		})
	}

	override async fetch(req: Request): Promise<Response> {
		const url = new URL(req.url)
		const path = url.pathname

		if (path === '/api/meta') {
			return this.handleMeta()
		}
		if (path === '/api/stats') {
			return this.handleStats()
		}
		if (path === '/api/request' && req.method === 'POST') {
			return this.handleRequest(req)
		}
		if (path === '/api/proxies') {
			return this.handleProxies(req)
		}
		return new Response('not found', { status: 404 })
	}

	// ------------------------------------------------------------------ meta

	private handleMeta(): Response {
		return Response.json({
			profiles: request.profiles.list(),
			defaultProfile: DEFAULT_PROFILE,
			allowedAnyHost: this.env.ALLOW_ANY_HOST === 'true',
			ipListUrl: this.env.IP_LIST_URL ?? null,
			pool: getPoolConfig(),
			limits: {
				maxRequestBodyMb: 1,
				maxResponseBodyMb: MAX_RESPONSE_BODY_MB,
				maxTimeoutMs: 120_000,
				maxHeaders: 50
			}
		} satisfies StudioMeta)
	}

	// --------------------------------------------------------------- stats

	private handleStats(): Response {
		return Response.json({ pooledSockets: pooledCount(), poolStats: poolStats() })
	}

	// --------------------------------------------------------------- request

	private async handleRequest(req: Request): Promise<Response> {
		let payload: StudioRequestPayload
		try {
			payload = validatePayload(await req.json())
		} catch (e) {
			const err = e as Error
			if (err.name === 'StudioValidationError') {
				return Response.json({ error: { code: 'EVALIDATION', message: err.message } }, { status: 400 })
			}
			return Response.json(
				{ error: { code: 'EVALIDATION', message: 'invalid request payload' } },
				{ status: 400 }
			)
		}

		const target = resolveStudioTarget(payload.url)
		if (!target.ok) {
			return Response.json(
				{ error: { code: target.status === 400 ? 'EVALIDATION' : 'EACCESS', message: target.message } },
				{ status: target.status }
			)
		}

		const { options, effective, notes } = buildRequestOptions(payload)

		// Apply timeout via an AbortController (RequestOptions has no timeout field).
		let controller: AbortController | null = null
		if (payload.timeoutMs) {
			controller = new AbortController()
			setTimeout(() => controller?.abort(), payload.timeoutMs)
			if (controller) options.signal = controller.signal
		}

		// Per-request resolve pins (curl --resolve). Isolate-global, so clear in finally.
		const resolveEntries = payload.resolve ?? []
		if (resolveEntries.length) {
			request.setResolve(resolveEntries.map((e) => `${e.host}:${e.address}`))
		}

		const t0 = Date.now()
		let headersAt: number | null = null
		let firstByteAt: number | null = null
		let endAt: number | null = null
		let endEv: unknown = null
		let errorEv: unknown = null

		const onHeadersSent = () => {
			headersAt = Date.now() - t0
		}
		const onFirstByte = () => {
			firstByteAt = Date.now() - t0
		}
		const onEnd = (ev: unknown) => {
			endAt = Date.now() - t0
			endEv = ev
		}
		const onError = (ev: unknown) => {
			errorEv = ev
		}

		observability.on('request:headersSent', onHeadersSent)
		observability.on('request:firstByte', onFirstByte)
		observability.on('request:end', onEnd)
		observability.on('request:error', onError)

		let res: Response | null = null
		let err: unknown = null

		try {
			res = await request(target.url.toString(), options)
		} catch (e) {
			err = e
		} finally {
			observability.off('request:headersSent', onHeadersSent)
			observability.off('request:firstByte', onFirstByte)
			observability.off('request:end', onEnd)
			observability.off('request:error', onError)
			request.setResolve(null)
			if (controller) controller?.abort()
		}

		const totalMs = endAt ?? (errorEv as { durationMs?: number } | null)?.durationMs ?? Date.now() - t0
		const ttfbMs = firstByteAt ?? totalMs
		const headersMs = headersAt ?? ttfbMs
		const queueMs = headersMs
		const downloadMs = Math.max(0, totalMs - ttfbMs)

		const timing = {
			queueMs,
			headersMs,
			ttfbMs,
			downloadMs,
			totalMs
		}

		// Connection summary from the observability end event (best effort).
		const connSummary = (endEv as { tls?: ConnSummary | null } | null)?.tls ?? null
		const connection = connectionFromSummary(connSummary ?? {})

		// Read and cap the response body.
		let response: StudioExecuteResult['response'] = null
		let error: StudioExecuteResult['error'] = null

		if (err) {
			const code =
				typeof err === 'object' && err !== null && 'code' in err
					? String((err as { code: unknown }).code)
					: 'ERR_UNKNOWN'
			error = { code, message: err instanceof Error ? err.message : String(err) }
		} else if (res) {
			response = await this.readResponse(res)
		}

		const result: StudioExecuteResult = {
			request: effective,
			response,
			timing,
			connection,
			notes,
			error
		}
		return Response.json(result)
	}

	// --------------------------------------------------------------- proxies

	private async handleProxies(req: Request): Promise<Response> {
		switch (req.method) {
			case 'GET': {
				return Response.json(this.proxyViews())
			}
			case 'POST': {
				const body = await safeJson(req)
				const b = body as Record<string, unknown> | null
				if (!b || typeof b !== 'object' || !b.url) {
					return Response.json(
						{ error: { code: 'EVALIDATION', message: 'proxy url is required' } },
						{ status: 400 }
					)
				}
				const added = await this.addProxy({
					url: String(b.url),
					authorization: (b.authorization as string | null) ?? null,
					headers: (b.headers as Record<string, string> | null) ?? null,
					keepAlive: b.keepAlive === undefined ? true : Boolean(b.keepAlive)
				})
				return Response.json({ added, proxies: this.proxyViews() })
			}
			case 'PUT': {
				const body = await safeJson(req)
				const b = body as Record<string, unknown> | null
				const list = b && b.proxies && Array.isArray(b.proxies) ? b.proxies : []
				const normalized: StoredProxy[] = []
				for (const entry of list) {
					if (!entry || typeof entry !== 'object') continue
					const e = entry as Record<string, unknown>
					if (!e.url) continue
					normalized.push({
						url: String(e.url),
						authorization: (e.authorization as string | null) ?? null,
						headers: (e.headers as Record<string, string> | null) ?? null,
						keepAlive: e.keepAlive === undefined ? true : Boolean(e.keepAlive),
						success: 0,
						fail: 0,
						lastOutcome: null,
						addedAt: new Date().toISOString()
					})
				}
				await this.saveProxies(normalized)
				return Response.json({ proxies: this.proxyViews() })
			}
			case 'DELETE': {
				const body = await safeJson(req)
				const b = body as Record<string, unknown> | null
				const url = b && b.url ? String(b.url) : null
				if (!url) {
					return Response.json(
						{ error: { code: 'EVALIDATION', message: 'url is required' } },
						{ status: 400 }
					)
				}
				const removed = this.proxies.some((p) => p.url === url)
				this.proxies = this.proxies.filter((p) => p.url !== url)
				await this.saveProxies(this.proxies)
				return Response.json({ removed, proxies: this.proxyViews() })
			}
			default: {
				return new Response('method not allowed', { status: 405 })
			}
		}
	}

	private proxyViews(): ProxyView[] {
		return this.proxies.map((p) => {
			const n = p.success + p.fail
			const score = n <= 0 ? 0.5 : wilsonLower(p.success, p.fail)
			return {
				url: p.url,
				success: p.success,
				fail: p.fail,
				score: Number(score.toFixed(4)),
				lastOutcome: p.lastOutcome,
				live: p.lastOutcome !== 'fail'
			}
		})
	}

	private async addProxy(input: {
		url: string
		authorization: string | null
		headers: Record<string, string> | null
		keepAlive: boolean
	}): Promise<StoredProxy> {
		const existing = this.proxies.find((p) => p.url === input.url)
		const now = new Date().toISOString()
		const entry: StoredProxy = {
			url: input.url,
			authorization: input.authorization,
			headers: input.headers,
			keepAlive: input.keepAlive,
			success: existing?.success ?? 0,
			fail: existing?.fail ?? 0,
			lastOutcome: existing?.lastOutcome ?? null,
			addedAt: existing?.addedAt ?? now
		}
		if (!existing) this.proxies.push(entry)
		else Object.assign(existing, entry)
		await this.saveProxies(this.proxies)
		return entry
	}

	private async saveProxies(proxies: StoredProxy[]): Promise<void> {
		this.proxies = proxies
		await this.ctx.storage.put('proxies', proxies)
	}

	// ------------------------------------------------------------------ body

	private async readResponse(res: Response): Promise<StudioExecuteResult['response']> {
		const contentType = res.headers.get('content-type') ?? null
		const maxBytes = MAX_RESPONSE_BODY_MB * 1024 * 1024

		const chunks: Buffer[] = []
		let total = 0
		let truncated = false

		if (res.body) {
			const reader = res.body.getReader()
			while (true) {
				const { done, value } = await reader.read()
				if (done) break
				if (!truncated) {
					chunks.push(Buffer.from(value!))
					total += value!.byteLength
					if (total > maxBytes) truncated = true
				}
			}
			reader.releaseLock()
		}

		const raw = Buffer.concat(chunks)
		const { body, encoding } = decodeBody(raw, contentType, truncated)

		return {
			status: res.status,
			statusText: res.statusText,
			headers: [...res.headers.entries()],
			body,
			encoding,
			bytes: raw.byteLength,
			truncated
		}
	}
}

function decodeBody(
	raw: Buffer,
	contentType: string | null,
	truncated: boolean
): { body: string; encoding: 'text' | 'json' | 'base64' } {
	const ct = contentType ?? ''
	const isJson = ct.includes('application/json') || ct.includes('+json')
	const isText =
		ct.startsWith('text/') ||
		isJson ||
		ct.includes('+xml') ||
		ct.includes('application/xml') ||
		ct.includes('application/javascript')

	// Binary indicator: NUL bytes in the first kilobyte.
	let hasNul = false
	const sample = raw.slice(0, Math.min(raw.byteLength, 1024))
	for (let i = 0; i < sample.length; i++) {
		if (sample[i] === 0) {
			hasNul = true
			break
		}
	}

	if (isJson) {
		return { body: raw.toString('utf8'), encoding: 'json' }
	}
	if (!isText && hasNul) {
		return { body: raw.toString('base64'), encoding: 'base64' }
	}
	return { body: raw.toString('utf8'), encoding: 'text' }
}

async function safeJson(req: Request): Promise<unknown> {
	try {
		return await req.json()
	} catch {
		return null
	}
}
