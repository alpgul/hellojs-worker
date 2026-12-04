// hellojs REST Studio Worker.
//
// Routes:
//   /api/meta        — profiles, limits, pool config
//   /api/request     — execute one hellojs request (forwarded to the Studio DO)
//   /api/proxies     — proxy pool CRUD (forwarded to the Studio DO)
//   /api/ip-list     — fetch + parse https://zip.cm.edu.kg/all.txt (native fetch, cached)
//   everything else  — static UI assets (examples/ui), served by Workers Static Assets
//
// The Worker is stateless and imports no TLS code. Every outbound request is
// forwarded to the Studio Durable Object, which owns the keep-alive pool.

import { StudioDO, type Env } from './connection-do.ts'

// Wrangler discovers the Durable Object class from the Worker's main module.
export { StudioDO }

const API_PREFIX = '/api/'
const IP_LIST_TTL_MS = 10 * 60 * 1000

// In-memory cache for the IP list, per isolate.
let ipListCache: { data: unknown; fetchedAt: number } | null = null

async function ipListHandler(request: Request, env: Env): Promise<Response> {
	const url = new URL(request.url)
	const refresh = url.searchParams.get('refresh') === '1'
	const source = env.IP_LIST_URL ?? 'https://zip.cm.edu.kg/all.txt'

	const now = Date.now()
	if (!refresh && ipListCache && now - ipListCache.fetchedAt < IP_LIST_TTL_MS) {
		return Response.json({ ...(ipListCache.data as object), cached: true })
	}

	let text: string
	try {
		const res = await fetch(source, { headers: { accept: 'text/plain' } })
		if (!res.ok) throw new Error(`HTTP ${res.status}`)
		text = await res.text()
	} catch (e) {
		// Serve stale cache if we have it, otherwise fail.
		if (ipListCache) {
			return Response.json({ ...(ipListCache.data as object), cached: true, stale: true }, { status: 200 })
		}
		return Response.json(
			{ error: { code: 'EFETCH', message: e instanceof Error ? e.message : String(e) } },
			{ status: 502 }
		)
	}

	const { parseIpList, countryStats } = await import('./ip-list.ts')
	const entries = parseIpList(text)
	const data = {
		source,
		fetchedAt: new Date(now).toISOString(),
		cached: false,
		stale: false,
		totalLines: text.split(/\r?\n/).length,
		entries,
		countries: countryStats(entries)
	}
	ipListCache = { data, fetchedAt: now }
	return Response.json(data)
}

export default {
	async fetch(req: Request, env: Env): Promise<Response> {
		const path = new URL(req.url).pathname

		if (path === '/api/ip-list') {
			return ipListHandler(req, env)
		}

		if (path.startsWith(API_PREFIX)) {
			const stub = env.STUDIO_DO.getByName('studio')
			return stub.fetch(req)
		}

		// Static assets handle everything else (SPA fallback via wrangler.jsonc).
		return new Response('not found', { status: 404 })
	}
} satisfies ExportedHandler<Env>
