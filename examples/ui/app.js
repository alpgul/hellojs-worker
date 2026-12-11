import { initStore, addEntry, getEntries, deleteEntry, clearEntries, makeEntry } from './store.js'

// --------------------------------------------------------------------------- state

const state = {
	// request builder
	method: 'GET',
	url: '',
	headers: [],
	params: [],
	body: '',
	bodyType: 'none',
	profile: 'chrome147-mac',
	kind: '',
	keepalive: true,
	redirect: 'follow',
	verifyTLS: true,
	timeoutMs: '',
	retryLimit: '0',
	proxy: { mode: 'direct', url: '', authorization: '', headers: '', keepAlive: true },
	resolve: null,

	// response
	result: null,
	loading: false,

	// proxy pool cache
	_proxyCache: [],

	// history
	history: [],
	historySearch: '',

	// ip pool
	ipEntries: [],
	ipCountry: 'all',
	ipSearch: '',
	ipOffset: 0,
	ipPageSize: 200,
	ipLoading: false,
	ipError: null
}

// --------------------------------------------------------------------------- elements

const els = {
	method: document.getElementById('method'),
	url: document.getElementById('url'),
	send: document.getElementById('send'),
	statusChip: document.getElementById('status-chip'),
	statusBar: document.getElementById('status-bar'),
	statusPill: document.getElementById('status-pill'),
	statusTime: document.getElementById('status-time'),
	statusBytes: document.getElementById('status-bytes'),
	statusProto: document.getElementById('status-proto'),
	statusTls: document.getElementById('status-tls'),

	bodyType: document.getElementById('bodyType'),
	body: document.getElementById('body'),
	formatJson: document.getElementById('format-json'),
	validateJson: document.getElementById('validate-json'),

	profile: document.getElementById('profile'),
	kind: document.getElementById('kind'),
	keepalive: document.getElementById('keepalive'),
	redirect: document.getElementById('redirect'),
	verifyTLS: document.getElementById('verifyTLS'),
	timeoutMs: document.getElementById('timeoutMs'),
	retryLimit: document.getElementById('retryLimit'),

	proxyMode: document.getElementById('proxyMode'),
	proxyManual: document.getElementById('proxy-manual'),
	proxyUrl: document.getElementById('proxyUrl'),
	proxyAuth: document.getElementById('proxyAuth'),
	proxyHeaders: document.getElementById('proxyHeaders'),
	proxyKeepAlive: document.getElementById('proxyKeepAlive'),
	addProxy: document.getElementById('add-proxy'),
	refreshProxies: document.getElementById('refresh-proxies'),
	proxyPoolRows: document.getElementById('proxy-pool-rows'),

	headersRows: document.getElementById('headers-rows'),
	addHeader: document.getElementById('add-header'),
	paramsRows: document.getElementById('params-rows'),
	addParam: document.getElementById('add-param'),

	resolveIp: document.getElementById('resolve-ip'),
	resolvePort: document.getElementById('resolve-port'),
	resolveSource: document.getElementById('resolve-source'),
	setResolve: document.getElementById('set-resolve'),
	clearResolve: document.getElementById('clear-resolve'),
	useUrlHost: document.getElementById('use-url-host'),
	resolveCurrent: document.getElementById('resolve-current'),

	ipCountry: document.getElementById('ip-country'),
	ipSearch: document.getElementById('ip-search'),
	ipRandom: document.getElementById('ip-random'),
	ipRows: document.getElementById('ip-rows'),
	ipCount: document.getElementById('ip-count'),
	ipMore: document.getElementById('ip-more'),

	historyList: document.getElementById('history-list'),
	historySearch: document.getElementById('history-search'),
	historyCount: document.getElementById('history-count'),
	newRequest: document.getElementById('new-request'),
	clearHistory: document.getElementById('clear-history'),

	copyBody: document.getElementById('copy-body'),
	downloadBody: document.getElementById('download-body'),
	copyResHeaders: document.getElementById('copy-res-headers'),
	copyCurl: document.getElementById('copy-curl'),

	resBodyText: document.getElementById('res-body-text'),
	resHeadersRows: document.getElementById('res-headers-rows'),
	timingGrid: document.getElementById('timing-grid'),
	eventLog: document.getElementById('event-log'),
	connectionRows: document.getElementById('connection-rows'),
	requestRows: document.getElementById('request-rows'),

	toasts: document.getElementById('toasts')
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']
const METHOD_CLASSES = {
	GET: 'm-get',
	POST: 'm-post',
	PUT: 'm-put',
	PATCH: 'm-patch',
	DELETE: 'm-delete',
	HEAD: 'm-head',
	OPTIONS: 'm-options'
}
const STATUS_CLASS = (s) =>
	s >= 200 && s < 300 ? '2xx' : s >= 300 && s < 400 ? '3xx' : s >= 400 && s < 500 ? '4xx' : '5xx'

// --------------------------------------------------------------------------- init

async function init() {
	// Wire the UI first so it stays usable even if a backend call is slow.
	setupTabs()
	bindEvents()

	METHODS.forEach((m) => {
		const o = document.createElement('option')
		o.value = m
		o.textContent = m
		els.method.appendChild(o)
	})
	els.method.value = state.method
	renderMethodClass()
	renderBodyState()
	render()
	clearResponse()

	try {
		await initStore()
	} catch (e) {
		console.warn('history store init failed', e)
	}

	// Load persisted data in parallel.
	void loadHistory()
	void loadProxies()
	void loadIpPool()

	try {
		const meta = await fetchJson('/api/meta')
		state.profile = meta.defaultProfile ?? state.profile
		renderProfileSelect(meta.profiles)
	} catch (e) {
		console.warn('meta load failed', e)
	}
}

function bindEvents() {
	els.method.addEventListener('change', (e) => {
		state.method = e.target.value
		renderMethodClass()
		renderBodyState()
	})

	els.url.addEventListener('input', (e) => {
		state.url = e.target.value
	})
	els.url.addEventListener('blur', () => readUrl())
	els.url.addEventListener('keydown', (e) => {
		if (e.key === 'Enter') {
			e.preventDefault()
			void sendRequest()
		}
	})

	els.bodyType.addEventListener('change', (e) => {
		state.bodyType = e.target.value
		renderBodyState()
	})
	els.body.addEventListener('input', (e) => {
		state.body = e.target.value
	})

	els.profile.addEventListener('change', (e) => {
		state.profile = e.target.value
	})
	els.kind.addEventListener('change', (e) => {
		state.kind = e.target.value
	})
	els.keepalive.addEventListener('change', (e) => {
		state.keepalive = e.target.checked
	})
	els.redirect.addEventListener('change', (e) => {
		state.redirect = e.target.value
	})
	els.verifyTLS.addEventListener('change', (e) => {
		state.verifyTLS = e.target.checked
	})
	els.timeoutMs.addEventListener('input', (e) => {
		state.timeoutMs = e.target.value
	})
	els.retryLimit.addEventListener('input', (e) => {
		state.retryLimit = e.target.value
	})

	els.proxyMode.addEventListener('change', (e) => {
		state.proxy.mode = e.target.value
		els.proxyManual.hidden = state.proxy.mode !== 'manual'
	})
	els.proxyUrl.addEventListener('input', (e) => {
		state.proxy.url = e.target.value
	})
	els.proxyAuth.addEventListener('input', (e) => {
		state.proxy.authorization = e.target.value
	})
	els.proxyHeaders.addEventListener('input', (e) => {
		state.proxy.headers = e.target.value
	})
	els.proxyKeepAlive.addEventListener('change', (e) => {
		state.proxy.keepAlive = e.target.checked
	})

	els.addHeader.addEventListener('click', () => {
		state.headers.push({ name: '', value: '', enabled: true })
		renderHeaders()
	})
	els.addParam.addEventListener('click', () => {
		state.params.push({ name: '', value: '' })
		renderParams()
	})
	els.setResolve.addEventListener('click', () => {
		const ip = els.resolveIp.value.trim()
		if (!ip) {
			toast('Enter an IP or domain first', 'warn')
			els.resolveIp.focus()
			return
		}
		let port = undefined
		const rawPort = els.resolvePort.value.trim()
		if (rawPort !== '') {
			const p = Number(rawPort)
			if (!Number.isInteger(p) || p < 1 || p > 65535) {
				toast('Port must be an integer between 1 and 65535', 'error')
				els.resolvePort.focus()
				return
			}
			port = p
		}
		state.resolve = { ip, port, source: 'manual' }
		renderResolve()
	})
	els.clearResolve.addEventListener('click', () => {
		state.resolve = null
		renderResolve()
	})
	els.resolveIp.addEventListener('input', onKvInput('resolve'))
	els.resolvePort.addEventListener('input', onKvInput('resolve'))
	els.useUrlHost.addEventListener('click', useUrlHostForResolve)
	els.addProxy.addEventListener('click', addProxyRow)
	els.refreshProxies.addEventListener('click', () => loadProxies())

	// Row containers: bind once with delegation. Rendering only rebuilds children.
	els.headersRows.addEventListener('input', onKvInput('headers'))
	els.paramsRows.addEventListener('input', onKvInput('params'))
	els.headersRows.addEventListener('change', onHeaderToggle)
	els.headersRows.addEventListener('click', onKvDelete('headers', renderHeaders))
	els.paramsRows.addEventListener('click', onKvDelete('params', renderParams))
	els.proxyPoolRows.addEventListener('click', onProxyDelete)

	els.ipCountry.addEventListener('change', (e) => {
		state.ipCountry = e.target.value
		state.ipOffset = 0
		renderIpPool()
	})
	els.ipSearch.addEventListener('input', (e) => {
		state.ipSearch = e.target.value
		state.ipOffset = 0
		renderIpPool()
	})
	els.ipRandom.addEventListener('click', pickRandomIp)
	els.ipMore.addEventListener('click', () => {
		state.ipOffset += state.ipPageSize
		renderIpPool()
	})
	els.ipRows.addEventListener('click', onIpUse)

	els.send.addEventListener('click', sendRequest)
	els.copyBody.addEventListener('click', () => copyText(els.resBodyText.textContent))
	els.downloadBody.addEventListener('click', downloadBody)
	els.copyResHeaders.addEventListener('click', copyResponseHeaders)
	els.copyCurl.addEventListener('click', copyAsCurl)
	els.formatJson.addEventListener('click', formatJson)
	els.validateJson.addEventListener('click', validateJson)

	els.newRequest.addEventListener('click', newRequestEntry)
	els.clearHistory.addEventListener('click', clearAllHistory)
	els.historySearch.addEventListener('input', (e) => {
		state.historySearch = e.target.value
		renderHistory()
	})
	els.historyList.addEventListener('click', onHistoryClick)

	// Ctrl/Cmd + Enter sends from anywhere.
	document.addEventListener('keydown', (e) => {
		if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
			e.preventDefault()
			void sendRequest()
		}
	})
}

function setupTabs() {
	document.querySelectorAll('.tabs').forEach((group) => {
		const panel = group.closest('.panel')
		if (!panel) return
		group.querySelectorAll('.tab').forEach((tab) => {
			tab.addEventListener('click', () => {
				group.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'))
				tab.classList.add('active')
				panel.querySelectorAll('.tabpanel').forEach((tp) => tp.classList.remove('active'))
				const target = panel.querySelector('#tab-' + tab.dataset.tab)
				if (target) target.classList.add('active')
			})
		})
	})
}

// --------------------------------------------------------------------------- url helpers

function normalizeUrl(raw) {
	const value = String(raw ?? '').trim()
	if (!value) return ''
	if (/^[a-z][a-z\d+.-]*:\/\//i.test(value)) return value
	return 'https://' + value
}

/**
 * Read the URL field, normalize it (add https:// when the scheme is missing),
 * write the normalized value back and keep state.url in sync.
 */
function readUrl() {
	const value = normalizeUrl(els.url.value)
	state.url = value
	if (value && value !== els.url.value) els.url.value = value
	return value
}

/** Returns a URL object, or null after showing a toast. */
function requireUrl() {
	const value = readUrl()
	if (!value) {
		toast('Enter a URL first', 'warn')
		els.url.focus()
		return null
	}
	try {
		return new URL(value)
	} catch {
		toast('That URL is not valid', 'error')
		els.url.focus()
		return null
	}
}

// --------------------------------------------------------------------------- rendering

function render() {
	renderHeaders()
	renderParams()
	renderProxyPool()
	renderResolve()
	renderProfileSelect()
	els.kind.value = state.kind
}

function renderProfileSelect(profiles) {
	const select = els.profile
	if (profiles && select.children.length === 0) {
		for (const p of profiles) {
			const o = document.createElement('option')
			o.value = p
			o.textContent = p
			select.appendChild(o)
		}
	}
	select.value = state.profile
}

function renderHeaders() {
	const container = els.headersRows
	container.innerHTML = ''
	state.headers.forEach((h, i) => {
		const row = document.createElement('div')
		row.className = 'kv-row'
		row.innerHTML = `
			<input placeholder="name" value="${esc(h.name)}" data-idx="${i}" data-field="name" autocomplete="off" spellcheck="false">
			<input placeholder="value" value="${esc(h.value)}" data-idx="${i}" data-field="value" autocomplete="off" spellcheck="false">
			<label class="kv-enable"><input type="checkbox" ${h.enabled ? 'checked' : ''} data-idx="${i}"></label>
			<button class="btn-del" type="button" data-idx="${i}" title="Remove header" aria-label="Remove header">×</button>
		`
		container.appendChild(row)
	})
}

function renderParams() {
	const container = els.paramsRows
	container.innerHTML = ''
	state.params.forEach((p, i) => {
		const row = document.createElement('div')
		row.className = 'kv-row'
		row.innerHTML = `
			<input placeholder="name" value="${esc(p.name)}" data-idx="${i}" data-field="name" autocomplete="off" spellcheck="false">
			<input placeholder="value" value="${esc(p.value)}" data-idx="${i}" data-field="value" autocomplete="off" spellcheck="false">
			<button class="btn-del" type="button" data-idx="${i}" title="Remove param" aria-label="Remove param">×</button>
		`
		container.appendChild(row)
	})
}

function renderResolve() {
	const r = state.resolve
	els.resolveIp.value = (r && r.ip) ?? ''
	els.resolvePort.value = r && r.port != null ? String(r.port) : ''
	els.resolveSource.value = (r && r.source) ?? 'manual'
	els.resolveCurrent.textContent = r ? `Pin: ${r.ip}${r.port ? ':' + r.port : ''} (${r.source || 'manual'})` : ''
}

function renderProxyPool() {
	renderProxyPoolFrom(state._proxyCache)
}

function renderProxyPoolFrom(proxies) {
	const container = els.proxyPoolRows
	container.innerHTML = ''
	for (const p of proxies) {
		const row = document.createElement('div')
		row.className = 'kv-row'
		const liveCls = p.live ? 'status-2xx' : 'status-5xx'
		row.innerHTML = `
			<input value="${esc(p.url)}" readonly tabindex="-1" class="${liveCls}">
			<input value="${esc(p.score)}" readonly tabindex="-1">
			<input value="${esc(p.success)}" readonly tabindex="-1">
			<input value="${esc(p.fail)}" readonly tabindex="-1">
			<button class="btn-del" type="button" data-url="${esc(p.url)}" title="Remove proxy" aria-label="Remove proxy">×</button>
		`
		container.appendChild(row)
	}
}

// --------------------------------------------------------------------------- kv handlers

function onKvInput(kind) {
	return (e) => {
		const input = e.target.closest('input[data-field]')
		if (!input) return
		const field = input.dataset.field
		if (kind === 'resolve') {
			if (!state.resolve) return
			state.resolve[field] = input.value
			return
		}
		const idx = Number(input.dataset.idx)
		const arr = kind === 'headers' ? state.headers : kind === 'params' ? state.params : state.resolve
		if (arr[idx] && field) arr[idx][field] = input.value
	}
}

function onHeaderToggle(e) {
	const input = e.target
	if (input.type !== 'checkbox') return
	const idx = Number(input.dataset.idx)
	if (state.headers[idx]) state.headers[idx].enabled = input.checked
}

function onKvDelete(kind, rerender) {
	return (e) => {
		const btn = e.target.closest('.btn-del')
		if (!btn) return
		e.preventDefault()
		e.stopPropagation()
		const idx = Number(btn.dataset.idx)
		if (kind === 'headers') state.headers.splice(idx, 1)
		else if (kind === 'params') state.params.splice(idx, 1)
		else if (kind === 'resolve') state.resolve = null
		rerender()
	}
}

async function onProxyDelete(e) {
	const btn = e.target.closest('.btn-del')
	if (!btn) return
	e.preventDefault()
	e.stopPropagation()
	try {
		await fetchJson('/api/proxies', { method: 'DELETE', body: JSON.stringify({ url: btn.dataset.url }) })
		await loadProxies()
		toast('Proxy removed', 'success')
	} catch (err) {
		toast('Failed to remove proxy: ' + err.message, 'error')
	}
}

async function loadProxies() {
	try {
		const proxies = await fetchJson('/api/proxies')
		state._proxyCache = proxies
		renderProxyPoolFrom(proxies)
	} catch (e) {
		console.warn('proxies load failed', e)
	}
}

async function addProxyRow() {
	const url = state.proxy.url.trim()
	if (!url) {
		toast('Enter a proxy URL first', 'warn')
		els.proxyUrl.focus()
		return
	}
	let headers = null
	if (state.proxy.headers) {
		try {
			headers = JSON.parse(state.proxy.headers)
		} catch {
			toast('Extra CONNECT headers must be valid JSON', 'error')
			return
		}
	}
	try {
		await fetchJson('/api/proxies', {
			method: 'POST',
			body: JSON.stringify({
				url: state.proxy.url,
				authorization: state.proxy.authorization || null,
				headers,
				keepAlive: state.proxy.keepAlive
			})
		})
		state.proxy.url = ''
		state.proxy.authorization = ''
		state.proxy.headers = ''
		els.proxyUrl.value = ''
		els.proxyAuth.value = ''
		els.proxyHeaders.value = ''
		await loadProxies()
		toast('Proxy added', 'success')
	} catch (e) {
		toast('Failed to add proxy: ' + e.message, 'error')
	}
}

// --------------------------------------------------------------------------- resolve helpers

function addResolvePin(ip, port, source) {
	if (!ip) return
	state.resolve = { ip, port: port || '', source: source || 'manual' }
	renderResolve()
	toast(port ? `Pinned ${ip} → ${port}` : `Added resolve for ${ip}`, 'success')
}

function useUrlHostForResolve() {
	const u = requireUrl()
	if (!u) return
	addResolvePin(u.hostname, '', 'manual')
}

// --------------------------------------------------------------------------- ip pool

async function loadIpPool() {
	if (state.ipLoading) return
	state.ipLoading = true
	try {
		const data = await fetchJson('/api/ip-list')
		state.ipEntries = data.entries || []
		state.ipError = null

		const countries = [...new Set(state.ipEntries.map((e) => e.country))].sort((a, b) => a.localeCompare(b))
		els.ipCountry.innerHTML = '<option value="all">All countries</option>'
		for (const c of countries) {
			const o = document.createElement('option')
			o.value = c
			o.textContent = `${flag(c)} ${c}`
			els.ipCountry.appendChild(o)
		}
		renderIpPool()
	} catch (e) {
		state.ipError = e.message
		state.ipEntries = []
		console.warn('ip pool load failed', e)
		toast('Could not load the IP list', 'error')
		renderIpPool()
	} finally {
		state.ipLoading = false
	}
}

function filteredIpList() {
	let list = state.ipEntries
	if (state.ipCountry !== 'all') list = list.filter((e) => e.country === state.ipCountry)
	const q = state.ipSearch.trim().toLowerCase()
	if (q) {
		list = list.filter((e) => e.ip.toLowerCase().includes(q) || e.ports.some((p) => String(p).includes(q)))
	}
	return list
}

function renderIpPool() {
	const list = filteredIpList()
	const page = list.slice(state.ipOffset, state.ipOffset + state.ipPageSize)
	const container = els.ipRows
	container.innerHTML = ''

	for (const e of page) {
		const tr = document.createElement('tr')
		tr.innerHTML = `
			<td><span class="ip">${esc(e.ip)}</span></td>
			<td>${flag(e.country)} ${esc(e.country)}</td>
			<td>${e.ports.map((p) => esc(p)).join(', ')}</td>
			<td><button class="btn-use" type="button" data-ip="${esc(e.ip)}" data-country="${esc(e.country)}" data-ports="${esc(e.ports.join(','))}">Use as resolve</button></td>
		`
		container.appendChild(tr)
	}

	if (!page.length) {
		const tr = document.createElement('tr')
		const message = state.ipError ? `Could not load IP list: ${state.ipError}` : 'No matching IPs'
		tr.innerHTML = `<td colspan="4" class="ip-error">${esc(message)}</td>`
		container.appendChild(tr)
	}

	els.ipMore.hidden = state.ipOffset + state.ipPageSize >= list.length
	els.ipCount.textContent = list.length ? `${page.length} of ${list.length} matching IPs` : 'No matching IPs'
}

function onIpUse(e) {
	const btn = e.target.closest('.btn-use')
	if (!btn) return
	const u = requireUrl()
	if (!u) return
	const port = (btn.dataset.ports || '').split(',')[0]
	addResolvePin(btn.dataset.ip, port, `ip-list:${btn.dataset.country}:${port}`)
}

function pickRandomIp() {
	const u = requireUrl()
	if (!u) return
	const list = filteredIpList()
	if (!list.length) {
		toast('No IPs match the current filter', 'warn')
		return
	}
	const pick = list[Math.floor(Math.random() * list.length)]
	const port = pick.ports[0]
	addResolvePin(pick.ip, port ?? '', `ip-list:${pick.country}:${port ?? ''}`)
}

function flag(code) {
	const map = {
		US: '🇺🇸',
		DE: '🇩🇪',
		NL: '🇳🇱',
		GB: '🇬🇧',
		FR: '🇫🇷',
		SG: '🇸🇬',
		JP: '🇯🇵',
		TR: '🇹🇷',
		FI: '🇫🇮',
		PL: '🇵🇱',
		SE: '🇸🇪',
		HK: '🇭🇰',
		CH: '🇨🇭',
		EE: '🇪🇪',
		KZ: '🇰🇿',
		CA: '🇨🇦',
		CZ: '🇨🇿',
		BG: '🇧🇬',
		IN: '🇮🇳',
		KR: '🇰🇷',
		ES: '🇪🇸',
		RO: '🇷🇴',
		DK: '🇩🇰',
		AU: '🇦🇺',
		LT: '🇱🇹',
		IT: '🇮🇹',
		LV: '🇱🇻',
		RU: '🇷🇺',
		Unknown: '❓'
	}
	return map[code] || '🏳️'
}

// --------------------------------------------------------------------------- request

async function sendRequest() {
	if (state.loading) return
	if (!requireUrl()) return

	state.loading = true
	setStatus('sending…', 'busy')
	els.send.classList.add('sending')
	els.send.disabled = true
	els.statusBar.hidden = true
	clearResponse()

	const payload = buildPayload()
	try {
		const res = await fetch('/api/request', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(payload)
		})
		const result = await res.json()
		state.result = result
		displayResult(result)
		setStatus(result.error ? 'error' : 'done', result.error ? 'err' : 'ok')

		const entry = makeEntry(payload, result)
		try {
			const id = await addEntry(entry)
			entry.id = id
			state.history.unshift(entry)
			renderHistory()
		} catch (e) {
			console.warn('history save failed', e)
		}
	} catch (e) {
		state.result = {
			error: { code: 'ENETWORK', message: e.message },
			request: payload,
			response: null,
			timing: emptyTiming(),
			connection: emptyConnection(),
			notes: []
		}
		displayResult(state.result)
		setStatus('error', 'err')
		toast('Request failed: ' + e.message, 'error')
	} finally {
		state.loading = false
		els.send.classList.remove('sending')
		els.send.disabled = false
	}
}

function buildPayload() {
	let url = state.url
	if (state.params.length) {
		const sep = url.includes('?') ? '&' : '?'
		const qs = state.params
			.filter((p) => p.name)
			.map((p) => `${encodeURIComponent(p.name)}=${encodeURIComponent(p.value)}`)
			.join('&')
		if (qs) url += sep + qs
	}

	const headers = state.headers.map((h) => ({ name: h.name, value: h.value, enabled: h.enabled }))

	const proxy = { ...state.proxy }
	if (proxy.mode === 'manual' && proxy.headers) {
		try {
			proxy.headers = JSON.parse(proxy.headers) || null
		} catch {
			proxy.headers = null
		}
	}

	return {
		url,
		method: state.method,
		headers,
		body: state.bodyType === 'none' ? null : state.body,
		bodyType: state.bodyType,
		profile: state.profile || 'chrome147-mac',
		kind: state.kind || null,
		keepalive: state.keepalive,
		redirect: state.redirect,
		verifyTLS: state.verifyTLS,
		timeoutMs: state.timeoutMs ? Number(state.timeoutMs) || undefined : undefined,
		retry: state.retryLimit ? { limit: Number(state.retryLimit) || 0 } : undefined,
		proxy: proxy.mode === 'direct' ? null : proxy,
		resolve: state.resolve?.ip
			? {
					ip: state.resolve.ip,
					port: state.resolve.port ? Number(state.resolve.port) : undefined,
					source: state.resolve.source
				}
			: null
	}
}

function renderMethodClass() {
	els.method.className = 'method-select ' + (METHOD_CLASSES[state.method] || '')
}

function renderBodyState() {
	const bodyless = ['GET', 'HEAD', 'OPTIONS', 'DELETE', 'TRACE'].includes(state.method)
	els.body.disabled = bodyless || state.bodyType === 'none'
	els.bodyType.disabled = bodyless
	if (bodyless) {
		state.bodyType = 'none'
		els.bodyType.value = 'none'
		els.body.disabled = true
	}
}

function emptyTiming() {
	return { queueMs: 0, headersMs: 0, ttfbMs: 0, downloadMs: 0, totalMs: 0 }
}

function emptyConnection() {
	return {
		alpn: null,
		protocol: null,
		cipher: null,
		keyExchange: null,
		serverIPAddress: null,
		serverPort: null,
		connectionId: null,
		ja3: null,
		ja3Str: null,
		ja4: null,
		usedSession: false,
		usedEarlyData: false,
		cert: null
	}
}

// --------------------------------------------------------------------------- display

function displayResult(result) {
	const resp = result.response
	const err = result.error

	els.statusBar.hidden = false
	if (err) {
		els.statusPill.textContent = 'ERROR'
		els.statusPill.className = 'status-pill pill-err'
		els.statusTime.textContent = (result.timing?.totalMs ?? 0) + ' ms'
		els.statusBytes.textContent = '– B'
		els.statusProto.textContent = '–'
		els.statusTls.textContent = err.code
	} else if (resp) {
		els.statusPill.textContent = resp.status + ' ' + resp.statusText
		els.statusPill.className = 'status-pill pill-' + STATUS_CLASS(resp.status)
		els.statusTime.textContent = (result.timing?.totalMs ?? 0) + ' ms'
		els.statusBytes.textContent = (resp.bytes ?? 0) + ' B' + (resp.truncated ? ' (truncated)' : '')
		els.statusProto.textContent = (result.connection?.protocol ?? '–') + ' / ' + (result.connection?.alpn ?? '–')
		els.statusTls.textContent =
			(result.connection?.ja4 ?? '–') + ' · ' + (result.connection?.serverIPAddress ?? '–')
	}

	// body
	els.resBodyText.textContent = ''
	if (err) {
		els.resBodyText.textContent = 'Request error: ' + err.code + '\n' + err.message + '\n'
	} else if (resp) {
		if (resp.encoding === 'base64') {
			els.resBodyText.textContent = '[binary body, base64]\n' + resp.body
		} else if (resp.encoding === 'json') {
			try {
				els.resBodyText.textContent = JSON.stringify(JSON.parse(resp.body), null, 2)
			} catch {
				els.resBodyText.textContent = resp.body
			}
		} else {
			els.resBodyText.textContent = resp.body
		}
		if (resp.truncated) els.resBodyText.textContent += '\n…[truncated]'
	}

	// headers
	els.resHeadersRows.innerHTML = ''
	if (resp) {
		for (const [name, value] of resp.headers) {
			const row = document.createElement('div')
			row.className = 'kv-row'
			row.innerHTML = `<input value="${esc(name)}" readonly tabindex="-1"><input value="${esc(value)}" readonly tabindex="-1">`
			els.resHeadersRows.appendChild(row)
		}
	}

	// timing
	const t = result.timing || emptyTiming()
	els.timingGrid.innerHTML = `
		<div class="timing-card"><div class="t-label">Queue</div><div class="t-value">${t.queueMs} ms</div></div>
		<div class="timing-card"><div class="t-label">Headers</div><div class="t-value">${t.headersMs} ms</div></div>
		<div class="timing-card"><div class="t-label">TTFB</div><div class="t-value">${t.ttfbMs} ms</div></div>
		<div class="timing-card"><div class="t-label">Download</div><div class="t-value">${t.downloadMs} ms</div></div>
		<div class="timing-card"><div class="t-label">Total</div><div class="t-value">${t.totalMs} ms</div></div>
	`

	// connection
	const c = result.connection || emptyConnection()
	els.connectionRows.innerHTML = ''
	const connRows = [
		['Protocol', c.protocol ?? '–'],
		['ALPN', c.alpn ?? '–'],
		['Cipher', c.cipher ?? '–'],
		['Key exchange', c.keyExchange ?? '–'],
		['Server IP', c.serverIPAddress ?? '–'],
		['Server port', c.serverPort ?? '–'],
		['JA4', c.ja4 ?? '–'],
		['JA3', c.ja3 ?? '–'],
		['Session reused', String(c.usedSession)],
		['Early data', String(c.usedEarlyData)]
	]
	if (c.cert) {
		connRows.push(['Cert subject', c.cert.subject])
		connRows.push(['Cert issuer', c.cert.issuer])
		connRows.push(['Cert fingerprint', c.cert.fingerprint256])
		connRows.push(['Cert SAN', c.cert.sanList.join(', ') || '–'])
	}
	for (const [k, v] of connRows) {
		const row = document.createElement('div')
		row.className = 'kv-row'
		row.innerHTML = `<input value="${esc(k)}" readonly tabindex="-1"><input value="${esc(v)}" readonly tabindex="-1">`
		els.connectionRows.appendChild(row)
	}

	// request echo
	const req = result.request || {}
	els.requestRows.innerHTML = ''
	const reqRows = [
		['URL', req.url ?? '–'],
		['Method', req.method ?? '–'],
		['Profile', req.profile ?? '–'],
		['Kind', req.kind ?? 'auto (inferred)'],
		['Keepalive', String(req.keepalive ?? '–')],
		['Proxy', req.proxy ? req.proxy.mode + ' ' + (req.proxy.url ?? '–') : 'direct'],
		[
			'Resolve pins',
			req.resolve
				? req.resolve.ip +
					(req.resolve.port ? ':' + req.resolve.port : '') +
					' (' +
					(req.resolve.source ?? 'manual') +
					')'
				: 'none'
		],
		['Notes', result.notes && result.notes.length ? result.notes.join('; ') : '–']
	]
	for (const [k, v] of reqRows) {
		const row = document.createElement('div')
		row.className = 'kv-row'
		row.innerHTML = `<input value="${esc(k)}" readonly tabindex="-1"><input value="${esc(v)}" readonly tabindex="-1">`
		els.requestRows.appendChild(row)
	}

	els.eventLog.textContent = `request:start\nrequest:headersSent (+${t.headersMs}ms)\nrequest:firstByte (+${t.ttfbMs}ms)\nrequest:end (+${t.totalMs}ms)`
}

function clearResponse() {
	els.resBodyText.textContent = ''
	els.resHeadersRows.innerHTML = ''
	els.timingGrid.innerHTML = ''
	els.connectionRows.innerHTML = ''
	els.requestRows.innerHTML = ''
	els.eventLog.textContent = ''
	els.statusBar.hidden = true
}

// --------------------------------------------------------------------------- history

async function loadHistory() {
	try {
		state.history = await getEntries()
	} catch (e) {
		console.warn('history load failed', e)
		state.history = []
	}
	renderHistory()
}

function renderHistory() {
	const q = state.historySearch.trim().toLowerCase()
	const list = state.history.filter((e) => {
		if (!q) return true
		const status = e.result?.response?.status ?? ''
		return (
			(e.url || '').toLowerCase().includes(q) ||
			(e.method || '').toLowerCase().includes(q) ||
			String(status).includes(q)
		)
	})

	const container = els.historyList
	container.innerHTML = ''
	const template = document.getElementById('history-entry')
	for (const entry of list) {
		const frag = template.content.cloneNode(true)
		const entryEl = frag.firstElementChild
		entryEl.dataset.id = String(entry.id)

		const methodEl = entryEl.querySelector('.he-method')
		methodEl.textContent = entry.method
		methodEl.className = 'he-method ' + (METHOD_CLASSES[entry.method] || '')

		const urlEl = entryEl.querySelector('.he-url')
		urlEl.textContent = entry.url
		if (entry.result?.error) urlEl.classList.add('dim')

		const statusEl = entryEl.querySelector('.he-status')
		if (entry.result?.error) {
			statusEl.textContent = 'ERR'
			statusEl.className = 'he-status status-5xx'
		} else {
			const status = entry.result?.response?.status
			statusEl.textContent = status ?? '–'
			statusEl.className = 'he-status status-' + STATUS_CLASS(status ?? 0)
		}

		const timeEl = entryEl.querySelector('.he-time')
		const t = entry.result?.timing
		timeEl.textContent = (t ? t.totalMs : '–') + ' ms'

		container.appendChild(frag)
	}

	els.historyCount.textContent = state.history.length ? `${list.length} of ${state.history.length}` : ''
}

function onHistoryClick(e) {
	const delBtn = e.target.closest('.btn-del')
	if (delBtn) {
		e.preventDefault()
		e.stopPropagation()
		const entryEl = delBtn.closest('.history-entry')
		const id = Number(entryEl?.dataset.id)
		if (Number.isFinite(id)) void deleteOneEntry(id)
		return
	}
	const entryEl = e.target.closest('.history-entry')
	if (!entryEl) return
	const id = Number(entryEl.dataset.id)
	const entry = state.history.find((item) => Number(item.id) === id)
	if (entry) loadHistoryEntry(entry)
}

function loadHistoryEntry(entry) {
	state.method = entry.method || 'GET'
	state.url = entry.url || ''
	state.headers = (entry.headers || []).map(([name, value]) => ({ name, value, enabled: true }))
	state.params = []
	state.body = entry.body || ''
	state.bodyType = entry.bodyType || 'none'
	state.profile = entry.profile || 'chrome147-mac'
	state.kind = entry.kind || ''
	state.keepalive = entry.keepalive !== false
	state.redirect = entry.redirect || 'follow'
	state.verifyTLS = entry.verifyTLS !== false
	state.timeoutMs = entry.timeoutMs ?? ''
	state.retryLimit = String(entry.result?.request?.retry?.limit ?? '0')

	const proxy = entry.proxy || { mode: 'direct', url: '', authorization: '', headers: '', keepAlive: true }
	state.proxy = {
		mode: proxy.mode || 'direct',
		url: proxy.url || '',
		authorization: proxy.authorization || '',
		headers: typeof proxy.headers === 'string' ? proxy.headers : proxy.headers ? JSON.stringify(proxy.headers) : '',
		keepAlive: proxy.keepAlive !== false
	}
	state.resolve = entry.resolve ? { ...entry.resolve } : null

	els.method.value = state.method
	els.url.value = state.url
	els.bodyType.value = state.bodyType
	els.body.value = state.body
	els.profile.value = state.profile
	els.kind.value = state.kind
	els.keepalive.checked = state.keepalive
	els.redirect.value = state.redirect
	els.verifyTLS.checked = state.verifyTLS
	els.timeoutMs.value = state.timeoutMs
	els.retryLimit.value = state.retryLimit
	els.proxyMode.value = state.proxy.mode
	els.proxyManual.hidden = state.proxy.mode !== 'manual'
	els.proxyUrl.value = state.proxy.url
	els.proxyAuth.value = state.proxy.authorization
	els.proxyHeaders.value = state.proxy.headers
	els.proxyKeepAlive.checked = state.proxy.keepAlive

	render()
	renderBodyState()
	renderMethodClass()

	if (entry.result) {
		state.result = entry.result
		displayResult(entry.result)
	} else {
		clearResponse()
	}
	toast('Restored from history', 'info')
}

async function deleteOneEntry(id) {
	if (!confirm('Delete this history entry?')) return
	try {
		await deleteEntry(id)
		state.history = state.history.filter((e) => Number(e.id) !== id)
		renderHistory()
		toast('History entry deleted', 'success')
	} catch (e) {
		console.error('delete failed', e)
		toast('Could not delete the entry', 'error')
	}
}

async function clearAllHistory() {
	if (!state.history.length) return
	if (!confirm('Clear all history?')) return
	try {
		await clearEntries()
		state.history = []
		renderHistory()
		toast('History cleared', 'success')
	} catch (e) {
		console.error('clear failed', e)
		toast('Could not clear history', 'error')
	}
}

function newRequestEntry() {
	state.method = 'GET'
	state.url = ''
	state.headers = []
	state.params = []
	state.body = ''
	state.bodyType = 'none'
	state.profile = 'chrome147-mac'
	state.kind = ''
	state.keepalive = true
	state.redirect = 'follow'
	state.verifyTLS = true
	state.timeoutMs = ''
	state.retryLimit = '0'
	state.proxy = { mode: 'direct', url: '', authorization: '', headers: '', keepAlive: true }
	state.resolve = []
	state.result = null

	els.method.value = 'GET'
	els.url.value = ''
	els.bodyType.value = 'none'
	els.body.value = ''
	els.profile.value = 'chrome147-mac'
	els.kind.value = ''
	els.keepalive.checked = true
	els.redirect.value = 'follow'
	els.verifyTLS.checked = true
	els.timeoutMs.value = ''
	els.retryLimit.value = '0'
	els.proxyMode.value = 'direct'
	els.proxyManual.hidden = true
	els.proxyUrl.value = ''
	els.proxyAuth.value = ''
	els.proxyHeaders.value = ''
	els.proxyKeepAlive.checked = true

	render()
	renderBodyState()
	renderMethodClass()
	clearResponse()
	toast('New request', 'info')
}

// --------------------------------------------------------------------------- helpers

async function fetchJson(path, init) {
	const res = await fetch(path, init)
	if (!res.ok) {
		const err = await res.json().catch(() => ({}))
		throw new Error(err.error?.message || `HTTP ${res.status}`)
	}
	return res.json()
}

function setStatus(text, kind) {
	els.statusChip.textContent = text
	els.statusChip.className = 'chip' + (kind ? ' ' + kind : '')
}

async function copyText(text) {
	try {
		await navigator.clipboard.writeText(text ?? '')
		toast('Copied to clipboard', 'success')
	} catch {
		toast('Copy failed — clipboard unavailable', 'error')
	}
}

function copyResponseHeaders() {
	const rows = [...els.resHeadersRows.querySelectorAll('.kv-row')]
		.map((r) => {
			const inputs = r.querySelectorAll('input')
			return (inputs[0]?.value ?? '') + ': ' + (inputs[1]?.value ?? '')
		})
		.join('\n')
	void copyText(rows)
}

function downloadBody() {
	const text = els.resBodyText.textContent
	if (!text) return
	const blob = new Blob([text])
	const url = URL.createObjectURL(blob)
	const a = document.createElement('a')
	a.href = url
	a.download = 'response.' + (state.result?.response?.encoding === 'json' ? 'json' : 'txt')
	a.click()
	URL.revokeObjectURL(url)
}

function copyAsCurl() {
	const p = buildPayload()
	let cmd = `curl -X ${p.method} '${p.url}'`
	for (const h of p.headers) {
		if (!h.enabled || !h.name) continue
		cmd += ` -H '${h.name}: ${h.value}'`
	}
	if (p.proxy && p.proxy.url) cmd += ` --proxy '${p.proxy.url}'`
	try {
		const u = new URL(p.url)
		const defaultPort = u.protocol === 'https:' ? 443 : 80
		if (p.resolve?.ip) {
			cmd += ` --resolve '${u.hostname}:${u.port || defaultPort}:${p.resolve.ip}'`
		}
	} catch {
		/* ignore */
	}
	if (p.body) cmd += ` -d '${p.body.replaceAll("'", "'\\''")}'`
	void copyText(cmd)
}

function formatJson() {
	try {
		els.body.value = JSON.stringify(JSON.parse(els.body.value || '{}'), null, 2)
		state.body = els.body.value
		toast('JSON formatted', 'success')
	} catch (e) {
		toast('Invalid JSON: ' + e.message, 'error')
	}
}

function validateJson() {
	try {
		JSON.parse(els.body.value || '{}')
		toast('Valid JSON', 'success')
	} catch (e) {
		toast('Invalid JSON: ' + e.message, 'error')
	}
}

function toast(message, type = 'info') {
	if (!els.toasts) return
	const el = document.createElement('div')
	el.className = 'toast toast-' + type
	el.textContent = message
	els.toasts.appendChild(el)
	requestAnimationFrame(() => el.classList.add('show'))
	setTimeout(() => {
		el.classList.remove('show')
		setTimeout(() => el.remove(), 220)
	}, 2600)
}

function esc(s) {
	return String(s ?? '').replaceAll(
		/[&<>"']/g,
		(c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]
	)
}

// ---------------------------------------------------------------------------

void init()
