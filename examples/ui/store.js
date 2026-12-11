// History store backed by IndexedDB, with an in-memory fallback.
//
// Each entry is one executed request: the effective request payload, the
// response, timing, connection details and a timestamp. Entries are capped at
// MAX_ENTRIES and response bodies at MAX_BODY_BYTES.

const DB_NAME = 'hellojs-studio'
const DB_VERSION = 1
const STORE_NAME = 'history'
const MAX_ENTRIES = 200
const MAX_BODY_BYTES = 2 * 1024 * 1024

let db = null
let useMemory = false
let nextMemoryId = 1
const memoryStore = []

// --------------------------------------------------------------------------- IndexedDB plumbing

function openDb() {
	return new Promise((resolve) => {
		if (typeof indexedDB === 'undefined' || !indexedDB) {
			useMemory = true
			resolve(null)
			return
		}

		let settled = false
		const done = (value) => {
			if (settled) return
			settled = true
			resolve(value)
		}

		const req = indexedDB.open(DB_NAME, DB_VERSION)
		req.onupgradeneeded = () => {
			req.result.createObjectStore(STORE_NAME, { keyPath: 'id', autoIncrement: true })
		}
		req.onsuccess = () => {
			db = req.result
			done(db)
		}
		req.onerror = () => {
			useMemory = true
			done(null)
		}
		req.onblocked = () => {
			useMemory = true
			done(null)
		}

		// Never let a stuck open() freeze the whole UI.
		setTimeout(() => {
			if (settled) return
			useMemory = true
			done(null)
		}, 3000)
	})
}

function withStore(mode, fn) {
	return new Promise((resolve, reject) => {
		const tx = db.transaction(STORE_NAME, mode)
		const store = tx.objectStore(STORE_NAME)
		const result = fn(store)
		tx.oncomplete = () => resolve(result)
		tx.onerror = () => reject(tx.error)
		tx.onabort = () => reject(tx.error)
	})
}

function idbGetAll() {
	return withStore('readonly', (store) => {
		return new Promise((resolve, reject) => {
			const all = []
			const req = store.openCursor()
			req.onsuccess = () => {
				const cursor = req.result
				if (cursor) {
					all.push(cursor.value)
					cursor.continue()
				} else {
					resolve(all)
				}
			}
			req.onerror = () => reject(req.error)
		})
	})
}

function idbAdd(entry) {
	return withStore('readwrite', (store) => {
		return new Promise((resolve, reject) => {
			const req = store.add(entry)
			req.onsuccess = () => resolve(req.result)
			req.onerror = () => reject(req.error)
		})
	})
}

function idbDelete(id) {
	return withStore('readwrite', (store) => {
		return new Promise((resolve, reject) => {
			const req = store.delete(id)
			req.onsuccess = () => resolve()
			req.onerror = () => reject(req.error)
		})
	})
}

function idbClear() {
	return withStore('readwrite', (store) => {
		return new Promise((resolve, reject) => {
			const req = store.clear()
			req.onsuccess = () => resolve()
			req.onerror = () => reject(req.error)
		})
	})
}

// --------------------------------------------------------------------------- helpers

function usingMemory() {
	return useMemory || !db
}

function clone(value) {
	return JSON.parse(JSON.stringify(value))
}

function capBody(entry) {
	if (entry.response && typeof entry.response.body === 'string' && entry.response.body.length > MAX_BODY_BYTES) {
		entry.response.body = entry.response.body.slice(0, MAX_BODY_BYTES) + '\n…[truncated by store]'
		entry.response.truncated = true
	}
}

function oldestEntries(entries) {
	return entries
		.slice()
		.sort((a, b) => a.ts - b.ts)
		.slice(0, Math.max(0, entries.length - MAX_ENTRIES))
}

function trimMemory() {
	if (memoryStore.length <= MAX_ENTRIES) return
	const oldest = oldestEntries(memoryStore)
	for (const entry of oldest) {
		const idx = memoryStore.findIndex((item) => item.id === entry.id)
		if (idx !== -1) memoryStore.splice(idx, 1)
	}
}

async function trimIdb() {
	const all = await idbGetAll()
	if (all.length <= MAX_ENTRIES) return
	await Promise.all(oldestEntries(all).map((entry) => idbDelete(entry.id)))
}

// --------------------------------------------------------------------------- public API

export async function initStore() {
	await openDb()
	if (usingMemory()) return
	try {
		await trimIdb()
	} catch (e) {
		console.warn('history trim failed', e)
	}
}

export function entrySize(entry) {
	let bytes = 0
	const s = JSON.stringify(entry)
	for (let i = 0; i < s.length; i++) bytes += s.charCodeAt(i) > 255 ? 2 : 1
	return bytes
}

export async function addEntry(entry) {
	capBody(entry)
	entry.ts = Date.now()

	if (usingMemory()) {
		entry.id = nextMemoryId++
		memoryStore.push(clone(entry))
		trimMemory()
		return entry.id
	}

	const id = await idbAdd(entry)
	entry.id = id
	try {
		await trimIdb()
	} catch (e) {
		console.warn('history trim failed', e)
	}
	return id
}

export async function getEntries() {
	if (usingMemory()) {
		return memoryStore.slice().sort((a, b) => b.ts - a.ts)
	}
	const all = await idbGetAll()
	return all.sort((a, b) => b.ts - a.ts)
}

export async function deleteEntry(id) {
	if (usingMemory()) {
		const idx = memoryStore.findIndex((entry) => entry.id === id)
		if (idx !== -1) memoryStore.splice(idx, 1)
		return
	}
	await idbDelete(id)
}

export async function clearEntries() {
	if (usingMemory()) {
		memoryStore.length = 0
		return
	}
	await idbClear()
}

export function makeEntry(payload, result) {
	return {
		url: payload.url,
		method: payload.method,
		headers: payload.headers.filter((h) => h.enabled).map((h) => [h.name, h.value]),
		body: payload.body,
		bodyType: payload.bodyType,
		profile: payload.profile,
		kind: payload.kind,
		keepalive: payload.keepalive,
		proxy: payload.proxy,
		resolve: payload.resolve,
		redirect: payload.redirect,
		verifyTLS: payload.verifyTLS,
		timeoutMs: payload.timeoutMs,
		result
	}
}

export { initStore as default }
