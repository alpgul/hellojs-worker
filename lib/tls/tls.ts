import * as crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import * as net from 'node:net'
import { Duplex } from 'node:stream'
import * as zlib from 'node:zlib'

import { cachedLookup, dnsCacheAvailable } from '../dns-cache.ts'
import { HellojsError } from '../errors.ts'
import {
	CreateStatusRequestExtension,
	CreateSignedCertificateTimestampExtension,
	CreateExtendedMasterSecretExtension,
	CreateCompressCertificateExtension,
	CreateStatusRequestV2Extension,
	CreateSignatureAlgorithmsCertExtension,
	CreateGREASEExtension,
	CreateSNIExtension,
	CreateALPNExtension,
	CreateSupportedGroupsExtension,
	CreateKeyShareX25519,
	CreateKeyShareSingle,
	CreateCookieExtension,
	CreateSignatureAlgorithmsExtension,
	CreateSupportedVersionsExtension,
	CreatePSKExchangeModesExtension,
	CreateApplicationSettingsExtension,
	CreateEncryptedClientHelloExtension,
	CreateECPointFormatsExtension,
	CreateRenegotationExtension,
	createSessionTicketExtension,
	CreatePaddingExtension,
	CreateRawExtension,
	pickGreaseTriple
} from '../extensions/index.ts'
import * as h2Frame from '../h2/frame.ts'
import { H2Session } from '../h2/session.ts'
import { assertProxyConnectHeaders } from '../headers.ts'
import logFactory from '../models/log.ts'
import * as profileRegistry from '../profiles/index.ts'
import { socks5Connect } from '../socks5.ts'
import { MESSAGE_TYPES, HASHES, type HashInfo } from '../utils/config.ts'
import * as HKDF from '../utils/hkdf.ts'

import { parseCertificateList, validateChain, verifyCertVerify } from './cert-validate.ts'
import { parseClientHello, ja3, ja4 } from './fingerprint.ts'
import { generateMlKemKeyPair, deriveHybridSharedSecret, type WebCryptoKey } from './mlkem.ts'
import { getSessionTicket, storeSessionTicket, pskBinder, type SessionTicket } from './session-tickets.ts'
import { TLS12Handshake } from './tls12.ts'
import { deriveX25519SharedSecret } from './x25519.ts'

import type { ParsedOcspResponse } from './ocsp.ts'
import type { Profile } from '../profiles/types.ts'

const log = logFactory('[tls]')

// Browser-like (Chromium) connection budgets. There is no public knob: `connect()` in
// lib/connect.ts adds the whole-job ceiling on top of these per-phase timers.
const TCP_CONNECT_TIMEOUT_MS = 30_000
const PROXY_CONNECT_TIMEOUT_MS = 30_000
const PROXY_HOP_TIMEOUT_MS = 30_000

// Errors the TLS layer emits carry a stable machine-readable code; a fatal alert adds the two raw
// alert fields so callers can tell close_notify from a real failure. Node's socket errors are
// already shaped this way, which is why `code` is not a custom field here.
type TLSError = Error & NodeJS.ErrnoException & { alertLevel?: number; alertDescription?: number }

// The transcript-hash helper named by the negotiated suite. HASHES stores the name as a string, so
// the two HKDF functions are looked up through this table instead of the module namespace.
const HASH_FNS: Record<string, (...bufs: Buffer[]) => Buffer> = {
	sha256: HKDF.sha256,
	sha384: HKDF.sha384
}

// `catch (e)` gives unknown; the handshake logs the reason, so it needs a string either way.
export const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e))

// RFC 8879 compressed Certificate messages are byte-identical across connections to the same host,
// and decompression is one of the per-handshake costs that chain caching does not remove. Key on the
// algorithm plus the compressed bytes; bounded by entry count AND total bytes so a hostile peer
// cannot pin memory.
const CERT_DECOMPRESS_CACHE_MAX_ENTRIES = 32
const CERT_DECOMPRESS_CACHE_MAX_BYTES = 1 << 20
const certDecompressCache = new Map<string, Buffer>()
let certDecompressBytes = 0

function certDecompressCached(algo: number, comp: Buffer, uncompLen: number): Buffer {
	const key = `${algo}:${crypto.createHash('sha256').update(comp).digest('hex')}`
	const hit = certDecompressCache.get(key)
	if (hit !== undefined) {
		if (hit.length !== uncompLen) throw new Error('decompressed length mismatch')
		certDecompressCache.delete(key)
		certDecompressCache.set(key, hit)
		return hit
	}
	let plain: Buffer
	if (algo === 1)
		plain = zlib.inflateSync(comp) // zlib
	else if (algo === 2)
		plain = zlib.brotliDecompressSync(comp) // brotli (Chrome's choice)
	else if (algo === 3)
		plain = zlib.zstdDecompressSync(comp) // zstd
	else throw new Error(`unsupported certificate_compression_algorithm ${algo}`)
	if (plain.length !== uncompLen) throw new Error('decompressed length mismatch')
	certDecompressCache.set(key, plain)
	certDecompressBytes += plain.length
	while (
		certDecompressBytes > CERT_DECOMPRESS_CACHE_MAX_BYTES ||
		certDecompressCache.size > CERT_DECOMPRESS_CACHE_MAX_ENTRIES
	) {
		const oldest = certDecompressCache.keys().next().value
		if (oldest === undefined) break
		const evicted = certDecompressCache.get(oldest)!
		certDecompressCache.delete(oldest)
		certDecompressBytes -= evicted.length
	}
	return plain
}

// Traffic keys stay the same for a whole epoch. Passing a raw Buffer to `createCipheriv` makes
// Node run `prepareSecretKey → isKeyObject → getKeyObjectSlots` on every TLS record; wrapping it
// once in a KeyObject removes that per-record cost (measured 2.2x faster encrypt, 2.8x decrypt).
// A WeakMap ties the wrapper to the derived Buffer's lifetime, so a key update needs no explicit
// invalidation: the old entry becomes collectible when the old key is dropped.
const secretKeyCache = new WeakMap<Buffer, crypto.KeyObject>()
function secretKey(buf: Buffer): crypto.KeyObject {
	let key = secretKeyCache.get(buf)
	if (!key) {
		key = crypto.createSecretKey(buf)
		secretKeyCache.set(buf, key)
	}
	return key
}

interface ServerKeyShare {
	group: number
	key: Buffer
}

// Everything the ServerHello extension scan turns up, kept together for the key schedule.
interface ServerHelloState {
	legacyVersion: number
	sessionId: Buffer
	cipherSuite: number
	selVersion: number | null
	serverKShare: ServerKeyShare | null
}

interface ClientHelloFingerprint {
	ja3: string
	ja3_str: string
	ja4: string
}

// Second ClientHello after a HelloRetryRequest: the rebuilt key_share plus the cookie to echo.
interface HrrContext {
	keyShareExt: Buffer
	cookieExt: Buffer | null
}

// What a TLS session drives its record layer over. Normally a TCP socket; for an HTTPS proxy it is
// the plaintext Duplex of an outer TLS session, so the inner ClientHello travels inside the proxy's
// app-data records. `setNoDelay` and `connecting` are TCP-only affordances, hence optional.
export interface ByteTransport {
	write(chunk: Uint8Array | string, cb?: (err?: Error | null) => void): boolean
	destroy(error?: Error): unknown
	setNoDelay?(noDelay?: boolean): unknown
	connecting?: boolean
	remoteAddress?: string
	remotePort?: number
	on(event: string, listener: (...args: never[]) => void): unknown
	once(event: string, listener: (...args: never[]) => void): unknown
	removeListener(event: string, listener: (...args: never[]) => void): unknown
}

// An open connection to an HTTP(S) proxy, either freshly opened or checked out of the hop pool.
// `transport` is the raw TCP socket for http/ws, or the outer TLS session's plaintext Duplex for
// https/wss. `detach` removes the previous destination session's listeners before a new CONNECT;
// `close` kills the hop when it is stale or the pool is over capacity.
export interface ProxyHop {
	transport: ByteTransport
	tls: TLS | null
	detach: () => void
	close: () => void
}

interface TLSOptions {
	// Internal test affordance, see the TLS constructor.
	_forceHRRGroup?: number | null
	// Internal: Alt-Svc can move the dial target while SNI / certificate identity stay on
	// the origin. Defaults to `host`; never exposed through the public TLSOptions type.
	sniHost?: string
	verifyTLS?: boolean
	profile?: string | Profile
	// Override the profile's ALPN advertisement. Used by the proxy hop of an HTTPS proxy, which
	// must speak http/1.1 to run a CONNECT exchange (h2 CONNECT is not implemented).
	alpn?: string[]
	// Internal: this session is the OUTER hop of a CONNECT-over-TLS proxy tunnel. Its
	// ClientHello is never seen by the destination, so it must not pollute the reported
	// fingerprint, and its session tickets must not enter the resumption cache.
	proxyTunnel?: boolean
	// TLS 1.3 PSK resumption: offer a cached NewSessionTicket's pre_shared_key on the next
	// connection to the same host. Off by default — a resumed ClientHello carries an extra
	// extension (0x0029) and therefore a different JA3/JA4 than a fresh one.
	resume?: boolean
	// CONNECT tunnel auth for HTTP/HTTPS proxies. Used verbatim as the Proxy-Authorization value
	// (e.g. "Bearer <jwt>"). Any non-null value outranks the proxy URL's Basic credentials, so
	// '' sends no Proxy-Authorization at all.
	proxyAuthorization?: string | null
	// Extra headers sent on the CONNECT request (hop-by-hop to the proxy). A `proxy-authorization`
	// entry fills the auth slot when proxy.authorization is unset — ahead of URL Basic auth, which
	// is the last resort. Both options are validated in the constructor; see headers.ts.
	proxyHeaders?: Record<string, string> | null
	// An already-open proxy hop from lib/proxy-pool.ts. When set, CONNECT is issued over it instead
	// of dialing a new TCP/TLS session to the proxy.
	proxyHop?: ProxyHop | null
}

// A duplex that presents *plaintext HTTP/2 bytes* to Node's http2 session.
// Under the hood it uses your TLS app keys to encrypt/decrypt against the raw TCP socket.
class TLSTransport extends Duplex {
	declare tls: TLS
	declare _ended: boolean
	// Set when the underlying connection is a pooled proxy hop: tearing down the destination
	// session must not destroy the (still reusable) connection to the proxy.
	declare keepUnderlyingAlive: boolean

	constructor(tls: TLS) {
		super()
		this.tls = tls
		this._ended = false
		this.keepUnderlyingAlive = false
		// A fatal TLS alert destroys this Duplex *with* an error, and Node throws if an
		// 'error' has no listener. Most sessions add their own (h2: H2Session; h1: connect.ts
		// retains it for late requests), but an idle pooled HTTPS-proxy hop has neither: the
		// inner session detached its listeners when it was parked. Keep a baseline observer
		// so destroy(err) can never become an uncaught exception; other listeners still fire.
		this.on('error', () => {})
	}

	// Plaintext app bytes -> encrypt with the negotiated record-layer -> write to raw TCP.
	override _write(chunk: Buffer, _enc: BufferEncoding, cb: (error?: Error | null) => void): void {
		try {
			if (!this.tls.handshakeComplete) {
				return cb(new Error('TLS handshake not complete'))
			}
			// RFC 8446 §5.2 / RFC 5246 §6.2.1: a record's plaintext must not exceed 2^14 bytes.
			// A single application write can be far larger (a big POST body, a chunked h1 frame),
			// so split it into <=MAX_PLAIN fragments, each sealed as its own record with the
			// sequence number advancing per record. Sending one oversized record trips the peer's
			// record_overflow alert.
			const MAX_PLAIN = 16384
			// TLS 1.2 path encrypts via its own record layer (different cipher/MAC structure).
			if (this.tls.tls12) {
				if (chunk.length === 0) return cb()
				for (let off = 0; off < chunk.length; off += MAX_PLAIN) {
					this.tls.tls12.encryptAppData(chunk.subarray(off, off + MAX_PLAIN))
				}
				return cb()
			}
			for (let off = 0; off < chunk.length; off += MAX_PLAIN) {
				const frag = chunk.subarray(off, off + MAX_PLAIN)
				const rec = this.tls.encrypt(
					this.tls.clientAppKey,
					this.tls.clientAppIV,
					frag,
					0x17, // inner content type: application data
					this.tls.clientSeq++
				)
				this.tls.socket!.write(rec)
			}
			cb()
		} catch (e) {
			cb(e instanceof Error ? e : new Error(String(e)))
		}
	}

	// Your TLS code will call this.push() with decrypted app data bytes
	override _read(_size: number): void {
		// no-op; we push from TLS when data arrives
	}

	// Peer-address readers, so a session running over this Duplex — the inner half of an
	// HTTPS proxy tunnel — still reports the TCP peer it is really talking to (the proxy).
	get remoteAddress(): string | undefined {
		return this.tls.socket?.remoteAddress
	}
	get remotePort(): number | undefined {
		return this.tls.socket?.remotePort
	}

	// Allow TLS/ALERT to close the readable side cleanly
	endReadable(): void {
		if (!this._ended) {
			this._ended = true
			this.push(null)
		}
	}

	// Surface a destroy so http2 can tear us down
	override _destroy(err: Error | null, cb: (error?: Error | null) => void): void {
		try {
			if (!this.keepUnderlyingAlive) this.tls.socket?.destroy()
		} finally {
			cb(err)
		}
	}
}

// WHATWG URL keeps proxy userinfo percent-encoded; the credentials on the wire are the decoded
// form. A stray '%' that is not a valid escape keeps the literal value rather than throwing.
function decodeUserinfo(value: string): string {
	try {
		return decodeURIComponent(value)
	} catch {
		return value
	}
}

class TLS extends EventEmitter {
	// Fields are declared, never initialised here: `declare` emits nothing, so the object keeps
	// exactly the shape the constructor and the handshake parsers build at runtime.
	declare host: string
	/** SNI / certificate identity; differs from `host` only for Alt-Svc connections. */
	declare sniHost: string
	declare port: number
	declare proxy: string | null
	declare _forceHRRGroup: number | null
	declare verifyTLS: boolean
	declare profile: Profile
	// ALPN override for this session's ClientHello (the proxy hop advertises http/1.1 only).
	declare _alpnOffer: string[] | null
	// True for the outer session of a CONNECT-over-TLS proxy tunnel.
	declare proxyTunnel: boolean
	// The outer session this one runs over, when an HTTPS proxy is in use. Teardown reaches it
	// through `socket` (destroying the inner session destroys the proxy Duplex, which destroys the
	// proxy's TCP socket); the reference is kept so callers can inspect the hop.
	declare _proxyTls: TLS | null
	// CONNECT auth/headers, applied when this session opens an HTTP or HTTPS proxy tunnel.
	declare proxyAuthorization: string | null
	declare proxyHeaders: Record<string, string> | null
	// The hop this session runs through (fresh or reused). lib/connect.ts releases it on close.
	declare proxyHop: ProxyHop | null
	// Listeners installed by _wireSocketListeners, retained so a pooled hop can be detached.
	declare _socketListeners: Array<[string, (...args: never[]) => void]>
	// Set once the byte transport is usable — TCP established, SOCKS5 established, or CONNECT
	// tunnel open. Drives the `transport-ready` event so callers can stop their connect clock.
	declare transportEstablished: boolean

	declare socket: ByteTransport | null
	declare nextStreamId: number
	declare streams: Map<number, unknown>

	declare buf: Buffer
	declare hsBuf: Buffer
	declare encHsBuf: Buffer
	declare appBuf: Buffer

	// Set once the ServerHello is parsed; `cipher` names the suite, `server` its extension picks.
	declare cipher: HashInfo | null
	declare server: ServerHelloState
	declare alpn: string
	declare serverEMS: boolean
	declare transcript: Buffer[]
	declare clientRandom: Buffer | null
	declare serverRandom: Buffer | null
	declare serverCertChain: Buffer[]
	// Set only after a verified Certificate + CertificateVerify pair on a full TLS 1.3 handshake.
	// PSK resumption has its own, verified-ancestry path at Finished instead.
	declare serverAuthenticated: boolean

	// Our half of the key exchange. The MLKEM secret key is opaque outside ./mlkem.ts.
	declare clientPrivateKey: crypto.KeyObject
	declare clientPubRaw32: Buffer
	declare mlkemPk: Buffer | null
	declare mlkemSk: WebCryptoKey | null

	// Key schedule output, in derivation order.
	declare handshakeSecret: Buffer
	declare sHsTraffic: Buffer
	declare cHsTraffic: Buffer
	declare serverHandshakeKey: Buffer
	declare serverHandshakeIV: Buffer
	declare clientHandshakeKey: Buffer
	declare clientHandshakeIV: Buffer
	declare clientAppKey: Buffer
	declare clientAppIV: Buffer
	declare serverAppKey: Buffer
	declare serverAppIV: Buffer
	declare serverSeq: number
	declare clientSeq: number

	declare handshakeComplete: boolean
	declare handshakeKeysReady: boolean
	// ALPS (draft-vvv-tls-alps-01) negotiation. `offeredAlpsTypes` mirrors the codepoints the
	// ClientHello actually carried; `negotiatedAlpsType` is set from the server's
	// EncryptedExtensions. A negotiated ALPS obliges the client to answer with its own
	// EncryptedExtensions (CEE) before Finished — Google rejects the handshake otherwise.
	declare offeredAlpsTypes: number[]
	declare negotiatedAlpsType: number | null
	// SETTINGS frames carried inside the server's ALPS blob (draft-vvv-tls-alps-01 §4). Kept
	// until after certificate authentication, then applied before h2 opens any stream.
	declare alpsServerSettings: h2Frame.SettingsPair[]
	// The TLS 1.2 state machine, installed by _enterTls12 when the server picks 1.2.
	declare tls12: TLS12Handshake | null
	// Stapled OCSP response, written by the TLS 1.2 handshake for the caller to inspect.
	declare ocsp: ParsedOcspResponse | null
	declare h2Transport: TLSTransport | null
	declare h2Session: H2Session | null
	// JA3/JA4 of the ClientHello we put on the wire, emitted as the 'fingerprint' event.
	declare actualFingerprint: ClientHelloFingerprint

	declare _sessionId: Buffer
	declare _grease: ReturnType<typeof pickGreaseTriple>
	declare _nonceBuf?: Buffer
	declare _prematureCloseSurfaced?: boolean

	// TLS 1.3 PSK resumption state. `pskTicket` is the ticket we put in the current
	// ClientHello (null on a full handshake), `pskAccepted` is set from ServerHello, and the
	// two master secrets are captured after the handshake to derive tickets from.
	declare resume: boolean
	declare pskTicket: SessionTicket | null
	declare pskAccepted: boolean
	declare masterSecret: Buffer | null
	declare resumptionMasterSecret: Buffer | null

	constructor(host: string, port: number, proxy: string | null, opts: TLSOptions = {}) {
		super()

		this.host = host
		this.sniHost = opts.sniHost || host
		this.port = port
		this.proxy = proxy
		// Internal test affordance: when set to 0x0017 / 0x0018, CH1 advertises only that
		// group in supported_groups and sends no real key_share, deterministically forcing
		// any TLS 1.3 server to respond with HRR. Not part of the public API.
		this._forceHRRGroup = opts._forceHRRGroup || null
		this._alpnOffer = Array.isArray(opts.alpn) && opts.alpn.length ? opts.alpn : null
		this.proxyTunnel = opts.proxyTunnel === true
		this._proxyTls = null
		this.proxyAuthorization = opts.proxyAuthorization ?? null
		this.proxyHeaders = opts.proxyHeaders ?? null
		this.proxyHop = opts.proxyHop ?? null
		this._socketListeners = []
		// Validated here instead of in sendConnectRequest: the constructor is the one choke point
		// that also covers direct `new TLS()` users, and createTLS constructs inside its Promise
		// executor, so an injected value rejects connect before a socket is opened.
		assertProxyConnectHeaders(this.proxyAuthorization, this.proxyHeaders)
		this.transportEstablished = false

		// Cert chain validation (RFC 5280 + RFC 6125). DEFAULT ON: the chain must terminate
		// in a Node-bundled trusted root, the leaf must have a SubjectAltName matching the
		// host, every link's signature + validity window must check out. Opt out (e.g. for
		// self-signed dev servers) with { verifyTLS: false }.
		this.verifyTLS = opts.verifyTLS !== false

		// Fingerprint profile: drives cipher list, supported_groups, signature_algorithms,
		// ALPN, supported_versions, ALPS, cert compression. Falls back to Chrome 147 defaults
		// if not supplied. Pulled from the global profile registry by name when given a string.
		if (opts.profile) {
			if (typeof opts.profile === 'string') {
				this.profile = profileRegistry.get(opts.profile)
			} else {
				this.profile = opts.profile
			}
		} else {
			this.profile = profileRegistry.get('default')
		}

		this.nextStreamId = 1
		this.socket = null
		this.clientRandom = null
		this.serverRandom = null

		this.buf = Buffer.alloc(0) // raw TCP bytes
		this.hsBuf = Buffer.alloc(0)

		this.encHsBuf = Buffer.alloc(0) // decrypted handshake bytes
		this.appBuf = Buffer.alloc(0) // decrypted app bytes (HTTP/2)

		this.cipher = null

		this.transcript = []

		this.resume = opts.resume === true
		this.pskTicket = null
		this.pskAccepted = false
		this.masterSecret = null
		this.resumptionMasterSecret = null

		this.serverSeq = 0
		this.clientSeq = 0
		this.serverAuthenticated = false

		this.handshakeComplete = false
		this.handshakeKeysReady = false // gates _parseRecords from decrypting before key schedule done
		this.offeredAlpsTypes = []
		this.negotiatedAlpsType = null
		this.alpsServerSettings = []

		// MLKEM state (set by connect() before socket open when the profile offers TLS 1.3).
		this.mlkemPk = null
		this.mlkemSk = null

		this.streams = new Map()

		this.h2Transport = null
		this.h2Session = null
	}

	// True when the active profile will ever build a TLS-1.3 hybrid key_share — i.e. it offers
	// TLS 1.3 in supportedVersions (or didn't set the field, which is Chrome-default) AND its
	// extensionOrder either includes id 51 (key_share) or isn't set (legacy Chrome fallback).
	_profileNeedsMlkem() {
		const t = this.profile?.tls || {}
		const versions = t.supportedVersions
		if (Array.isArray(versions) && versions.length && !versions.includes(0x0304)) return false
		if (Array.isArray(t.extensionOrder) && t.extensionOrder.length) {
			return t.extensionOrder.some((e) => e && !e.grease && e.id === 51)
		}
		return true // legacy chrome147-mac path
	}

	onData(chunk: Buffer): void {
		this.buf = Buffer.concat([this.buf, chunk])
		try {
			this._parseRecords()
		} catch (e) {
			this.emit('error', e)
			this.socket?.destroy()
		}
	}

	connect = async () => {
		// MLKEM-768 keypair is only needed for the TLS 1.3 hybrid key_share. Profiles that don't
		// offer TLS 1.3 (supportedVersions omits 0x0304) — TLS-1.2-only parrots, older Java,
		// some middleboxes — pay no MLKEM cost. Default (no supportedVersions) keeps Chrome
		// behaviour: TLS 1.3 + MLKEM.
		const needMlkem = this._profileNeedsMlkem()
		if (needMlkem) {
			const kem = await generateMlKemKeyPair()
			this.mlkemPk = kem.pk
			this.mlkemSk = kem.sk
		}

		if (this.proxy) {
			const proxyUrl = new URL(this.proxy)
			// SOCKS5: socks5:// or socks5h:// in the proxy URL → use the SOCKS5 client.
			if (proxyUrl.protocol === 'socks5:' || proxyUrl.protocol === 'socks5h:') {
				// SOCKS5 authenticates with the URL's username/password (RFC 1929) and speaks no
				// HTTP, so CONNECT auth headers have nowhere to go. Rejected instead of dropped for
				// the same reason h3+proxy is: a credential the caller believes was sent. An empty
				// header map is a no-op, so it does not count as "supplied".
				if (
					this.proxyAuthorization !== null ||
					(this.proxyHeaders && Object.keys(this.proxyHeaders).length > 0)
				) {
					throw new HellojsError(
						'proxy.authorization/proxy.headers are not supported with socks5:// proxies',
						'EBADOPTS'
					)
				}
				socks5Connect({
					proxyHost: proxyUrl.hostname,
					proxyPort: Number.parseInt(proxyUrl.port || '1080', 10),
					username: proxyUrl.username ? decodeUserinfo(proxyUrl.username) : null,
					password: proxyUrl.password ? decodeUserinfo(proxyUrl.password) : null,
					destHost: this.host,
					destPort: this.port,
					connectTimeoutMs: TCP_CONNECT_TIMEOUT_MS
				})
					.then((sock) => {
						this.socket = sock
						this._wireSocketListeners()
						this._markTransportReady()
						this.startClientHello()
					})
					.catch((err) => this.emit('error', err))
				return
			}
			// https:// and wss:// proxies take a TLS hop to the proxy itself first, then run the
			// CONNECT exchange inside it. Any other scheme (http://, ws://, scheme-less) speaks
			// CONNECT over cleartext, and defaults to port 80.
			const secureHop = proxyUrl.protocol === 'https:' || proxyUrl.protocol === 'wss:'
			const proxyPort = Number(proxyUrl.port) || (secureHop ? 443 : 80)
			if (secureHop) {
				this._connectViaTlsProxy(proxyUrl, proxyPort)
				return
			}

			if (this.proxyHop) {
				// Pooled hop: the TCP connection is already up, so only CONNECT is new.
				const hop = this.proxyHop
				hop.detach()
				this.socket = hop.transport
				this._openTunnel(this.socket, proxyUrl, proxyPort, true)
				return
			}

			const proxyOptions: net.TcpNetConnectOpts = { host: proxyUrl.hostname, port: proxyPort }
			if (dnsCacheAvailable()) proxyOptions.lookup = cachedLookup
			const sock = net.createConnection(proxyOptions)
			this.socket = sock
			this._openTunnel(sock, proxyUrl, proxyPort, false)
		} else {
			// Standard TCP connect. The cached lookup keeps repeated connections to one host from
			// resolving again; it falls back to the runtime resolver on a miss.
			const connectOptions: net.TcpNetConnectOpts = { host: this.host, port: this.port }
			if (dnsCacheAvailable()) connectOptions.lookup = cachedLookup
			const sock = net.createConnection(connectOptions)
			this.socket = sock
			const timer = setTimeout(() => {
				// Carry the code so the error reports as a timeout instead of falling through
				// wrap()'s EPROTO default. When the dial target is a pin or an Alt-Svc
				// alternative, name the identity too — the address alone is not the request.
				const where = this.sniHost !== this.host ? `${this.sniHost} (${this.host})` : this.host
				const err = new Error(`connect timed out (${where}:${this.port})`) as NodeJS.ErrnoException
				err.code = 'ETIMEDOUT'
				sock.destroy(err)
			}, TCP_CONNECT_TIMEOUT_MS)
			timer.unref?.()
			const onError = (err: Error) => {
				clearTimeout(timer)
				this.emit('error', err)
			}
			sock.once('connect', () => {
				clearTimeout(timer)
				sock.removeListener('error', onError)
				this._wireSocketListeners()
				this._markTransportReady()
				this.startClientHello()
			})
			sock.once('error', onError)
		}
	}

	// Attach the post-establishment listeners for `this.socket`. Called once the socket is
	// truly usable (post-TCP-connect, post-CONNECT tunnel, post-SOCKS5 handshake). Any
	// error or premature close from here on MUST be surfaced via this.emit('error') so
	// connect() rejects instead of hanging on the tlsHandshake timer. The pre-fix
	// bug: sockets had 'data'+'close' listeners but no 'error' listener (or one that only
	// logged), so a TCP RST mid-handshake left createTLS waiting on a tls 'error' event
	// that never fired. h2Transport cleanup runs when it exists (post-handshake).
	_wireSocketListeners = () => {
		// The Finished record and the first HTTP/2 frames leave as separate small writes. With
		// Nagle on, the second write waits for the peer's delayed ACK (~40ms on Linux before the
		// request is even on the wire). Browsers, curl and Node's http2 client all disable it.
		this.socket!.setNoDelay?.(true)
		const onData = (data: Buffer) => this.onData(data)
		const onError = (err: Error) => {
			if (this.h2Transport) {
				try {
					this.h2Transport.destroy(err)
				} catch {}
			}
			this.emit('error', err)
		}
		const onClose = () => {
			if (this.h2Transport) {
				// A proxy hop that dies must reach the session tunneled through it as a close, not a
				// clean EOF: endReadable() only pushes null, and an inner handshake mid-flight would
				// sit on that forever. The cleartext path gets this for free from its TCP socket.
				if (this.proxyTunnel) this.h2Transport.destroy()
				else this.h2Transport.endReadable()
			}
			if (this.h2Session && !this.h2Session.closed) this.h2Session.close()
			// Pre-handshake close without a preceding error is still a failure — the peer
			// hung up before the TLS handshake completed. Surface it so connect()
			// rejects immediately instead of waiting on the tlsHandshake timer.
			if (!this.handshakeComplete && !this._prematureCloseSurfaced) {
				this._prematureCloseSurfaced = true
				const err: TLSError = new Error('socket closed before TLS handshake completed')
				err.code = 'ECONNRESET'
				this.emit('error', err)
			}
		}
		this.socket!.on('data', onData)
		this.socket!.on('error', onError)
		this.socket!.on('close', onClose)
		this._socketListeners = [
			['data', onData as (...args: never[]) => void],
			['error', onError as (...args: never[]) => void],
			['close', onClose as (...args: never[]) => void]
		]
	}

	// Strip this session's listeners from a pooled proxy transport so the next CONNECT can start
	// clean. The transport itself stays open — only the destination session is discarded.
	detachSocketListeners(): void {
		for (const [event, listener] of this._socketListeners) {
			try {
				this.socket?.removeListener(event, listener)
			} catch {}
		}
		this._socketListeners = []
	}

	// Open an HTTP CONNECT tunnel for this session over `sock`. `connected` false means the
	// transport still has to come up (wait for TCP 'connect' before writing the request); true
	// means it is already usable — the plaintext Duplex of an established proxy TLS session — and
	// the request goes out immediately. Everything else is common to both proxy flavours: the
	// CONNECT-phase timeout, the response header cap, 2xx acceptance and splicing the TLS bytes a
	// proxy piggybacks onto its CONNECT response.
	_openTunnel(sock: ByteTransport, proxyUrl: URL, proxyPort: number, connected: boolean): void {
		// CONNECT-phase timeout. Without this, a proxy that accepts the connection but never
		// returns the CONNECT response (overloaded, blackholed, malicious) leaves createTLS in
		// lib/connect.ts waiting on tls.on('error') forever.
		const MAX_PROXY_RESP_BYTES = 65536
		let proxyDone = false
		const connectTimer = setTimeout(() => {
			if (proxyDone) return
			const err: TLSError = new Error(`Proxy CONNECT timed out after ${PROXY_CONNECT_TIMEOUT_MS}ms`)
			err.code = 'ETIMEDOUT'
			proxyFail(err)
		}, PROXY_CONNECT_TIMEOUT_MS)
		connectTimer.unref?.()
		const proxyFail = (err: TLSError): void => {
			if (proxyDone) return
			proxyDone = true
			clearTimeout(connectTimer)
			try {
				this.socket?.destroy()
			} catch {}
			// Propagate to TLS listeners — lib/connect.ts's createTLS is awaiting this.
			// Missing emit was the silent-hang bug: socket errors were logged, never surfaced.
			this.emit('error', err)
		}

		const sendConnectRequest = (): void => {
			log.notify(`[socket] connected to proxy ${proxyUrl.hostname}:${proxyPort}`)

			let connectHeaders = `CONNECT ${this.host}:${this.port} HTTP/1.1\r\nHost: ${this.host}:${this.port}\r\n`

			// Precedence: explicit proxy.authorization > proxy.headers['proxy-authorization'] > URL
			// Basic. A non-null proxy.authorization is a complete answer, so '' — or a blank string —
			// sends no Proxy-Authorization even when the proxy URL carries credentials.
			let proxyAuthorization: string | null = this.proxyAuthorization ?? null
			// Null prototype: a header literally named `__proto__` must land as an own entry rather
			// than disappear into the inherited setter.
			const extraHeaders: Record<string, string> = Object.create(null) as Record<string, string>
			if (this.proxyHeaders) {
				for (const [name, value] of Object.entries(this.proxyHeaders)) {
					if (value == null) continue
					const lower = name.toLowerCase()
					if (lower === 'proxy-authorization') {
						if (proxyAuthorization === null) proxyAuthorization = String(value)
					} else {
						extraHeaders[lower] = String(value)
					}
				}
			}
			if (proxyAuthorization === null && proxyUrl.username && proxyUrl.password) {
				proxyAuthorization =
					'Basic ' +
					Buffer.from(`${decodeUserinfo(proxyUrl.username)}:${decodeUserinfo(proxyUrl.password)}`).toString(
						'base64'
					)
			}
			const authValue = proxyAuthorization?.trim() ?? ''
			if (authValue) connectHeaders += `Proxy-Authorization: ${authValue}\r\n`
			for (const [name, value] of Object.entries(extraHeaders)) connectHeaders += `${name}: ${value}\r\n`

			connectHeaders += '\r\n'

			sock.write(connectHeaders)
		}

		let proxyBuf = Buffer.alloc(0)
		const onProxyData = (data: Buffer): void => {
			proxyBuf = Buffer.concat([proxyBuf, data])
			if (proxyBuf.length > MAX_PROXY_RESP_BYTES) {
				const err: TLSError = new Error('Proxy CONNECT response header too large')
				err.code = 'EPROXY'
				return proxyFail(err)
			}
			const sep = proxyBuf.indexOf('\r\n\r\n')
			if (sep === -1) return // wait for more data
			const headerStr = proxyBuf.slice(0, sep).toString('utf8')
			const leftover = proxyBuf.slice(sep + 4) // any TLS bytes the proxy piggybacked
			const [statusLine] = headerStr.split('\r\n')
			// RFC 7230: HTTP/1.x SP status-code SP reason-phrase. Accept any 2xx. Old code
			// did .includes('200') which would match a "200" substring anywhere in the line.
			if (/^HTTP\/1\.[01] 2\d\d\b/.test(statusLine)) {
				log.notify('[proxy] CONNECT tunnel established')
				proxyDone = true
				clearTimeout(connectTimer)
				sock.removeListener('data', onProxyData)
				sock.removeListener('error', onProxyError)
				// The tunnel outlives this handler: `_wireSocketListeners` owns close from here on,
				// and on an HTTPS proxy `sock` is the shared transport of the proxy session.
				sock.removeListener('close', onProxyClose)
				this._wireSocketListeners()
				if (!this.proxyHop) {
					const transport = sock
					const outer = this._proxyTls
					this.proxyHop = {
						transport,
						tls: outer,
						detach: () => this.detachSocketListeners(),
						close: () => {
							if (outer) {
								try {
									outer.socket?.destroy()
								} catch {}
							} else {
								try {
									transport.destroy()
								} catch {}
							}
						}
					}
				}
				this._markTransportReady()
				if (leftover.length) this.onData(leftover)
				this.startClientHello()
			} else {
				// A 407 is reported like any other refusal: credentials come from the proxy URL
				// only, there is no Proxy-Authenticate challenge round.
				const err: TLSError = new Error(`Proxy connection failed: ${statusLine.trim()}`)
				err.code = 'EPROXY'
				proxyFail(err)
			}
		}

		const onProxyError = (err: TLSError): void => {
			// A socket failure before the tunnel is open is the proxy's fault, whatever the
			// transport reports underneath.
			if (!err.code) err.code = 'EPROXY'
			proxyFail(err)
		}

		const onProxyClose = (): void => {
			log.notify('[socket] Connection closed.')
			// If the socket closed before CONNECT completed, surface it as a proxy failure
			// so the awaiting acquire rejects and its per-host slot gets released.
			if (!proxyDone) {
				const err: TLSError = new Error('proxy socket closed before CONNECT completed')
				err.code = 'EPROXY'
				proxyFail(err)
			}
			if (this.h2Transport) this.h2Transport.endReadable()
			if (this.h2Session && !this.h2Session.closed) this.h2Session.close()
		}

		sock.on('data', onProxyData)
		sock.on('error', onProxyError)
		sock.on('close', onProxyClose)

		if (connected) sendConnectRequest()
		else sock.once('connect', sendConnectRequest)
	}

	// CONNECT-over-TLS: run a second TLS session to the proxy itself, send the CONNECT exchange
	// over that session's plaintext Duplex, then handshake to the destination inside the tunnel.
	// Only the proxy ever sees this outer ClientHello, so it is built with `proxyTunnel` (no
	// fingerprint reporting, no resumption caching) and advertises http/1.1 — h2 CONNECT
	// (RFC 9114) is not implemented. The destination's own handshake is untouched, so JA3/JA4 for
	// a proxied request match the unproxied ones byte for byte.
	_connectViaTlsProxy(proxyUrl: URL, proxyPort: number): void {
		if (this.proxyHop) {
			// The outer TLS session to the proxy is still live; reuse its plaintext Duplex.
			const hop = this.proxyHop
			hop.detach()
			this._proxyTls = hop.tls
			this.socket = hop.tls!.h2Transport
			this._openTunnel(this.socket!, proxyUrl, proxyPort, true)
			return
		}

		const outer = new TLS(proxyUrl.hostname, proxyPort, null, {
			verifyTLS: this.verifyTLS,
			profile: this.profile,
			alpn: ['http/1.1'],
			proxyTunnel: true
		})
		this._proxyTls = outer

		let failed = false

		const proxyFail = (cause: unknown, what: string): void => {
			// One report per session: the outer socket error and its close handler both land here.
			if (failed) return
			failed = true
			clearTimeout(hopTimer)
			try {
				outer.socket?.destroy()
			} catch {}
			const err: TLSError = new Error(`${what}: ${errMsg(cause)}`)
			err.code = 'EPROXY'
			this.emit('error', err)
		}

		// A proxy that accepts TCP and then never finishes the handshake would otherwise be bounded
		// only by the caller's signal, so the hop gets the same hard budget the cleartext path
		// gives its CONNECT exchange.
		const hopTimer = setTimeout(
			() => proxyFail(new Error(`timed out after ${PROXY_HOP_TIMEOUT_MS}ms`), 'Proxy TLS handshake'),
			PROXY_HOP_TIMEOUT_MS
		)
		hopTimer.unref?.()

		// Before the tunnel opens, the outer handshake failing IS the proxy failure. Afterwards
		// the Duplex surfaces error/close to this session itself, so don't report it twice.
		outer.on('error', (err) => {
			if (!outer.handshakeComplete) proxyFail(err, 'Proxy TLS handshake failed')
		})

		const onSecure = (): void => {
			if (failed) return
			if (outer.alpn === 'h2') {
				try {
					outer.socket?.destroy()
				} catch {}
				return proxyFail(new Error('proxy selected h2 over ALPN; CONNECT needs http/1.1'), 'Proxy TLS')
			}
			this.socket = outer.h2Transport
			this._openTunnel(this.socket!, proxyUrl, proxyPort, true)
		}
		outer.once('ready', onSecure)
		outer.once('ready-http1', onSecure)

		// The hop budget covers TCP + outer handshake + CONNECT; the tunnel being usable ends it.
		this.once('transport-ready', () => clearTimeout(hopTimer))
		this.once('error', () => clearTimeout(hopTimer))

		outer.connect().catch((err) => proxyFail(err, 'Proxy TLS handshake failed'))
	}

	// The byte transport is usable and CONNECT (where applicable) is open. lib/connect.ts stops its
	// connect clock here: `net.Socket.connecting` cannot express "established" for a session running
	// over a Duplex, so this event is the single source of truth for all four paths (direct TCP,
	// SOCKS5, cleartext CONNECT, CONNECT-over-TLS).
	_markTransportReady(): void {
		if (this.transportEstablished) return
		this.transportEstablished = true
		this.emit('transport-ready')
	}

	_parseRecords() {
		while (this.buf.length >= 5) {
			const header = this.buf.subarray(0, 5)
			const type = header[0]
			const recLen = (header[3] << 8) | header[4]

			if (this.buf.length < 5 + recLen) return

			const payload = this.buf.subarray(5, 5 + recLen)
			const recordBuf = this.buf.subarray(0, 5 + recLen) // exact bytes from the wire
			this.buf = this.buf.subarray(5 + recLen)

			// TLS 1.2 dispatch: once _enterTls12 has installed this.tls12, the TLS12Handshake
			// owns all subsequent records (it handles HANDSHAKE pre-CCS as cleartext, then
			// decrypts under its own key schedule post-CCS, and routes APPLICATION_DATA + ALERT).
			// The very first ServerHello record came through the 1.3 path (which is where the
			// version detection happens), so we ONLY reach the 1.2 branch on subsequent records.
			if (this.tls12) {
				this.tls12.onRecord(type, payload, recordBuf)
				continue
			}

			if (type === MESSAGE_TYPES.HANDSHAKE) {
				this.hsBuf = Buffer.concat([this.hsBuf, payload])
				this._parseHandshakeMessages()
			} else if (type === MESSAGE_TYPES.APPLICATION_DATA) {
				if (!this.handshakeKeysReady && !this.handshakeComplete) {
					// Keys not derived yet (MLKEM decap pending). Re-stash this record into buf and bail; we'll be re-invoked when keys are ready.
					this.buf = Buffer.concat([recordBuf, this.buf])
					return
				}
				this._onEncryptedRecord(recordBuf)
			} else if (type === MESSAGE_TYPES.ALERT) {
				this._handleAlert(payload[0], payload[1], 'cleartext')
			} else if (type === 0x14) {
				// ChangeCipherSpec — TLS 1.3 sends one for middlebox compat; ignore
			} else {
				log.error(`[server] [unknown record type] ${type}`)
			}
		}
	}

	_onEncryptedRecord(record: Buffer): void {
		const key = this.handshakeComplete ? this.serverAppKey : this.serverHandshakeKey
		const iv = this.handshakeComplete ? this.serverAppIV : this.serverHandshakeIV
		const { type, body } = this.decrypt(key, iv, record, this.serverSeq)
		this.serverSeq += 1

		if (type === MESSAGE_TYPES.HANDSHAKE) {
			this.encHsBuf = Buffer.concat([this.encHsBuf, body])
			this._parseDecryptedHandshake()
		} else if (type === MESSAGE_TYPES.APPLICATION_DATA) {
			if (this.handshakeComplete && this.h2Transport) {
				this.h2Transport.push(body)
			} else {
				this.appBuf = Buffer.concat([this.appBuf, body])
			}
		} else if (type === MESSAGE_TYPES.ALERT) {
			this._handleAlert(body[0], body[1], 'encrypted')
		} else {
			log.error(`[server] unknown inner record type: ${type}`)
		}
	}

	// Single home for TLS alert handling. Used by both the cleartext outer-record path
	// and the encrypted inner-record path so that a fatal alert in either always
	// surfaces as an 'error' event with code='ETLS_ALERT' (was previously swallowed
	// on the inner path, leaving callers to hang until their timeout).
	_handleAlert(level: number, desc: number, where: string): void {
		log.error(`[server] [alert ${where}] level=${level} desc=${desc}`)
		if (level === 2) {
			const err: TLSError = new Error(
				`TLS fatal alert from server (${where}): level=${level} description=${desc}`
			)
			err.code = 'ETLS_ALERT'
			err.alertLevel = level
			err.alertDescription = desc
			// Fail live streams FIRST: emit('error') reaches connect(), whose already-settled
			// handler closes the connection (and h2Session.close() would make _fatalError a
			// no-op). A fatal alert after Finished cannot reject connect() any more, so the
			// stream-level failure is the only path that unblocks a waiting request().
			if (this.h2Session) {
				// `closed` is also set by GOAWAY while streams are still draining. Let
				// _fatalError's `destroyed` guard decide; it must still fail those streams.
				this.h2Session._fatalError(err)
			} else if (this.h2Transport) {
				// h1 has no session fan-out. TLSTransport carries a baseline no-op listener
				// (so an idle pooled HTTPS-proxy hop cannot throw), and connect.ts adds a
				// retaining one at ready-http1 so a request starting after the alert still
				// sees the failure. Both receive this destroy(err).
				this.h2Transport.destroy(err)
			}
			this.emit('error', err)
			this.socket?.destroy()
		} else {
			// Warning. TLS 1.3 only really uses close_notify (desc=0) and user_canceled (90).
			// End the readable side if h2 is up; otherwise we're mid-handshake — surface as
			// an error rather than letting connect() hang.
			if (this.h2Transport) {
				this.h2Transport.endReadable()
			} else {
				const err: TLSError = new Error(
					`TLS warning alert during handshake (${where}): level=${level} description=${desc}`
				)
				err.code = 'ETLS_ALERT'
				err.alertLevel = level
				err.alertDescription = desc
				this.emit('error', err)
				this.socket?.destroy()
			}
		}
	}

	_parseHandshakeMessages() {
		while (this.hsBuf.length >= 4) {
			const msgType = this.hsBuf[0]
			const msgLen = this.hsBuf.readUIntBE(1, 3) // 3-byte BE
			if (this.hsBuf.length < 4 + msgLen) return // wait for more

			const header = this.hsBuf.subarray(0, 4)
			const body = this.hsBuf.subarray(4, 4 + msgLen)
			this.hsBuf = this.hsBuf.subarray(4 + msgLen)

			switch (msgType) {
				case MESSAGE_TYPES.SERVER_HELLO: {
					// ServerHello
					this._parseServerHello(body, Buffer.concat([header, body]))
					break
				}
				// (you may also see HelloRetryRequest, but it’s encoded as ServerHello — see below)
				default: {
					// Some servers may coalesce multiple handshake msgs; if you see others before keys,
					// they’re still plaintext in TLS 1.2 but in 1.3 only ServerHello is plaintext.
					break
				}
			}
		}
	}

	_parseDecryptedHandshake() {
		while (this.encHsBuf.length >= 4) {
			const msgType = this.encHsBuf[0]
			const msgLen = this.encHsBuf.readUIntBE(1, 3)
			if (this.encHsBuf.length < 4 + msgLen) return // need more

			const body = this.encHsBuf.subarray(4, 4 + msgLen)
			const full = this.encHsBuf.subarray(0, 4 + msgLen)
			this.encHsBuf = this.encHsBuf.subarray(4 + msgLen)

			// keep transcript EXACTLY as bytes
			switch (msgType) {
				case MESSAGE_TYPES.ENCRYPTED_EXTENSIONS: {
					this.transcript.push(full)
					this._onEncryptedExtensions(body)
					break
				}
				case MESSAGE_TYPES.SERVER_CERTIFICATE: {
					this.transcript.push(full)
					if (!this._ingestServerCertificate(body)) return
					break
				}
				case 0x19: {
					// CompressedCertificate (RFC 8879). Sent in place of Certificate when the
					// client advertised compress_certificate. The compressed wire bytes go into the
					// transcript hash (RFC 8879 §5); we decompress to recover and validate the chain.
					this.transcript.push(full)
					if (!this._ingestCompressedCertificate(body)) return
					break
				}
				case MESSAGE_TYPES.SERVER_CERTIFICATE_VERIFY: {
					// Verify BEFORE adding to the transcript: the signature covers the transcript up
					// to and including the Certificate message (RFC 8446 §4.4.3).
					if (!this._verifyCertificateVerify(body)) return
					this.transcript.push(full)
					break
				}
				case MESSAGE_TYPES.FINISHED: {
					// A valid Finished MAC only proves possession of the handshake traffic secret.
					// On a full handshake it does not prove the peer owns a trusted certificate for
					// the target host: skipping Certificate/CertificateVerify must not reach the
					// key schedule. PSK resumption is allowed only with verified ancestry.
					if (
						this.verifyTLS &&
						!this.serverAuthenticated &&
						!(this.pskAccepted && this.pskTicket?.verified === true)
					) {
						this._certFail('ECERTVALIDATION', 'Server certificate authentication missing before Finished')
						return
					}
					this._validateServerFinished(body)
					this.transcript.push(full)
					this._deriveApplicationKeys()
					this._sendClientFinished()
					break
				}
				case 0x04: {
					// NewSessionTicket is post-handshake: decrypt-only, never transcripted.
					this._handleNewSessionTicket(body)
					break
				}
				default: {
					break
				}
			}
		}
	}

	// Parse + (when verifyTLS) validate the server Certificate message (RFC 8446 §4.4.2). Returns
	// true to continue, or false after emitting an error + destroying the socket.
	_ingestServerCertificate(body: Buffer): boolean {
		try {
			const certs = parseCertificateList(body)
			if (this.verifyTLS) {
				const r = validateChain(certs, this.sniHost)
				if (!r.ok) return this._certFail('ECERTVALIDATION', `certificate validation failed: ${r.reason}`)
			}
			// Only a validated chain may become the leaf used by CertificateVerify.
			this.serverCertChain = certs
			return true
		} catch (e) {
			return this._certFail('ECERTPARSE', `Certificate parse failed: ${errMsg(e)}`)
		}
	}

	// Decompress + validate a CompressedCertificate message (RFC 8879). Only does work under
	// verifyTLS — the trust decision and CertificateVerify are both gated on it.
	_ingestCompressedCertificate(body: Buffer): boolean {
		if (!this.verifyTLS) return true
		try {
			const MAX_CERT_MESSAGE = 262144 // 256 KiB cap on the decompressed message (anti-bomb)
			if (body.length < 8) throw new Error('CompressedCertificate too short')
			const algo = (body[0] << 8) | body[1]
			const uncompLen = (body[2] << 16) | (body[3] << 8) | body[4]
			const compLen = (body[5] << 16) | (body[6] << 8) | body[7]
			if (8 + compLen > body.length) throw new Error('compressed length exceeds message')
			if (uncompLen > MAX_CERT_MESSAGE) throw new Error(`declared cert message too large (${uncompLen})`)
			const comp = body.subarray(8, 8 + compLen)
			const plain = certDecompressCached(algo, comp, uncompLen)
			const certs = parseCertificateList(plain)
			this.serverCertChain = certs
			const r = validateChain(certs, this.sniHost)
			if (!r.ok) return this._certFail('ECERTVALIDATION', `certificate validation failed: ${r.reason}`)
			return true
		} catch (e) {
			return this._certFail('ECERTPARSE', `CompressedCertificate failed: ${errMsg(e)}`)
		}
	}

	// Verify the server CertificateVerify signature (RFC 8446 §4.4.3) under verifyTLS.
	_verifyCertificateVerify(body: Buffer): boolean {
		if (!this.verifyTLS) return true
		try {
			if (!this.serverCertChain || !this.serverCertChain.length) {
				return this._certFail('ECERTVERIFY', 'CertificateVerify with no preceding certificate')
			}
			const scheme = (body[0] << 8) | body[1]
			const sigLen = (body[2] << 8) | body[3]
			const signature = body.subarray(4, 4 + sigLen)
			const transcriptHash = HASH_FNS[this.cipher!.hash](...this.transcript)
			if (!verifyCertVerify({ scheme, signature, leaf: this.serverCertChain[0], transcriptHash })) {
				return this._certFail(
					'ECERTVERIFY',
					`CertificateVerify signature invalid (scheme 0x${scheme.toString(16)})`
				)
			}
			this.serverAuthenticated = true
			return true
		} catch (e) {
			return this._certFail('ECERTVERIFY', `CertificateVerify failed: ${errMsg(e)}`)
		}
	}

	_certFail(code: string, message: string): false {
		const e: TLSError = new Error(message)
		e.code = code
		// Destroy first: a throwing 'error' listener must not leave the socket open.
		this.socket?.destroy()
		this.emit('error', e)
		return false
	}

	_onEncryptedExtensions(body: Buffer): void {
		// Read the ALPN selection from the server's EncryptedExtensions.
		let p = 0
		const extTotal = body.readUInt16BE(p)
		p += 2
		const end = p + extTotal

		while (p + 4 <= end) {
			const et = body.readUInt16BE(p)
			p += 2
			const el = body.readUInt16BE(p)
			p += 2
			const ed = body.subarray(p, p + el)
			p += el

			if (et === 0x0010) {
				// ALPN
				let q = 0
				const listLen = ed.readUInt16BE(q)
				q += 2
				if (listLen > 0) {
					const protoLen = ed[q++]
					this.alpn = ed.subarray(q, q + protoLen).toString('ascii')
				}
			} else if (this.offeredAlpsTypes.includes(et)) {
				// The server negotiated ALPS. It expects a client EncryptedExtensions carrying
				// the application settings before our Finished; see _sendClientEncryptedExtensions.
				this.negotiatedAlpsType = et
				this.alpsServerSettings = this._parseAlpsSettings(ed)
			}
		}
	}

	// The ALPS payload is a sequence of HTTP/2 frames (draft-vvv-tls-alps-01 / Chromium's
	// AlpsDecoder), not a bare SETTINGS list. Google currently puts an ACCEPT_CH frame there;
	// other servers may send SETTINGS. Only SETTINGS affect our flow-control state — we never
	// ACK settings learned this way (the frame was already acknowledged inside the handshake).
	_parseAlpsSettings(data: Buffer): h2Frame.SettingsPair[] {
		const pairs: h2Frame.SettingsPair[] = []
		let off = 0
		while (off + 9 <= data.length) {
			const f = h2Frame.parse(data.subarray(off))
			if (!f) break
			off += f.consumed
			if (f.type === h2Frame.TYPE.SETTINGS && !(f.flags & h2Frame.FLAG.ACK)) {
				pairs.push(...h2Frame.parseSettings(f.payload))
			}
		}
		return pairs
	}

	_validateServerFinished(body: Buffer): void {
		// 1. Get a hash of the transcript up to this point (ClientHello...CertificateVerify)
		const transcriptHash = HASH_FNS[this.cipher!.hash](...this.transcript)

		// 2. Derive the server's finished key from its handshake traffic secret
		const finishedKey = HKDF.ExpandLabel(
			this.sHsTraffic,
			'finished',
			Buffer.alloc(0),
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// 3. Compute the expected verify_data using HMAC
		const expectedVerifyData = crypto.createHmac(this.cipher!.hash, finishedKey).update(transcriptHash).digest()

		// 4. Validate! Use timingSafeEqual to prevent timing attacks.
		if (!crypto.timingSafeEqual(body, expectedVerifyData)) {
			throw new Error('Server Finished verification failed!')
		}
	}

	// draft-vvv-tls-alps-01 §4.1: when the server negotiates ALPS in its EncryptedExtensions the
	// client MUST reply with a client EncryptedExtensions (CEE) after the server Finished and
	// before its own Finished, protected with the client handshake keys at sequence number 0.
	// Chrome 147 sends an empty settings blob here (its HTTP/2 SETTINGS still go on the wire as
	// a normal frame once h2 starts), so we mirror that byte-for-byte.
	_sendClientEncryptedExtensions(): void {
		const settings = Buffer.alloc(0)
		const ext = Buffer.alloc(4 + settings.length)
		ext.writeUInt16BE(this.negotiatedAlpsType!, 0)
		ext.writeUInt16BE(settings.length, 2)
		settings.copy(ext, 4)

		const extLen = Buffer.alloc(2)
		extLen.writeUInt16BE(ext.length, 0)
		const body = Buffer.concat([extLen, ext])
		const len = Buffer.alloc(3)
		len.writeUIntBE(body.length, 0, 3)
		const cee = Buffer.concat([Buffer.from([MESSAGE_TYPES.ENCRYPTED_EXTENSIONS]), len, body])

		// The CEE is part of the Client Handshake Context, so the Finished MAC and the
		// resumption master secret both cover it.
		this.transcript.push(cee)
		const record = this.encrypt(
			this.clientHandshakeKey,
			this.clientHandshakeIV,
			cee,
			MESSAGE_TYPES.HANDSHAKE,
			0 // first client handshake record
		)
		this.socket!.write(record)
	}

	_sendClientFinished() {
		// ALPS CEE goes after the server Finished but before the client Finished. It changes
		// both the transcript hash and the record sequence number of the Finished below.
		if (this.negotiatedAlpsType !== null) this._sendClientEncryptedExtensions()

		// IMPORTANT: The Server Finished message is now part of the transcript for this calculation.
		const transcriptHash = HASH_FNS[this.cipher!.hash](...this.transcript)

		// 1. Derive the client's finished key.
		const finishedKey = HKDF.ExpandLabel(
			this.cHsTraffic,
			'finished',
			Buffer.alloc(0),
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// 2. Compute the verify_data.
		const verifyData = crypto.createHmac(this.cipher!.hash, finishedKey).update(transcriptHash).digest()

		const len = Buffer.alloc(3)
		len.writeUIntBE(this.cipher!.hashLen, 0, 3)

		// 3. Construct the handshake message for Client Finished.
		const finishedMessage = Buffer.concat([
			Buffer.from([MESSAGE_TYPES.FINISHED]), // Handshake Type: Finished
			len, // Length: 32 bytes
			verifyData
		])

		// Resumption master secret (RFC 8446 §7.1) covers the transcript through our Finished.
		// Tickets that arrive later derive their PSK from it via the ticket nonce.
		if (this.resume && this.masterSecret) {
			const th = HASH_FNS[this.cipher!.hash](...this.transcript, finishedMessage)
			this.resumptionMasterSecret = HKDF.ExpandLabel(
				this.masterSecret,
				'res master',
				th,
				this.cipher!.hashLen,
				this.cipher!.hash,
				this.cipher!.hashLen
			)
		}

		// 4. Encrypt the message using the CLIENT HANDSHAKE keys.
		// Note: The client's first encrypted message has sequence number 0.
		const encryptedFinished = this.encrypt(
			this.clientHandshakeKey,
			this.clientHandshakeIV,
			finishedMessage,
			MESSAGE_TYPES.HANDSHAKE,
			this.negotiatedAlpsType === null ? 0 : 1 // CEE consumed sequence number 0 when negotiated
		)
		// this.clientSeq++; // Increment for the next message (application data)

		this.socket!.write(encryptedFinished)

		this.handshakeComplete = true

		// Duplex bridge between TLS plaintext bytes and the h2/h1 layer above.
		this.h2Transport = new TLSTransport(this)

		if (this.alpn === 'h2') {
			// Custom minimal H/2 session — replaces Node's http2.connect() on the hot path.
			// It writes the preface + Chrome 147 SETTINGS + WINDOW_UPDATE through our TLS
			// Duplex (which encrypts on the way out), and parses inbound frames from the
			// decrypted byte stream we push.
			this.h2Session = new H2Session(this.h2Transport, this.profile, this.alpsServerSettings)
			this.h2Session.on('error', (err) => log.error('[h2] session error', err))
			this.h2Session.on('close', () => log.notify('[h2] session closed'))
			this.emit('ready')
		} else {
			// http/1.1
			this.emit('ready-http1')
		}
	}

	// NewSessionTicket (RFC 8446 §4.6.1): derive the resumption PSK from the nonce and cache
	// the ticket for the next connection to this host. Malformed tickets are ignored — they
	// only cost a future full handshake.
	_handleNewSessionTicket(body: Buffer): void {
		// A proxy's ticket is useless for resuming to the destination and would key itself into
		// the host cache under the proxy's name, so the tunnel session never caches one.
		if (this.proxyTunnel) return
		if (!this.resume || !this.resumptionMasterSecret || !this.cipher || !this.server) return
		try {
			let p = 0
			const lifetime = body.readUInt32BE(p)
			p += 4
			const ageAdd = body.readUInt32BE(p)
			p += 4
			const nonceLen = body[p++]
			if (body.length < p + nonceLen + 2) throw new Error('truncated nonce')
			const nonce = body.subarray(p, p + nonceLen)
			p += nonceLen
			const ticketLen = body.readUInt16BE(p)
			p += 2
			if (ticketLen === 0 || body.length < p + ticketLen) throw new Error('truncated ticket')
			// lifetime=0 means "discard immediately" (RFC 8446 §4.6.1).
			if (lifetime === 0) return
			const ticket = Buffer.from(body.subarray(p, p + ticketLen))
			const { hash, hashLen } = this.cipher
			const psk = HKDF.ExpandLabel(this.resumptionMasterSecret, 'resumption', nonce, hashLen, hash, hashLen)
			// A resumed connection must not launder an unverified origin into later requests
			// that ask for verification: carry the ancestry forward.
			const verified = this.pskAccepted ? this.pskTicket?.verified === true : this.verifyTLS
			storeSessionTicket(this.host, this.port, {
				ticket,
				psk,
				cipherSuite: this.server.cipherSuite,
				hash,
				hashLen,
				lifetime,
				ageAdd,
				receivedAt: Date.now(),
				alpn: this.alpn || '',
				sniHost: this.sniHost,
				verified
			})
			log.debug(`[resume] stored session ticket for ${this.host}:${this.port} (${ticketLen}B, ${lifetime}s)`)
		} catch (e) {
			log.notify(`[resume] ignoring malformed NewSessionTicket: ${errMsg(e)}`)
		}
	}

	// Reusable 12-byte nonce scratch buffer + 5-byte header scratch buffer. Sized to fit
	// AES-GCM / ChaCha20-Poly1305 (all use 12-byte nonces). Avoids per-record allocations
	// on the hot encrypt/decrypt path.
	_nonceScratch() {
		return this._nonceBuf || (this._nonceBuf = Buffer.alloc(12))
	}

	// Build TLS 1.3 per-record nonce in place: nonce = iv XOR seq_big_endian (low 8 bytes).
	_writeNonce(iv: Buffer, seq: number): Buffer {
		const out = this._nonceScratch()
		iv.copy(out, 0, 0, 12)
		// XOR the 64-bit big-endian sequence number into the low 8 bytes.
		// seq is a JS number so up to 2^53 safe.
		const hi = Math.floor(seq / 0x100000000) >>> 0
		const lo = seq >>> 0
		out[4] ^= (hi >>> 24) & 0xff
		out[5] ^= (hi >>> 16) & 0xff
		out[6] ^= (hi >>> 8) & 0xff
		out[7] ^= hi & 0xff
		out[8] ^= (lo >>> 24) & 0xff
		out[9] ^= (lo >>> 16) & 0xff
		out[10] ^= (lo >>> 8) & 0xff
		out[11] ^= lo & 0xff
		return out
	}

	encrypt(key: Buffer, iv: Buffer, plaintext: Buffer, innerType: number, seq: number): Buffer {
		// payloadLength = plaintext + 1-byte innerType + 16-byte AEAD tag.
		const payloadLength = plaintext.length + 1 + 16

		// 5-byte TLSCiphertext header. New Buffer per call — small (5 bytes), and used both
		// as AAD and as the on-wire header so we'd need to keep both views consistent if we
		// pooled it. Cheap enough to leave alone.
		const header = Buffer.from([0x17, 0x03, 0x03, (payloadLength >> 8) & 0xff, payloadLength & 0xff])

		const nonce = this._writeNonce(iv, seq)
		const cipher = crypto.createCipheriv(this.cipher!.aead as crypto.CipherGCMTypes, secretKey(key), nonce, {
			authTagLength: 16
		})

		// 4. Set the AAD using the FINALIZED header. This is the critical step.
		cipher.setAAD(header)

		// 5. Encrypt the plaintext and the inner content type.
		const encryptedContent = Buffer.concat([
			cipher.update(plaintext),
			cipher.update(Buffer.from([innerType])),
			cipher.final()
		])

		// 6. Get the authentication tag.
		const authTag = cipher.getAuthTag()

		// 7. The full record is the final header + encrypted content + auth tag.
		return Buffer.concat([header, encryptedContent, authTag])
	}

	decrypt(keyBuf: Buffer, ivBuf: Buffer, rec: Buffer, seq: number): { type: number; body: Buffer } {
		if (!Buffer.isBuffer(rec)) throw new Error('decrypt(): rec must be a Buffer')
		if (rec.length < 5) throw new Error('decrypt(): record too short')

		const header = rec.subarray(0, 5) // 5-byte TLSCiphertext header
		const len = (header[3] << 8) | header[4] // 0x0119 = 281
		const body = rec.subarray(5, 5 + len) // ciphertext||tag

		if (rec.length !== 5 + len) {
			throw new Error(`bad record framing: rec.length=${rec.length}, header.len=${len}`)
		}

		// Split tag
		const tag = body.subarray(-16)
		const ct = body.subarray(0, -16)

		const nonce = this._writeNonce(ivBuf, seq)
		const dec = crypto.createDecipheriv(this.cipher!.aead as crypto.CipherGCMTypes, secretKey(keyBuf), nonce, {
			authTagLength: 16
		})

		dec.setAAD(header)
		dec.setAuthTag(tag)

		const pt = Buffer.concat([dec.update(ct), dec.final()])

		// TLS 1.3: last byte is inner content type; strip zero padding before it
		let contentTypeBoundary = pt.length - 1
		while (contentTypeBoundary >= 0 && pt[contentTypeBoundary] === 0x00) {
			contentTypeBoundary--
		}

		if (contentTypeBoundary < 0) {
			// This should not happen in a valid record
			throw new Error('Bad record: all zeros in plaintext')
		}

		const innerContentType = pt[contentTypeBoundary]
		const inner = pt.subarray(0, contentTypeBoundary)

		return {
			type: innerContentType,
			body: inner
		}
	}

	_parseServerHello(body: Buffer, fullMsgBytes: Buffer): void {
		this.transcript.push(fullMsgBytes)

		let o = 0
		const legacyVersion = body.readUInt16BE(o)
		o += 2 // expect 0x0303
		const random = body.subarray(o, o + 32)
		o += 32

		// Detect HelloRetryRequest (TLS 1.3) — special "random" value
		const HRR_MAGIC = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex')
		const isHRR = HRR_MAGIC.equals(random)

		const sidLen = body[o++] // 1 byte
		const sessionId = body.subarray(o, o + sidLen)
		o += sidLen

		const cipherSuite = body.readUInt16BE(o)
		o += 2 // e.g., 0x1301
		// Convert cipher to hex
		const cipherHex = cipherSuite.toString(16)
		this.cipher = HASHES[cipherHex]

		o++ // legacy_compression_method (always 0x00 in TLS 1.3)

		const extTotalLen = body.readUInt16BE(o)
		o += 2

		// Iterate extensions
		let selVersion = null
		let serverKShare = null
		let hrrSelectedGroup = null
		let hrrCookie = null
		let selAlpn = null
		let serverEMS = false // server echoed extended_master_secret (RFC 7627)
		let pskSelected = false // server accepted an offered pre_shared_key (RFC 8446 §4.2.11)

		const end = o + extTotalLen
		while (o + 4 <= end) {
			const extType = body.readUInt16BE(o)
			o += 2
			const extLen = body.readUInt16BE(o)
			o += 2
			const extData = body.subarray(o, o + extLen)
			o += extLen

			if (extType === 0x002b) {
				// supported_versions (ServerHello / HRR)
				selVersion = extData.readUInt16BE(0) // expect 0x0304
			} else if (extType === 0x0010) {
				// application_layer_protocol_negotiation (ALPN)
				// u16 list_len | (u8 name_len, name)+ — ServerHello always selects exactly one.
				if (extData.length >= 3) {
					const nameLen = extData[2]
					selAlpn = extData.subarray(3, 3 + nameLen).toString('ascii')
				}
			} else if (extType === 0x0017) {
				// extended_master_secret (RFC 7627) — empty body
				serverEMS = true
			} else if (extType === 0x0033) {
				// key_share
				if (isHRR) {
					// HRR key_share is just selected_group (2 bytes), no key
					hrrSelectedGroup = extData.readUInt16BE(0)
				} else {
					const group = extData.readUInt16BE(0)
					const klen = extData.readUInt16BE(2)
					const key = extData.subarray(4, 4 + klen)
					serverKShare = { group, key }
				}
			} else if (extType === 0x002c && isHRR) {
				// cookie (HRR only)
				const cklen = extData.readUInt16BE(0)
				hrrCookie = extData.subarray(2, 2 + cklen)
			} else if (extType === 0x0029) {
				// pre_shared_key — the server resumed the session. We offer at most one PSK,
				// so selected_identity must be 0.
				pskSelected = true
			}
			// ignore others
		}

		if (isHRR) {
			return this._handleHelloRetryRequest(hrrSelectedGroup, hrrCookie)
		}

		// Save fields, then derive shared secret & handshake keys
		this.server = {
			legacyVersion,
			sessionId,
			cipherSuite,
			selVersion,
			serverKShare
		}
		if (selAlpn) this.alpn = selAlpn
		this.serverEMS = serverEMS

		if (pskSelected) {
			const err: TLSError | null = !this.pskTicket
				? new Error('ServerHello selected a PSK that was never offered')
				: this.cipher.hash !== this.pskTicket.hash
					? new Error(
							`ServerHello selected a PSK whose hash (${this.pskTicket.hash}) does not match the negotiated suite (${this.cipher.hash})`
						)
					: null
			if (err) {
				err.code = 'ETLSPSK'
				this.emit('error', err)
				this.socket?.destroy()
				return
			}
		}
		this.pskAccepted = pskSelected
		if (pskSelected) log.notify('[resume] server accepted the offered PSK')
		else if (this.pskTicket) log.debug('[resume] server rejected the offered PSK; full handshake')

		// Version dispatch:
		//   supported_versions=0x0304 → TLS 1.3 (existing path).
		//   No supported_versions ext + legacy_version=0x0303 → TLS 1.2.
		//   Anything else (TLS 1.0/1.1, or weird) → reject.
		if (this.server.selVersion === 0x0304) {
			return this._onServerHelloParsed()
		}
		if (this.server.selVersion == null && legacyVersion === 0x0303) {
			return this._enterTls12({ random, sessionId, cipherSuite })
		}
		this.emit(
			'error',
			new Error(
				`server picked an unsupported TLS version (legacy=0x${legacyVersion.toString(16)} selected=${this.server.selVersion})`
			)
		)
		this.socket?.destroy()
	}

	// RFC 8446 §4.1.4: handle HelloRetryRequest. The server is telling us it wants a key_share
	// for a different group than we offered. We must:
	//   1. Replace CH1 in the transcript with a synthetic message_hash record (§4.4.1).
	//   2. Generate a fresh key for the server's selected group.
	//   3. Resend ClientHello (CH2) identical to CH1 except: new key_share, optional cookie.
	_handleHelloRetryRequest(selectedGroup: number | null, cookieBytes: Buffer | null): void {
		log.notify(
			`[hrr] server demands key_share group=0x${(selectedGroup || 0).toString(16)}` +
				(cookieBytes ? ` cookie=${cookieBytes.length}B` : '')
		)

		if (selectedGroup == null) {
			const err: TLSError = new Error('HelloRetryRequest: server did not include a key_share extension')
			err.code = 'EHRR'
			this.emit('error', err)
			this.socket?.destroy()
			return
		}
		if (selectedGroup === 0x11ec || selectedGroup === 0x001d) {
			// We already sent a key_share for both of these; an HRR demanding them is a server bug.
			const err: TLSError = new Error(
				`HelloRetryRequest: server requested 0x${selectedGroup.toString(16)} which we already offered`
			)
			err.code = 'EHRR'
			this.emit('error', err)
			this.socket?.destroy()
			return
		}

		let publicRaw
		try {
			publicRaw = this._generateKeyForGroup(selectedGroup)
		} catch (e) {
			const err: TLSError = new Error(
				`HelloRetryRequest: unsupported group 0x${selectedGroup.toString(16)}: ${errMsg(e)}`
			)
			err.code = 'EHRR'
			this.emit('error', err)
			this.socket?.destroy()
			return
		}

		// Transcript reset (§4.4.1): synthetic CH1 = message_hash(0xFE) || uint24(hashLen) || H(CH1).
		const chBytes = this.transcript[0]
		const hrrBytes = this.transcript[1]
		const h = crypto.createHash(this.cipher!.hash).update(chBytes).digest()
		const lenBuf = Buffer.alloc(3)
		lenBuf.writeUIntBE(h.length, 0, 3)
		const synthetic = Buffer.concat([Buffer.from([0xfe]), lenBuf, h])
		this.transcript = [synthetic, hrrBytes]

		const keyShareExt = CreateKeyShareSingle(selectedGroup, publicRaw)
		const cookieExt = cookieBytes ? CreateCookieExtension(cookieBytes) : null
		this.startClientHello({ keyShareExt, cookieExt })
	}

	_generateKeyForGroup(group: number): Buffer {
		if (group === 0x0017) {
			// secp256r1 (P-256)
			const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
			this.clientPrivateKey = privateKey
			const der = publicKey.export({ type: 'spki', format: 'der' })
			return der.subarray(-65) // 0x04 || X(32) || Y(32)
		}
		if (group === 0x0018) {
			// secp384r1 (P-384)
			const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
			this.clientPrivateKey = privateKey
			const der = publicKey.export({ type: 'spki', format: 'der' })
			return der.subarray(-97) // 0x04 || X(48) || Y(48)
		}
		throw new Error(`group not implemented: 0x${group.toString(16)}`)
	}

	// Enter the TLS 1.2 state machine. From this point onwards records get routed via
	// this.tls12 instead of the 1.3 paths in _parseRecords / _parseDecryptedHandshake.
	_enterTls12({ random, sessionId, cipherSuite }: { random: Buffer; sessionId: Buffer; cipherSuite: number }): void {
		try {
			this.tls12 = new TLS12Handshake(this, { random, sessionId, cipherSuite })
		} catch (e) {
			this.emit('error', e)
			this.socket?.destroy()
		}
	}

	_onServerHelloParsed() {
		// Now that we know the server picked TLS 1.3, send the dummy ChangeCipherSpec
		// record for middlebox compatibility (RFC 8446 §D.4). We deferred this from
		// startClientHello so that the TLS 1.2 fallback path doesn't get tripped up by
		// a strict-1.2 server interpreting an early CCS as a real protocol event.
		this.socket!.write(Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]))

		const group = this.server.serverKShare!.group
		const serverShareKey = this.server.serverKShare!.key

		const finishKeyDerivation = (shared: Buffer): void => {
			// Hash the whole transcript: [CH, SH] on the standard path, or
			// [synthetic_CH1, HRR, CH2, SH] when an HRR happened. Both produce the
			// correct ClientHello…ServerHello transcript hash for handshake_secret derivation.
			const thSH = HASH_FNS[this.cipher!.hash](...this.transcript)
			this._completeHandshakeKeySchedule(shared, thSH)
		}

		if (group === 0x001d) {
			// X25519 — async (Web Crypto). Key generation stays in node:crypto; only the exchange
			// avoids diffieHellman(), which rejects peer keys imported from raw/SPKI in workerd.
			// Same single-.catch shape as the hybrid path below: a throw in finishKeyDerivation or
			// in the _parseRecords re-drive must become an emitted 'error', not an unhandled rejection.
			const myPubDer = crypto.createPublicKey(this.clientPrivateKey).export({ type: 'spki', format: 'der' })
			const myPubRaw = myPubDer.subarray(-32)
			if (!myPubRaw.equals(this.clientPubRaw32)) {
				throw new Error('X25519 mismatch: privateKey does not match the public sent in ClientHello')
			}
			deriveX25519SharedSecret(this.clientPrivateKey, serverShareKey)
				.then((shared) => {
					finishKeyDerivation(shared)
					this._parseRecords() // re-drive any records that arrived while we awaited
				})
				.catch((err) => {
					log.error(`[x25519/handshake] failed: ${err.message}`)
					this.emit('error', err)
					this.socket?.destroy()
				})
		} else if (group === 0x11ec) {
			// X25519MLKEM768 — async (decap). CRITICAL: use a single .catch so that a throw
			// inside the success handler (finishKeyDerivation → _completeHandshakeKeySchedule,
			// or _parseRecords driving parsers that throw on bad crypto / bad frames) becomes
			// an emitted 'error' rather than an unhandled promise rejection. Two-arg
			// .then(ok, err) does NOT catch throws from `ok` — that path used to hang the
			// handshake until the caller's tlsHandshake timer fired.
			deriveHybridSharedSecret(serverShareKey, this.mlkemSk!, this.clientPrivateKey)
				.then((shared) => {
					finishKeyDerivation(shared)
					this._parseRecords() // re-drive any records that arrived while we awaited
				})
				.catch((err) => {
					log.error(`[mlkem/handshake] failed: ${err.message}`)
					this.emit('error', err)
					this.socket?.destroy()
				})
		} else if (group === 0x0017 || group === 0x0018) {
			// secp256r1 / secp384r1 — used on the HRR fallback path. Server's share is the
			// uncompressed point (0x04 || X || Y). createECDH returns the shared X.
			const curve = group === 0x0017 ? 'prime256v1' : 'secp384r1'
			const expectedLen = group === 0x0017 ? 65 : 97
			if (serverShareKey.length !== expectedLen || serverShareKey[0] !== 0x04) {
				const err: TLSError = new Error(
					`bad ECDHE server share for 0x${group.toString(16)}: len=${serverShareKey.length}`
				)
				this.emit('error', err)
				this.socket?.destroy()
				return
			}
			const ecdh = crypto.createECDH(curve)
			// Set our private from the privateKey JWK 'd' (raw scalar).
			const jwk = this.clientPrivateKey.export({ format: 'jwk' })
			const d = Buffer.from(jwk.d!, 'base64url')
			ecdh.setPrivateKey(d)
			const shared = ecdh.computeSecret(serverShareKey)
			finishKeyDerivation(shared)
		} else {
			const err: TLSError = new Error(`Unsupported key_share group from server: 0x${group.toString(16)}`)
			this.emit('error', err)
			this.socket?.destroy()
			return
		}
	}

	_completeHandshakeKeySchedule(shared: Buffer, thSH: Buffer): void {
		const zeros = Buffer.alloc(this.cipher!.hashLen, 0x00)
		// With a resumed PSK the Early Secret is extracted from the PSK instead of zeros
		// (RFC 8446 §7.1). The rest of the schedule — including the master secret — is identical.
		const earlySecret =
			this.pskAccepted && this.pskTicket
				? HKDF.Extract(this.cipher!.hash, zeros, this.pskTicket.psk)
				: HKDF.Extract(this.cipher!.hash, zeros, zeros)

		// sha256(''), not an empty buffer/str
		const emptyHash = crypto.createHash(this.cipher!.hash).update(Buffer.alloc(0)).digest()

		// derived_secret0 = Expand-Label(early_secret, "derived", "", HashLen)
		const derived0 = HKDF.ExpandLabel(
			earlySecret,
			'derived',
			emptyHash,
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// handshake_secret = HKDF-Extract(derived0, shared_secret)
		this.handshakeSecret = HKDF.Extract(this.cipher!.hash, derived0, shared)

		// Traffic secrets
		this.sHsTraffic = HKDF.ExpandLabel(
			this.handshakeSecret,
			's hs traffic',
			thSH,
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		this.cHsTraffic = HKDF.ExpandLabel(
			this.handshakeSecret,
			'c hs traffic',
			thSH,
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// Finally: keys & IVs for the handshake phase
		this.serverHandshakeKey = HKDF.ExpandLabel(
			this.sHsTraffic,
			'key',
			Buffer.alloc(0),
			this.cipher!.keyLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		this.serverHandshakeIV = HKDF.ExpandLabel(
			this.sHsTraffic,
			'iv',
			Buffer.alloc(0),
			this.cipher!.ivLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// (For completeness, the client side too)
		this.clientHandshakeKey = HKDF.ExpandLabel(
			this.cHsTraffic,
			'key',
			Buffer.alloc(0),
			this.cipher!.keyLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		this.clientHandshakeIV = HKDF.ExpandLabel(
			this.cHsTraffic,
			'iv',
			Buffer.alloc(0),
			this.cipher!.ivLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		this.handshakeKeysReady = true
	}

	_deriveApplicationKeys() {
		// 1. Get the hash of the full handshake transcript up to this point.
		const transcriptHash = HASH_FNS[this.cipher!.hash](...this.transcript)

		// 2. Derive the master secret from the handshake secret.
		const emptyHash = crypto.createHash(this.cipher!.hash).update(Buffer.alloc(0)).digest()
		const derivedSecret = HKDF.ExpandLabel(
			this.handshakeSecret,
			'derived',
			emptyHash,
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		const masterSecret = HKDF.Extract(this.cipher!.hash, derivedSecret, Buffer.alloc(this.cipher!.hashLen, 0x00))
		this.masterSecret = masterSecret

		// 3. Derive client and server application traffic secrets.
		const cAppTraffic = HKDF.ExpandLabel(
			masterSecret,
			'c ap traffic',
			transcriptHash,
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		const sAppTraffic = HKDF.ExpandLabel(
			masterSecret,
			's ap traffic',
			transcriptHash,
			this.cipher!.hashLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// 4. Derive the final keys and IVs for application data.
		this.clientAppKey = HKDF.ExpandLabel(
			cAppTraffic,
			'key',
			Buffer.alloc(0),
			this.cipher!.keyLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		this.clientAppIV = HKDF.ExpandLabel(
			cAppTraffic,
			'iv',
			Buffer.alloc(0),
			this.cipher!.ivLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		this.serverAppKey = HKDF.ExpandLabel(
			sAppTraffic,
			'key',
			Buffer.alloc(0),
			this.cipher!.keyLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)
		this.serverAppIV = HKDF.ExpandLabel(
			sAppTraffic,
			'iv',
			Buffer.alloc(0),
			this.cipher!.ivLen,
			this.cipher!.hash,
			this.cipher!.hashLen
		)

		// Reset sequence numbers for the application data phase
		this.clientSeq = 0
		this.serverSeq = 0
	}

	startClientHello = (hrrCtx: HrrContext | null = null): void => {
		// Construct the record header for the clientHello
		// We don't know the lengths yet so we leave them out until the end
		// 0x16: Handshake
		// 0x03 0x01: TLS 1.3
		const recordHeader = Buffer.from([MESSAGE_TYPES.HANDSHAKE, 0x03, 0x01])

		// 0x01: ClientHello
		const handshakeHeader = Buffer.from([MESSAGE_TYPES.CLIENT_HELLO])

		// 0x03 0x03: TLS1.2 (But used for TLS1.3 too for legacy support)
		const legacyVersion = Buffer.from([0x03, 0x03])

		// On HRR retransmit, RFC 8446 §4.1.2 requires CH2 to be identical to CH1 except for the
		// allowed changes (key_share, optional cookie). Reuse the saved clientRandom, sessionId,
		// and GREASE values from CH1 so everything else stays bit-identical.
		if (!hrrCtx) {
			this.clientRandom = crypto.randomBytes(32)
			this._sessionId = crypto.randomBytes(32)
			this._grease = pickGreaseTriple()
		}
		const sessionId = this._sessionId
		const sessionIdLength = Buffer.from([sessionId.length])
		const grease = this._grease

		// Cipher list. Driven by the active fingerprint profile so a parrot'd Chrome 148/etc
		// can reorder/swap ciphers without touching this file. Profile MUST be set by the
		// constructor. useGrease=false (set by fromPeet when the input had zero GREASE) skips
		// every GREASE-injection site — required to round-trip non-Chrome / TLS-1.2-only parrots.
		const useGrease = this.profile.tls.useGrease !== false
		const profileCiphers = this.profile.tls.ciphers
		const cipherList = useGrease ? [(grease.a << 8) | grease.a, ...profileCiphers] : [...profileCiphers]
		const cipherSuites = Buffer.alloc(cipherList.length * 2)
		cipherList.forEach((id, i) => cipherSuites.writeUInt16BE(id, i * 2))

		const cipherSuitesLength = Buffer.alloc(2)
		cipherSuitesLength.writeUInt16BE(cipherSuites.length, 0)

		const compression = Buffer.from([0x01, 0x00])

		let keyShareExtension: Buffer | null = null
		if (hrrCtx) {
			// CH2 after HRR — single key_share for server-requested group; the new private key
			// was generated by _handleHelloRetryRequest and lives on this.clientPrivateKey.
			keyShareExtension = hrrCtx.keyShareExt
		} else if (this._profileNeedsMlkem()) {
			// TLS-1.2-only profiles skip key_share construction entirely (saves an X25519 keygen
			// plus the MLKEM concat). id 51 is filtered out of middleIds below so EXT_BUILDERS[51]
			// is never invoked; this also covers profiles without extensionOrder that fall back
			// to LEGACY_CHROME_IDS.
			const keyShare = CreateKeyShareX25519(grease.c, this.mlkemPk, { useGrease })
			this.clientPrivateKey = keyShare.privateKey
			this.clientPubRaw32 = keyShare.publicRaw32
			keyShareExtension = keyShare.extension
		}

		// Build all the extensions, driven by the fingerprint profile.
		const ptls = this.profile.tls

		// Builders keyed by IANA extension ID. Each is a thunk so we only materialize the
		// extensions a profile actually lists. Profiles that don't set extensionOrder fall
		// back to the legacy "every Chrome 147 extension" set defined below. key_share and
		// server_name are the builders that can legitimately return null (no key_share
		// constructed; an IP-literal proxy host, which RFC 6066 forbids in SNI).
		const skipSni = this.proxyTunnel && net.isIP(this.sniHost) !== 0
		// A peet capture can contain BOTH the current (17613) and legacy (17513) ALPS ids. The
		// shared alpsExtensionType override describes one codepoint, so applying it to every ALPS
		// builder would emit that id twice (duplicate-extension rejection) or silently rewrite a
		// legacy-only capture to the Chrome default. Use the override only when it is the sole
		// ALPS id actually listed by the profile; otherwise each builder keeps its own codepoint.
		const alpsIds = new Set([17613, 17513, 17517])
		const override = ptls.alpsExtensionType
		const explicitOrder = Array.isArray(ptls.extensionOrder) && ptls.extensionOrder.length > 0
		const listedAlps = explicitOrder
			? new Set(
					(ptls.extensionOrder ?? []).flatMap((e) => (e.grease ? [] : [e.id])).filter((id) => alpsIds.has(id))
				)
			: new Set(override != null && alpsIds.has(override) ? [override] : [17613])
		const alpsTypeFor = (ownId: number): number =>
			listedAlps.size === 1 && listedAlps.has(override ?? -1) ? (override as number) : ownId
		const EXT_BUILDERS: Record<number, () => Buffer | null> = {
			0: () => (skipSni ? null : CreateSNIExtension(this.sniHost)), // server_name
			5: () => CreateStatusRequestExtension(ptls.statusRequest), // status_request
			10: () => CreateSupportedGroupsExtension(grease.c, ptls.supportedGroups, { useGrease }), // supported_groups
			11: () => CreateECPointFormatsExtension(), // ec_point_formats
			13: () => CreateSignatureAlgorithmsExtension(ptls.signatureAlgorithms), // signature_algorithms
			16: () => CreateALPNExtension(this._alpnOffer || ptls.alpn || ['h2', 'http/1.1']), // alpn
			17: () => CreateStatusRequestV2Extension(ptls.statusRequestV2), // status_request_v2 (RFC 6961)
			18: () => CreateSignedCertificateTimestampExtension(), // signed_certificate_timestamp
			21: () => CreatePaddingExtension(ptls.paddingLength ?? 0), // padding
			23: () => CreateExtendedMasterSecretExtension(), // extended_master_secret
			27: () => CreateCompressCertificateExtension(ptls.certCompressionAlgorithms), // compress_certificate
			35: () => createSessionTicketExtension(), // session_ticket
			43: () => CreateSupportedVersionsExtension(grease.b, ptls.supportedVersions, { useGrease }), // supported_versions
			45: () => CreatePSKExchangeModesExtension(), // psk_key_exchange_modes
			50: () =>
				CreateSignatureAlgorithmsCertExtension(
					// signature_algorithms_cert
					ptls.signatureAlgorithmsCertRaw
						? { raw: ptls.signatureAlgorithmsCertRaw }
						: ptls.signatureAlgorithmsCert
							? { sigalgs: ptls.signatureAlgorithmsCert }
							: { sigalgs: ptls.signatureAlgorithms || [] }
				),
			51: () => keyShareExtension, // key_share (null when TLS 1.2-only)
			17613: () => CreateApplicationSettingsExtension(ptls.alpsProtocols, alpsTypeFor(17613)), // ALPS v1
			17513: () => CreateApplicationSettingsExtension(ptls.alpsProtocols, alpsTypeFor(17513)), // legacy ALPS (0x4469)
			17517: () => CreateApplicationSettingsExtension(ptls.alpsProtocols, alpsTypeFor(17517)), // ALPS v2
			65037: () => CreateEncryptedClientHelloExtension(), // ECH GREASE
			65281: () => CreateRenegotationExtension(), // renegotiation_info
			// Chrome 150+ ClientHello extensions. Bodies are static/opaque and are
			// not part of JA3/JA4/PeetPrint (those hash extension id + order only),
			// so emitting the captured bytes reproduces a real Chrome 15x JA4
			// (t13d1518h2_… instead of the t13d1516h2_… you get when they're missing).
			4832: () => Buffer.from([0x12, 0xe0, 0x00, 0x02, 0x0f, 0xa0]), // 0x12e0
			51764: () => {
				// 0xca34
				const body = Buffer.from(
					'00b808839a648c9b2d010804d679090504d679090104d679090408839a648c9b2d011204d679090d04d679090a0582df13021304d679090c08839a648c9b2d010b0582df13020d04d67909060582df13020604d679090f0582df13020e08839a648c9b2d01070582df13020108839a648c9b2d010a0582df13021404d679090b08839a648c9b2d01090582df13020f04d67909070582df13021208839a648c9b2d010c08839a648c9b2d010d04d679090808839a648c9b2d0113',
					'hex'
				)
				const len = Buffer.alloc(2)
				len.writeUInt16BE(body.length, 0)
				return Buffer.concat([Buffer.from([0xca, 0x34]), len, body])
			}
		}

		// Register verbatim-body builders for any extension IDs the profile captured via
		// fromPeet that don't have a semantic builder above. Explicit per-ID registration
		// (rather than a silent fallback) so the "unknown ID with no builder" warning still
		// fires when the profile lists an ID but doesn't provide its bytes. Semantic builders
		// always win: an ID present in both maps uses the semantic one.
		if (ptls.rawExtensionBodies && typeof ptls.rawExtensionBodies === 'object') {
			for (const [idStr, body] of Object.entries(ptls.rawExtensionBodies)) {
				const id = Number(idStr)
				if (!Number.isFinite(id)) continue
				if (EXT_BUILDERS[id] != null) continue // semantic builder wins
				EXT_BUILDERS[id] = () => CreateRawExtension(id, body)
			}
		}

		// Compute which extension IDs the profile wants in the middle block. If
		// profile.tls.extensionOrder is present, it's authoritative: GREASE markers are dropped
		// (we add our own boundary GREASEs). Unknown IDs warn loudly — silent drops corrupt the
		// fingerprint without explanation and have to be discovered by diffing wire captures.
		// Profiles can set tls.strictExtensions=true to throw instead.
		const LEGACY_CHROME_IDS = [13, 27, 43, 51, 10, 16, 0, 23, 18, 5, 45, 17613, 65037, 11, 35, 65281]
		let middleIds: number[]
		if (Array.isArray(ptls.extensionOrder) && ptls.extensionOrder.length) {
			middleIds = []
			for (const e of ptls.extensionOrder) {
				if (!e || e.grease) continue
				if (EXT_BUILDERS[e.id] != null) {
					middleIds.push(e.id)
				} else {
					const msg = `extensionOrder includes id ${e.id} (0x${e.id.toString(16)}) but no builder is registered — fingerprint will not match`
					if (ptls.strictExtensions) throw new Error(`tls: ${msg}`)
					log.notify(`[ext] WARN ${msg}`)
				}
			}
		} else {
			middleIds = LEGACY_CHROME_IDS.slice()
		}

		// Filled from the built extension bytes below: a server reply may only trigger a CEE
		// for a codepoint we actually offered.
		this.offeredAlpsTypes = []

		// TLS-1.2-only profiles build no key_share. The legacy fallback above still lists id 51,
		// and EXT_BUILDERS[51] would return null at runtime (the ! is TypeScript-only), which
		// makes Buffer.concat throw. Drop it here so only buildable extensions reach the wire.
		if (keyShareExtension == null) middleIds = middleIds.filter((id) => id !== 51)
		// Same treatment for a suppressed server_name, so the "builder returned no body" warning
		// below never fires for the IP-literal proxy hop.
		if (skipSni) middleIds = middleIds.filter((id) => id !== 0)

		const namedExts: Record<string, Buffer> = {}
		for (const id of middleIds) {
			const ext = EXT_BUILDERS[id]()
			if (!Buffer.isBuffer(ext)) {
				// Never let a non-Buffer reach Buffer.concat below; a builder that cannot
				// produce a body must not take down the whole process.
				log.notify(`[ext] WARN extension ${id} builder returned no body; skipping`)
				continue
			}
			namedExts[String(id)] = ext
		}

		// Read ALPS codepoints from the extension bytes, not from the profile's builder IDs:
		// 17613 (0x44cd) is current, 17513 (0x4469) is the legacy codepoint BoringSSL still
		// recognises, and a parrot profile can carry either verbatim in rawExtensionBodies.
		for (const ext of Object.values(namedExts)) {
			if (ext.length < 2) continue
			const type = ext.readUInt16BE(0)
			if (type === 0x44cd || type === 0x4469 || type === 0x446d) this.offeredAlpsTypes.push(type)
		}

		// Add cookie ext on CH2 if HRR provided one (RFC 8446 §4.2.2 — verbatim echo).
		if (hrrCtx && hrrCtx.cookieExt) {
			namedExts.cookie = hrrCtx.cookieExt
		}

		// Test affordance: force an HRR. CH1 advertises supported_groups=[GREASE,P-256,P-384]
		// and sends an empty key_share — server MUST HRR demanding P-256. CH2 must keep the
		// same supported_groups (RFC 8446 §4.1.2 forbids changing it).
		if (this._forceHRRGroup) {
			// Keyed by numeric ID like the rest of the map: a named key would land beside the
			// builder's entry and put the extension on the wire twice, which servers reject
			// as illegal_parameter/decode_error before any handshake happens.
			namedExts['10'] = (() => {
				const groups = Buffer.concat([
					Buffer.from([grease.c, grease.c]),
					Buffer.from([0x00, 0x17]), // P-256
					Buffer.from([0x00, 0x18]) // P-384
				])
				const groupsLen = Buffer.alloc(2)
				groupsLen.writeUInt16BE(groups.length, 0)
				const extLen = Buffer.alloc(2)
				extLen.writeUInt16BE(groups.length + 2, 0)
				return Buffer.concat([Buffer.from([0x00, 0x0a]), extLen, groupsLen, groups])
			})()
			if (!hrrCtx) {
				// Empty client_shares on CH1; CH2 carries the real single entry via hrrCtx.
				namedExts['51'] = (() => {
					const sharesLen = Buffer.alloc(2)
					sharesLen.writeUInt16BE(0, 0)
					const extLen = Buffer.alloc(2)
					extLen.writeUInt16BE(2, 0)
					return Buffer.concat([Buffer.from([0x00, 0x33]), extLen, sharesLen])
				})()
			}
		}

		// Extension order policy. Default for Chrome-shaped profiles: shuffle per-instance
		// (matches Chrome's behaviour). For parrots sourced from a single capture (e.g. fromPeet
		// when useGrease=false), preserve the captured wire order so JA3/JA4 reproduce. Profiles
		// can override via tls.extensionPermutation: 'shuffle-middle' | 'preserve'.
		const middleNames = Object.keys(namedExts)
		const policy = ptls.extensionPermutation || (useGrease ? 'shuffle-middle' : 'preserve')
		if (policy === 'shuffle-middle') {
			const seed = this.clientRandom!.readUInt32BE(0)
			shuffleSeeded(middleNames, seed)
		} else if (policy === 'preserve' && Array.isArray(ptls.extensionOrder) && ptls.extensionOrder.length) {
			// Reorder middleNames to match profile.extensionOrder (skipping GREASE markers and
			// any ids we couldn't build). Anything not in the captured order (e.g. the HRR
			// cookie added later) stays at its current position.
			const wireOrder = ptls.extensionOrder
				.filter((e) => e && !e.grease && namedExts[String(e.id)] != null)
				.map((e) => String(e.id))
			const extras = middleNames.filter((n) => !wireOrder.includes(n))
			middleNames.length = 0
			middleNames.push(...wireOrder, ...extras)
		}
		const extPieces: Buffer[] = []
		if (useGrease) extPieces.push(CreateGREASEExtension(grease.a))
		for (const n of middleNames) extPieces.push(namedExts[n])
		if (useGrease) extPieces.push(CreateGREASEExtension(grease.b))
		const extensionsList = Buffer.concat(extPieces)

		// --- TLS 1.3 PSK resumption (RFC 8446 §4.2.11) ---
		// Offer the ticket cached from a previous handshake to this host. pre_shared_key must be
		// the last extension, so it is appended after the trailing GREASE. The server can reject
		// it and fall back to a full handshake, which only costs the extra extension bytes.
		let pskTicket: SessionTicket | null = null
		if (this.resume) {
			const offeredAlpn = ptls.alpn || ['h2', 'http/1.1']
			pskTicket =
				this.pskTicket ?? getSessionTicket(this.host, this.port, offeredAlpn, this.verifyTLS, this.sniHost)
			// After an HRR the negotiated suite is known: a PSK with a different hash would
			// corrupt the binder transcript, so drop it and run a full handshake.
			if (pskTicket && this.cipher && this.cipher.hash !== pskTicket.hash) pskTicket = null
			this.pskTicket = pskTicket
		}

		let pskPrefix: Buffer | null = null
		let pskBindersLen = 0 // bytes of binders<2> + entry<1> + binder
		if (pskTicket) {
			const age = Buffer.alloc(4)
			const ageMs = Date.now() - pskTicket.receivedAt
			age.writeUInt32BE(((ageMs + pskTicket.ageAdd) % 0x100000000) >>> 0, 0)
			const identity = Buffer.concat([
				Buffer.from([pskTicket.ticket.length >> 8, pskTicket.ticket.length & 0xff]),
				pskTicket.ticket,
				age
			])
			const identities = Buffer.concat([Buffer.from([identity.length >> 8, identity.length & 0xff]), identity])
			pskBindersLen = 2 + 1 + pskTicket.hashLen
			const extBodyLen = identities.length + pskBindersLen
			// Truncated ClientHello stops right after the identities field; the length fields
			// are written as if the binders were present (RFC 8446 §4.2.11.2).
			pskPrefix = Buffer.concat([Buffer.from([0x00, 0x29, extBodyLen >> 8, extBodyLen & 0xff]), identities])
		}

		const extensionsLen = Buffer.alloc(2)
		extensionsLen.writeUInt16BE(extensionsList.length + (pskPrefix ? pskPrefix.length + pskBindersLen : 0), 0)

		const clientHelloBody = Buffer.concat([
			legacyVersion, // 2
			this.clientRandom!, // 32
			sessionIdLength, // 1
			sessionId, // 32
			cipherSuitesLength, // 2
			cipherSuites, // 2
			compression, // 2 (00 count + 00 method) -> actually 1+1
			extensionsLen, // 2
			extensionsList, // variable
			...(pskPrefix ? [pskPrefix] : []) // pre_shared_key must be last
		])

		const hsLen = Buffer.alloc(3)
		// The handshake length always counts the binders that follow the truncated body.
		hsLen.writeUIntBE(clientHelloBody.length + pskBindersLen, 0, 3) // uint24 BE

		let handshakeMsg: Buffer
		if (pskTicket && pskPrefix) {
			const truncated = Buffer.concat([
				handshakeHeader, // 0x01
				hsLen, // uint24 length
				clientHelloBody
			])
			// PskBinderEntry = HMAC(finished_key, Transcript-Hash(Truncate(ClientHello))),
			// where finished_key = Expand-Label(binder_key, "finished", "") — RFC 8446 §4.2.11.2.
			const transcriptHash = HASH_FNS[pskTicket.hash](...this.transcript, truncated)
			const binder = pskBinder(pskTicket, transcriptHash)
			handshakeMsg = Buffer.concat([
				truncated,
				// binders<2>: the vector length counts only the entries (u8 len + binder).
				Buffer.from([(pskBindersLen - 2) >> 8, (pskBindersLen - 2) & 0xff, pskTicket.hashLen]),
				binder
			])
		} else {
			handshakeMsg = Buffer.concat([
				handshakeHeader, // 0x01
				hsLen, // uint24 length
				clientHelloBody
			])
		}

		this.transcript.push(handshakeMsg)

		// ---- Record header: type(1) + legacy_version(2) + length(2)
		const recLen = Buffer.alloc(2)
		recLen.writeUInt16BE(handshakeMsg.length, 0)

		const record = Buffer.concat([recordHeader, recLen, handshakeMsg])

		// The TLS 1.3 middlebox-compat dummy CCS (RFC 8446 §D.4) used to be appended here
		// and sent in the same flight as ClientHello. That breaks TLS 1.2 fallback: a
		// strict TLS 1.2 server interprets the early CCS as a real protocol-level CCS
		// before keys are derived and emits unexpected_message on our subsequent CKE.
		// Solution: defer the dummy CCS until we know which version the server picked.
		// _onServerHelloParsed sends it when version == TLS 1.3. The 1.2 path sends CCS
		// as part of the proper CKE → CCS → Finished flight in tls12.ts.
		const pieces = [record]

		// Observability: record the JA3 + JA4 of the CH we're putting on the wire so callers
		// can diff against profile.expected.* without needing tls.peet.ws. parseClientHello /
		// ja3 / ja4 are pure functions of the CH bytes — no I/O. We compute on CH1 (no hrrCtx)
		// because hashes are conventionally taken from the first hello. The outer hop of an
		// HTTPS proxy is skipped: the reported fingerprint must stay the one the destination sees.
		if (!hrrCtx && !this.proxyTunnel) {
			try {
				const parsed = parseClientHello(record)
				const j3 = ja3(parsed)
				const j4 = ja4(parsed)
				this.actualFingerprint = { ja3: j3.hash, ja3_str: j3.str, ja4: j4.str }
				this.emit('fingerprint', this.actualFingerprint)
			} catch (e) {
				log.notify(`[fp] WARN could not derive ja3/ja4 from CH: ${errMsg(e)}`)
			}
		}

		this.socket!.write(Buffer.concat(pieces))
		// Signal to callers (lib/connect.ts) that TLS bytes are now on the wire. Used to gate
		// the `tlsHandshake` timeout so it measures the TLS phase specifically, not the TCP
		// connect / proxy CONNECT / MLKEM-keypair phases that ran before this point. HRR
		// re-fires this; createTLS only starts the timer on the first fire.
		this.emit('handshake-start')
	}
}

// Deterministic shuffle (mulberry32) used to permute extension order per TLS instance.
// Same seed yields same order, so a single TLS instance always emits identical bytes
// for retransmits while different instances see fresh orders — matches Chrome's
// per-process extension permutation behavior.
function shuffleSeeded(arr: string[], seed: number): string[] {
	let s = seed >>> 0
	const rand = () => {
		s = (s + 0x6d2b79f5) >>> 0
		let t = s
		t = Math.imul(t ^ (t >>> 15), t | 1)
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296
	}
	for (let i = arr.length - 1; i > 0; i--) {
		const j = Math.floor(rand() * (i + 1))
		;[arr[i], arr[j]] = [arr[j], arr[i]]
	}
	return arr
}

export { TLS, TLSTransport }
export type { TLSError, TLSOptions }
