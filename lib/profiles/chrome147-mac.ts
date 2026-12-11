// Chrome 147 on macOS profile — pinned values that produce a fingerprint identical to
// the real browser captured in test/fixtures/chrome147-peet.json.

import { CIPHERS, GROUPS, SIGNATURE_ALGORITHMS, EXTENSIONS, CERT_COMPRESSION } from '../utils/config.ts'

import type { Profile } from './types.ts'

const CHROME_147_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36'

const NAV_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'
const IMG_ACCEPT = 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8'
const ACCEPT_ENCODING = 'gzip, deflate, br, zstd'
const ACCEPT_LANGUAGE = 'en-US,en;q=0.9,es;q=0.8'
const CHROME_147_CH_UA = '"Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147"'

// Fetch/XHR shape (default). Mixed-case names match Chrome's HTTP/1.1 wire casing;
// H2/H3 lowercase them. Order/values ported from netweir chrome-156-macos [fetch],
// adapted to Chrome 147 constants.
const CHROME_147_FETCH_HEADERS = Object.freeze({
	'Content-Length': '',
	'Authorization': '',
	'sec-ch-ua-platform': '"macOS"',
	'User-Agent': CHROME_147_UA,
	'sec-ch-ua': CHROME_147_CH_UA,
	'Content-Type': '',
	'sec-ch-ua-mobile': '?0',
	'Accept': '*/*',
	'Origin': '',
	'Sec-Fetch-Site': 'same-origin',
	'Sec-Fetch-Mode': 'cors',
	'Sec-Fetch-Dest': 'empty',
	'Referer': '',
	'Accept-Encoding': ACCEPT_ENCODING,
	'Accept-Language': ACCEPT_LANGUAGE,
	'Cookie': '',
	'priority': 'u=1, i',
})

// Navigate/link: order matches test/fixtures/chrome147-peet.json (a link capture;
// Referer is a position marker filled by the caller). Values are Chrome 147.
const CHROME_147_NAVIGATE_HEADERS = Object.freeze({
	'Authorization': '',
	'sec-ch-ua': CHROME_147_CH_UA,
	'sec-ch-ua-mobile': '?0',
	'sec-ch-ua-platform': '"macOS"',
	'Upgrade-Insecure-Requests': '1',
	'User-Agent': CHROME_147_UA,
	'Accept': NAV_ACCEPT,
	'Sec-Fetch-Site': 'none',
	'Sec-Fetch-Mode': 'navigate',
	'Sec-Fetch-User': '?1',
	'Sec-Fetch-Dest': 'document',
	'Referer': '',
	'Accept-Encoding': ACCEPT_ENCODING,
	'Accept-Language': ACCEPT_LANGUAGE,
	'Cookie': '',
	'priority': 'u=0, i',
})

const CHROME_147_LINK_HEADERS = Object.freeze({
	...CHROME_147_NAVIGATE_HEADERS,
	'Sec-Fetch-Site': 'same-origin',
})

// Form submission (document navigation with body). Ported from netweir chrome-156-macos [form].
const CHROME_147_FORM_HEADERS = Object.freeze({
	'Content-Length': '',
	'Cache-Control': 'max-age=0',
	'Authorization': '',
	'sec-ch-ua': CHROME_147_CH_UA,
	'sec-ch-ua-mobile': '?0',
	'sec-ch-ua-platform': '"macOS"',
	'Upgrade-Insecure-Requests': '1',
	'Content-Type': '',
	'User-Agent': CHROME_147_UA,
	'Origin': '',
	'Accept': NAV_ACCEPT,
	'Sec-Fetch-Site': 'same-origin',
	'Sec-Fetch-Mode': 'navigate',
	'Sec-Fetch-User': '?1',
	'Sec-Fetch-Dest': 'document',
	'Referer': '',
	'Accept-Encoding': ACCEPT_ENCODING,
	'Accept-Language': ACCEPT_LANGUAGE,
	'Cookie': '',
	'priority': 'u=0, i',
})

// Image load. Ported from netweir chrome-156-macos [image].
const CHROME_147_IMAGE_HEADERS = Object.freeze({
	'Authorization': '',
	'sec-ch-ua-platform': '"macOS"',
	'User-Agent': CHROME_147_UA,
	'sec-ch-ua': CHROME_147_CH_UA,
	'sec-ch-ua-mobile': '?0',
	'Accept': IMG_ACCEPT,
	'Sec-Fetch-Site': 'same-origin',
	'Sec-Fetch-Mode': 'no-cors',
	'Sec-Fetch-Dest': 'image',
	'Referer': '',
	'Accept-Encoding': ACCEPT_ENCODING,
	'Accept-Language': ACCEPT_LANGUAGE,
	'Cookie': '',
	'priority': 'u=2, i',
})

// GET after a form submission answered with a redirect. Ported from netweir [after_form_redirect].
const CHROME_147_AFTER_FORM_REDIRECT_HEADERS = Object.freeze({
	'Cache-Control': 'max-age=0',
	'Authorization': '',
	'Upgrade-Insecure-Requests': '1',
	'User-Agent': CHROME_147_UA,
	'Accept': NAV_ACCEPT,
	'Sec-Fetch-Site': 'same-origin',
	'Sec-Fetch-Mode': 'navigate',
	'Sec-Fetch-User': '?1',
	'Sec-Fetch-Dest': 'document',
	'sec-ch-ua': CHROME_147_CH_UA,
	'sec-ch-ua-mobile': '?0',
	'sec-ch-ua-platform': '"macOS"',
	'Referer': '',
	'Accept-Encoding': ACCEPT_ENCODING,
	'Accept-Language': ACCEPT_LANGUAGE,
	'Cookie': '',
	'priority': 'u=0, i',
})

// After a redirect Chrome moves client hints after Sec-Fetch-Dest (netweir redirect_header_order).
const CHROME_147_REDIRECT_HEADER_ORDER = Object.freeze([
	'Authorization',
	'Upgrade-Insecure-Requests',
	'User-Agent',
	'Accept',
	'Sec-Fetch-Site',
	'Sec-Fetch-Mode',
	'Sec-Fetch-User',
	'Sec-Fetch-Dest',
	'sec-ch-ua',
	'sec-ch-ua-mobile',
	'sec-ch-ua-platform',
	'Referer',
	'Accept-Encoding',
	'Accept-Language',
	'Cookie',
])

const profile = {
	name: 'chrome147-mac',

	tls: {
		// Cipher list (exclusive of GREASE which is added at runtime per connection)
		ciphers: [
			CIPHERS.TLS_AES_128_GCM_SHA256,
			CIPHERS.TLS_AES_256_GCM_SHA384,
			CIPHERS.TLS_CHACHA20_POLY1305_SHA256,
			CIPHERS.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			CIPHERS.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			CIPHERS.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			CIPHERS.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			CIPHERS.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			CIPHERS.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			CIPHERS.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			CIPHERS.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			CIPHERS.TLS_RSA_WITH_AES_128_GCM_SHA256,
			CIPHERS.TLS_RSA_WITH_AES_256_GCM_SHA384,
			CIPHERS.TLS_RSA_WITH_AES_128_CBC_SHA,
			CIPHERS.TLS_RSA_WITH_AES_256_CBC_SHA,
		],

		// Per-instance extension permutation. true = pinned at start/end (GREASE).
		// All other extensions are shuffled per-instance.
		extensionPermutation: 'shuffle-middle',

		// ALPN order (Chrome prefers h2)
		alpn: ['h2', 'http/1.1'],

		// signature_algorithms (RFC 8446 §4.2.3) — exact Chrome 147 list, in order
		signatureAlgorithms: [
			SIGNATURE_ALGORITHMS.ECDSA_SECP256R1_SHA256,
			SIGNATURE_ALGORITHMS.RSA_PSS_RSAE_SHA256,
			SIGNATURE_ALGORITHMS.RSA_PKCS1_SHA256,
			SIGNATURE_ALGORITHMS.ECDSA_SECP384R1_SHA384,
			SIGNATURE_ALGORITHMS.RSA_PSS_RSAE_SHA384,
			SIGNATURE_ALGORITHMS.RSA_PKCS1_SHA384,
			SIGNATURE_ALGORITHMS.RSA_PSS_RSAE_SHA512,
			SIGNATURE_ALGORITHMS.RSA_PKCS1_SHA512,
		],

		// supported_groups (excl. GREASE)
		supportedGroups: [GROUPS.X25519MLKEM768, GROUPS.X25519, GROUPS.P256, GROUPS.P384],

		// Which groups to send a key_share for (key_share entries are MLKEM hybrid + X25519)
		keyShareGroups: [GROUPS.X25519MLKEM768, GROUPS.X25519],

		// ALPS extension type (v1 vs v2). Chrome 147 still uses v1.
		alpsExtensionType: EXTENSIONS.APPLICATION_SETTINGS,
		alpsProtocols: ['h2'],

		// compress_certificate algorithms — brotli only
		certCompressionAlgorithms: [CERT_COMPRESSION.BROTLI],
	},

	http2: {
		// SETTINGS values + insertion order (matters for fingerprint)
		settings: {
			headerTableSize: 65536,
			enablePush: false,
			initialWindowSize: 6291456,
			maxHeaderListSize: 262144,
		},

		// Connection-level WINDOW_UPDATE increment
		windowUpdateIncrement: 15663105,

		// Whether to send a PRIORITY frame on stream 1 (Chrome 147: yes)
		sendPriorityFrame: true,
		priority: { weight: 256, exclusive: true, parent: 0 },

		// Pseudo-header order
		pseudoHeaderOrder: [':method', ':authority', ':scheme', ':path'],
	},

	// Back-compat single set: fetch/XHR.
	headers: CHROME_147_FETCH_HEADERS,
	shapes: {
		navigate: { headers: CHROME_147_NAVIGATE_HEADERS },
		link: { headers: CHROME_147_LINK_HEADERS },
		form: { headers: CHROME_147_FORM_HEADERS },
		fetch: { headers: CHROME_147_FETCH_HEADERS },
		image: { headers: CHROME_147_IMAGE_HEADERS },
		afterFormRedirect: { headers: CHROME_147_AFTER_FORM_REDIRECT_HEADERS },
	},
	redirectHeaderOrder: [...CHROME_147_REDIRECT_HEADER_ORDER],
	// Identity headers: callers may not replace these, mirroring a browser.
	fixedHeaders: ['user-agent', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform'],
	userAgent: CHROME_147_UA,
} satisfies Profile

export default profile
