/**
 * Config variables to make code easier to read and understand
 * These values are hardcoded in TLS spec.
 */

const MESSAGE_TYPES = {
	CLIENT_HELLO: 0x01,
	SERVER_HELLO: 0x02,
	END_OF_EARLY_DATA: 0x05,
	HANDSHAKE: 0x16,
	ENCRYPTED_EXTENSIONS: 0x08,
	SERVER_CERTIFICATE: 0x0b,
	SERVER_CERTIFICATE_VERIFY: 0x0f,
	FINISHED: 0x14,
	APPLICATION_DATA: 0x17,
	ALERT: 0x15
} as const

const CIPHERS = {
	GREASE: 0x1a1a,
	TLS_AES_128_GCM_SHA256: 0x1301,
	TLS_AES_256_GCM_SHA384: 0x1302,
	TLS_CHACHA20_POLY1305_SHA256: 0x1303,
	TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: 0xc02b,
	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: 0xc02f,
	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: 0xc02c,
	TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: 0xc030,
	TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: 0xcca9,
	TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: 0xcca8,
	TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: 0xc013,
	TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: 0xc014,
	TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: 0xc009,
	TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: 0xc00a,
	TLS_RSA_WITH_AES_128_GCM_SHA256: 0x009c,
	TLS_RSA_WITH_AES_256_GCM_SHA384: 0x009d,
	TLS_RSA_WITH_AES_128_CBC_SHA: 0x002f,
	TLS_RSA_WITH_AES_256_CBC_SHA: 0x0035,
	// Legacy 3DES — never negotiated, advertised only to match browser fingerprints (Safari).
	TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: 0xc008,
	TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: 0xc012,
	TLS_RSA_WITH_3DES_EDE_CBC_SHA: 0x000a,
	// RFC 5746 signaling SCSV — TLS-1.2 clients that don't send the renegotiation_info
	// extension include this in their cipher list instead. peet labels it without the
	// _SCSV suffix; from-peet.ts accepts the alias.
	TLS_EMPTY_RENEGOTIATION_INFO_SCSV: 0x00ff
} as const

const TLS_VERSIONS = {
	TLS1_2: 0x0303,
	TLS1_3: 0x0304
} as const

// supported_groups (RFC 8446 §4.2.7)
const GROUPS = {
	X25519MLKEM768: 0x11ec,
	X25519: 0x001d,
	P256: 0x0017,
	P384: 0x0018,
	P521: 0x0019,
	FFDHE2048: 0x0100,
	FFDHE3072: 0x0101
} as const

// signature_algorithms (RFC 8446 §4.2.3)
const SIGNATURE_ALGORITHMS = {
	ECDSA_SECP256R1_SHA256: 0x0403,
	ECDSA_SECP384R1_SHA384: 0x0503,
	ECDSA_SECP521R1_SHA512: 0x0603,
	RSA_PSS_RSAE_SHA256: 0x0804,
	RSA_PSS_RSAE_SHA384: 0x0805,
	RSA_PSS_RSAE_SHA512: 0x0806,
	RSA_PKCS1_SHA256: 0x0401,
	RSA_PKCS1_SHA384: 0x0501,
	RSA_PKCS1_SHA512: 0x0601,
	ECDSA_SHA1: 0x0203,
	RSA_PKCS1_SHA1: 0x0201
} as const

// TLS extension types (IANA registry)
const EXTENSIONS = {
	SERVER_NAME: 0,
	STATUS_REQUEST: 5,
	SUPPORTED_GROUPS: 10,
	EC_POINT_FORMATS: 11,
	SIGNATURE_ALGORITHMS: 13,
	ALPN: 16,
	SIGNED_CERTIFICATE_TIMESTAMP: 18,
	PADDING: 21,
	EXTENDED_MASTER_SECRET: 23,
	COMPRESS_CERTIFICATE: 27,
	RECORD_SIZE_LIMIT: 28,
	DELEGATED_CREDENTIALS: 34,
	SESSION_TICKET: 35,
	SUPPORTED_VERSIONS: 43,
	PSK_KEY_EXCHANGE_MODES: 45,
	SIGNATURE_ALGORITHMS_CERT: 50,
	KEY_SHARE: 51,
	APPLICATION_SETTINGS: 0x44cd, // ALPS v1
	APPLICATION_SETTINGS_V2: 0x446d, // ALPS v2
	ENCRYPTED_CLIENT_HELLO: 65037,
	RENEGOTIATION_INFO: 65281
} as const

// compress_certificate algorithms (RFC 8879)
const CERT_COMPRESSION = {
	ZLIB: 0x0001,
	BROTLI: 0x0002,
	ZSTD: 0x0003
} as const

// status_request / status_request_v2 certificate status types (RFC 6066, RFC 6961)
const CERTIFICATE_STATUS_TYPE = {
	OCSP: 1,
	OCSP_MULTI: 2
} as const

export interface HashInfo {
	hash: 'sha256' | 'sha384'
	// The three AEADs the TLS 1.3 suites run — QUIC packet protection switches on this.
	aead: 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-poly1305'
	keyLen: number
	hashLen: number
	ivLen: number
}

const HASHES: Record<string, HashInfo> = {
	'1301': {
		hash: 'sha256',
		aead: 'aes-128-gcm',
		keyLen: 16,
		hashLen: 32,
		ivLen: 12
	},
	'1302': {
		hash: 'sha384',
		aead: 'aes-256-gcm',
		keyLen: 32,
		hashLen: 48,
		ivLen: 12
	},
	'1303': {
		hash: 'sha256',
		aead: 'chacha20-poly1305',
		keyLen: 32,
		hashLen: 32,
		ivLen: 12
	}
}

export {
	MESSAGE_TYPES,
	CIPHERS,
	TLS_VERSIONS,
	GROUPS,
	SIGNATURE_ALGORITHMS,
	EXTENSIONS,
	CERT_COMPRESSION,
	CERTIFICATE_STATUS_TYPE,
	HASHES
}
