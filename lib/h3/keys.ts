// QUIC v1 key derivation (RFC 9001 §5.2) + packet protection helpers (§5.4).
//
// Initial keys are derived from the client's destination connection ID using a
// fixed initial_salt. Handshake / 1-RTT keys come from the TLS exporter secrets.

import * as crypto from 'node:crypto'

import * as HKDF from '../utils/hkdf.ts'

// RFC 9001 §5.2: initial_salt for QUIC v1
const INITIAL_SALT_V1 = Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex')

const HASH_LEN_SHA256 = 32

// AEADs QUIC v1 can run a TLS 1.3 suite over (RFC 9001 §5, suites 0x1301/0x1302/0x1303).
export type Aead = 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-poly1305'

// One direction's protection material for an epoch.
export interface PacketKeys {
	secret: Buffer
	key: Buffer
	iv: Buffer
	hp: Buffer
}

export interface EpochKeys {
	client: PacketKeys
	server: PacketKeys
}

// Returns { client: {key, iv, hp, secret}, server: {key, iv, hp, secret} } for the Initial epoch.
// AEAD = AES-128-GCM, hash = SHA-256, key length 16, iv length 12, hp key length 16.
function deriveInitialKeys(dstConnectionId: Buffer): EpochKeys {
	const initialSecret = HKDF.Extract('sha256', INITIAL_SALT_V1, dstConnectionId)
	const clientInitialSecret = HKDF.ExpandLabel(
		initialSecret,
		'client in',
		Buffer.alloc(0),
		HASH_LEN_SHA256,
		'sha256',
		HASH_LEN_SHA256
	)
	const serverInitialSecret = HKDF.ExpandLabel(
		initialSecret,
		'server in',
		Buffer.alloc(0),
		HASH_LEN_SHA256,
		'sha256',
		HASH_LEN_SHA256
	)
	return {
		client: deriveKeysFromSecret(clientInitialSecret, 'sha256', 16, 12),
		server: deriveKeysFromSecret(serverInitialSecret, 'sha256', 16, 12)
	}
}

function deriveKeysFromSecret(secret: Buffer, hash: string, keyLen: number, ivLen: number): PacketKeys {
	return {
		secret,
		key: HKDF.ExpandLabel(secret, 'quic key', Buffer.alloc(0), keyLen, hash, secret.length),
		iv: HKDF.ExpandLabel(secret, 'quic iv', Buffer.alloc(0), ivLen, hash, secret.length),
		hp: HKDF.ExpandLabel(secret, 'quic hp', Buffer.alloc(0), keyLen, hash, secret.length)
	}
}

// RFC 9001 §6.1: next-phase 1-RTT traffic secret. HP key is unchanged across key updates;
// only the AEAD key + iv rotate.
function deriveKeyUpdate(
	currentSecret: Buffer,
	hash: string,
	keyLen: number,
	ivLen: number,
	hpKeyFromPrev: Buffer
): PacketKeys {
	const next = HKDF.ExpandLabel(
		currentSecret,
		'quic ku',
		Buffer.alloc(0),
		currentSecret.length,
		hash,
		currentSecret.length
	)
	return {
		secret: next,
		key: HKDF.ExpandLabel(next, 'quic key', Buffer.alloc(0), keyLen, hash, next.length),
		iv: HKDF.ExpandLabel(next, 'quic iv', Buffer.alloc(0), ivLen, hash, next.length),
		hp: hpKeyFromPrev // HP key is NOT rotated on key update
	}
}

// Build the AEAD nonce for a given packet number: pad pn to iv length and XOR with iv.
function nonceForPacketNumber(iv: Buffer, pn: number): Buffer {
	const out = Buffer.from(iv)
	const pnBuf = Buffer.alloc(8)
	pnBuf.writeBigUInt64BE(BigInt(pn), 0)
	for (let i = 0; i < 8; i++) out[out.length - 8 + i] ^= pnBuf[i]
	return out
}

// Encrypt the packet payload (everything after the packet number bytes). Returns the
// ciphertext+tag. The AAD is the unprotected packet header (everything from the first byte
// up to and including the packet number bytes).
//
// AEAD handles, described by the five methods packet protection uses. node splits GCM and
// chacha20-poly1305 into separate constructor overloads — and types chacha's setAAD as
// requiring a plaintextLength hint the runtime treats as optional — so both suites are
// reached through the generic constructor and share this shape (as in the TLS 1.2 records).
interface AeadCipher {
	setAAD(aad: Uint8Array): unknown
	setAuthTag(tag: Uint8Array): unknown
	getAuthTag(): Buffer
	update(data: Uint8Array): Buffer
	final(): Buffer
}

const AEAD_OPTIONS: crypto.CipherGCMOptions = { authTagLength: 16 }

function createSealer(aead: Aead, key: Buffer, nonce: Buffer): AeadCipher {
	return crypto.createCipheriv(aead, key, nonce, AEAD_OPTIONS) as unknown as AeadCipher
}

function createOpener(aead: Aead, key: Buffer, nonce: Buffer): AeadCipher {
	return crypto.createDecipheriv(aead, key, nonce, AEAD_OPTIONS) as unknown as AeadCipher
}

function aeadEncrypt(aead: Aead, key: Buffer, iv: Buffer, pn: number, header: Buffer, payload: Buffer): Buffer {
	const cipher = createSealer(aead, key, nonceForPacketNumber(iv, pn))
	cipher.setAAD(header)
	const ct = Buffer.concat([cipher.update(payload), cipher.final()])
	return Buffer.concat([ct, cipher.getAuthTag()])
}

function aeadDecrypt(aead: Aead, key: Buffer, iv: Buffer, pn: number, header: Buffer, ciphertext: Buffer): Buffer {
	const dec = createOpener(aead, key, nonceForPacketNumber(iv, pn))
	const tag = ciphertext.subarray(-16)
	const ct = ciphertext.subarray(0, -16)
	dec.setAAD(header)
	dec.setAuthTag(tag)
	return Buffer.concat([dec.update(ct), dec.final()])
}

// Header protection: RFC 9001 §5.4. AES variants: mask = AES-ECB(hp, sample). ChaCha20: per §5.4.4 use ChaCha20 stream with counter=sample[0:4] LE, nonce=sample[4:16], encrypt 5 zero bytes.
function aesHeaderProtectionMask(hpKey: Buffer, sample: Buffer): Buffer {
	if (sample.length !== 16) throw new Error('hp sample must be 16 bytes')
	const ecb = hpKey.length === 16 ? 'aes-128-ecb' : 'aes-256-ecb'
	const c = crypto.createCipheriv(ecb, hpKey, null)
	c.setAutoPadding(false)
	return Buffer.concat([c.update(sample), c.final()]).subarray(0, 5)
}

// ChaCha20 header-protection mask. Node's crypto exposes ChaCha20 via `chacha20-poly1305` AEAD only — for raw ChaCha20 we use the 'chacha20' cipher (stream cipher mode).
function chacha20HeaderProtectionMask(hpKey: Buffer, sample: Buffer): Buffer {
	if (sample.length !== 16) throw new Error('hp sample must be 16 bytes')
	if (hpKey.length !== 32) throw new Error('chacha20 hp key must be 32 bytes')
	// Construct an IV: counter (4 bytes LE from sample[0:4]) + nonce (12 bytes from sample[4:16]).
	// Node's 'chacha20' cipher takes a 16-byte IV: 4 bytes counter (LE) + 12 bytes nonce.
	const iv = Buffer.concat([sample.subarray(0, 4), sample.subarray(4, 16)])
	const c = crypto.createCipheriv('chacha20', hpKey, iv)
	const enc = c.update(Buffer.alloc(5, 0))
	c.final()
	return enc
}

function headerProtectionMask(hpKey: Buffer, sample: Buffer, aead: Aead): Buffer {
	if (aead === 'chacha20-poly1305') return chacha20HeaderProtectionMask(hpKey, sample)
	return aesHeaderProtectionMask(hpKey, sample)
}

function applyHeaderProtection(
	packet: Buffer,
	hpKey: Buffer,
	pnOffset: number,
	pnLen: number,
	longHeader: boolean,
	aead: Aead
): void {
	const sample = packet.subarray(pnOffset + 4, pnOffset + 4 + 16)
	const mask = headerProtectionMask(hpKey, sample, aead)
	const lowBits = longHeader ? 0x0f : 0x1f
	packet[0] ^= mask[0] & lowBits
	for (let i = 0; i < pnLen; i++) packet[pnOffset + i] ^= mask[1 + i]
}

function removeHeaderProtection(
	packet: Buffer,
	hpKey: Buffer,
	pnOffset: number,
	longHeader: boolean,
	aead: Aead
): { firstByte: number; pnLen: number; pn: number } {
	const sample = packet.subarray(pnOffset + 4, pnOffset + 4 + 16)
	const mask = headerProtectionMask(hpKey, sample, aead)
	const lowBits = longHeader ? 0x0f : 0x1f
	packet[0] ^= mask[0] & lowBits
	const pnLen = (packet[0] & 0x03) + 1
	for (let i = 0; i < pnLen; i++) packet[pnOffset + i] ^= mask[1 + i]
	let pn = 0
	for (let i = 0; i < pnLen; i++) pn = (pn << 8) | packet[pnOffset + i]
	return { firstByte: packet[0], pnLen, pn }
}

export {
	INITIAL_SALT_V1,
	deriveInitialKeys,
	deriveKeysFromSecret,
	deriveKeyUpdate,
	nonceForPacketNumber,
	aeadEncrypt,
	aeadDecrypt,
	aesHeaderProtectionMask,
	chacha20HeaderProtectionMask,
	headerProtectionMask,
	applyHeaderProtection,
	removeHeaderProtection
}
