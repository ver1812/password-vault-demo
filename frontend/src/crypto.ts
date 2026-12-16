// Wire format 1 uses canonical unpadded base64url and a 128-bit GCM tag.
export interface EncryptedEntry {
  version: number
  nonce: string
  ciphertext: string
}

interface RecoveryEnvelope extends EncryptedEntry {
  salt: string
}

interface PassphraseEnvelope extends RecoveryEnvelope {
  memory_kib: number
  iterations: number
  parallelism: number
}

export interface Envelopes {
  passphrase_envelope: PassphraseEnvelope
  recovery_envelope: RecoveryEnvelope
}

export interface LoginEntry {
  label: string
  url: string
  username: string
  password: string
  notes: string
}

const profile = { memory_kib: 65536, iterations: 3, parallelism: 4 } as const
const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const maxCiphertext = 16 * 1024
const recoveryPrefix = 'PV1-'

function encode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function decode(value: string, min: number, max = min) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) || !/^[a-zA-Z0-9_-]+$/.test(value)) {
    throw new Error('Invalid encrypted record encoding.')
  }
  const bytes = Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
  if (bytes.length < min || bytes.length > max || encode(bytes) !== value) {
    throw new Error('Invalid encrypted record encoding.')
  }
  return bytes
}

function random(length: number) {
  return crypto.getRandomValues(new Uint8Array(length))
}

function aad(purpose: string, vaultId: string, entryId?: string) {
  const fields: (string | number)[] = ['password-vault', 1, purpose, vaultId]
  if (entryId !== undefined) fields.push(entryId)
  return encoder.encode(JSON.stringify(fields))
}

function assertVersion(record: EncryptedEntry) {
  if (record.version !== 1) throw new Error('Unsupported vault format.')
}

function validateEnvelopes(envelopes: Envelopes) {
  const pass = envelopes.passphrase_envelope
  if (pass.memory_kib !== profile.memory_kib || pass.iterations !== profile.iterations || pass.parallelism !== profile.parallelism) {
    throw new Error('Unsupported passphrase profile.')
  }
  for (const envelope of [pass, envelopes.recovery_envelope]) {
    assertVersion(envelope)
    decode(envelope.salt, envelope === pass ? 16 : 32)
    decode(envelope.nonce, 12)
    decode(envelope.ciphertext, 48)
  }
}

function derivePassphrase(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./argon-worker.ts', import.meta.url), { type: 'module' })
    function fail() {
      worker.terminate()
      reject(new Error('Passphrase derivation failed.'))
    }
    worker.onerror = fail
    worker.onmessageerror = fail
    worker.onmessage = ({ data }) => {
      if (!data?.key) return fail()
      worker.terminate()
      resolve(data.key)
    }
    const password = encoder.encode(passphrase)
    try {
      worker.postMessage({ password, salt }, [password.buffer])
    } catch {
      password.fill(0)
      fail()
    }
  })
}

async function deriveRecovery(code: string, salt: Uint8Array<ArrayBuffer>, vaultId: string) {
  if (!code.startsWith(recoveryPrefix)) throw new Error('Invalid recovery code.')
  const secret = decode(code.slice(recoveryPrefix.length), 32)
  try {
    const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
    return await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: aad('recovery-wrapping-key', vaultId) },
      material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
    )
  } finally {
    secret.fill(0)
  }
}

async function seal(key: CryptoKey, data: Uint8Array<ArrayBuffer>, additionalData: Uint8Array<ArrayBuffer>): Promise<EncryptedEntry> {
  const iv = random(12)
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData, tagLength: 128 }, key, data)
  return { version: 1, nonce: encode(iv), ciphertext: encode(new Uint8Array(sealed)) }
}

async function open(key: CryptoKey, record: EncryptedEntry, additionalData: Uint8Array<ArrayBuffer>, min: number, max = min) {
  assertVersion(record)
  const parameters = { name: 'AES-GCM', iv: decode(record.nonce, 12), additionalData, tagLength: 128 }
  return new Uint8Array(await crypto.subtle.decrypt(parameters, key, decode(record.ciphertext, min, max)))
}

function importVaultKey(raw: Uint8Array<ArrayBuffer>) {
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

async function wrap(vaultId: string, raw: Uint8Array<ArrayBuffer>, passphrase: string) {
  const passSalt = random(16)
  const recoverySalt = random(32)
  const secret = random(32)
  try {
    if (passphrase.length < 12) throw new Error('Use at least 12 characters for the vault passphrase.')
    const recoveryCode = recoveryPrefix + encode(secret)
    const passKey = await derivePassphrase(passphrase, passSalt)
    const recoveryKey = await deriveRecovery(recoveryCode, recoverySalt, vaultId)
    const pass = await seal(passKey, raw, aad('passphrase-envelope', vaultId))
    const recovery = await seal(recoveryKey, raw, aad('recovery-envelope', vaultId))
    const envelopes: Envelopes = {
      passphrase_envelope: { ...pass, ...profile, salt: encode(passSalt) },
      recovery_envelope: { ...recovery, salt: encode(recoverySalt) },
    }
    return { key: await importVaultKey(raw), recoveryCode, envelopes }
  } finally {
    raw.fill(0)
    secret.fill(0)
  }
}

export function createVault(vaultId: string, passphrase: string) {
  return wrap(vaultId, random(32), passphrase)
}

type UnlockMethod = 'passphrase' | 'recovery'

async function unwrap(vaultId: string, envelopes: Envelopes, credential: string, method: UnlockMethod) {
  validateEnvelopes(envelopes)
  if (method === 'passphrase') {
    const envelope = envelopes.passphrase_envelope
    const key = await derivePassphrase(credential, decode(envelope.salt, 16))
    return open(key, envelope, aad('passphrase-envelope', vaultId), 48)
  }
  const envelope = envelopes.recovery_envelope
  const key = await deriveRecovery(credential, decode(envelope.salt, 32), vaultId)
  return open(key, envelope, aad('recovery-envelope', vaultId), 48)
}

async function unlock(vaultId: string, envelopes: Envelopes, credential: string, method: UnlockMethod) {
  const raw = await unwrap(vaultId, envelopes, credential, method)
  try {
    return await importVaultKey(raw)
  } finally {
    raw.fill(0)
  }
}

export function unlockVault(vaultId: string, envelopes: Envelopes, passphrase: string) {
  return unlock(vaultId, envelopes, passphrase, 'passphrase')
}

export function recoverVault(vaultId: string, envelopes: Envelopes, recoveryCode: string) {
  return unlock(vaultId, envelopes, recoveryCode, 'recovery')
}

export async function rotateEnvelopes(vaultId: string, envelopes: Envelopes, credential: string, newPassphrase: string, method: UnlockMethod) {
  return wrap(vaultId, await unwrap(vaultId, envelopes, credential, method), newPassphrase)
}

function validateEntry(value: unknown): asserts value is LoginEntry {
  const fields = ['label', 'url', 'username', 'password', 'notes']
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== fields.length ||
      !fields.every(field => Object.prototype.hasOwnProperty.call(value, field) && typeof (value as Record<string, unknown>)[field] === 'string')) {
    throw new Error('Invalid login entry.')
  }
}

export async function encryptEntry(vaultId: string, entryId: string, key: CryptoKey, entry: LoginEntry) {
  validateEntry(entry)
  const data = encoder.encode(JSON.stringify(entry))
  try {
    if (data.length + 16 > maxCiphertext) throw new Error('Entry exceeds the 16 KiB encrypted limit.')
    return await seal(key, data, aad('entry', vaultId, entryId))
  } finally {
    data.fill(0)
  }
}

export async function decryptEntry(vaultId: string, entryId: string, key: CryptoKey, record: EncryptedEntry) {
  const data = await open(key, record, aad('entry', vaultId, entryId), 16, maxCiphertext)
  try {
    const entry: unknown = JSON.parse(decoder.decode(data))
    validateEntry(entry)
    return entry
  } finally {
    data.fill(0)
  }
}
