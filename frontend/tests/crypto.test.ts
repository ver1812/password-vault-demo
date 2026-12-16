import { afterAll, beforeAll, expect, it, vi } from 'vitest'
import { createVault, decryptEntry, encryptEntry, recoverVault, rotateEnvelopes, unlockVault } from '../src/crypto'

const vaultId = 'c0d897a8-5239-4ad2-afb2-d7c2d385ad86'
const entryId = '954fa24e-e65d-4c1b-b67b-0b268101add9'
const phrase = 'fictional sample passphrase'
const entry = { label: 'Sample', url: 'https://example.test', username: 'demo', password: '架空🔐', notes: '' }
let setup: Awaited<ReturnType<typeof createVault>>
let record: Awaited<ReturnType<typeof encryptEntry>>

// Vitest's Node environment has Web Crypto but no browser Worker constructor.
// Run the production worker handler with structured-cloned messages and real WASM.
const scope = {
  onmessage: async (_message: { data: unknown }) => {},
  postMessage: (_reply: unknown) => {},
}
const startedWorker = vi.fn()
class TestWorker {
  onmessage?: (message: { data: unknown }) => void
  constructor() { startedWorker() }
  postMessage(message: unknown, transfer: ArrayBuffer[]) {
    scope.postMessage = data => this.onmessage?.({ data: structuredClone(data) })
    void scope.onmessage({ data: structuredClone(message, { transfer }) })
  }
  terminate() {}
}

beforeAll(async () => {
  vi.stubGlobal('self', scope)
  vi.stubGlobal('Worker', TestWorker)
  await import('../src/argon-worker')
  setup = await createVault(vaultId, phrase)
  record = await encryptEntry(vaultId, entryId, setup.key, entry)
})
afterAll(() => vi.unstubAllGlobals())

it('opens the same UTF-8 entry with either credential and returns non-extractable keys', async () => {
  const keys = [await unlockVault(vaultId, setup.envelopes, phrase), await recoverVault(vaultId, setup.envelopes, setup.recoveryCode)]
  for (const key of keys) {
    expect(key.extractable).toBe(false)
    expect(await decryptEntry(vaultId, entryId, key, record)).toEqual(entry)
  }
  expect(setup.recoveryCode).toMatch(/^PV1-[A-Za-z0-9_-]{43}$/)
  expect(Object.keys(record).sort()).toEqual(['ciphertext', 'nonce', 'version'])
  const encrypted = JSON.stringify(setup.envelopes)
  for (const secret of [phrase, setup.recoveryCode]) expect(encrypted).not.toContain(secret)
})

it('rejects unknown profiles, versions and oversized wraps before creating a worker', async () => {
  startedWorker.mockClear()
  for (const field of [{ version: 2 }, { memory_kib: 1 }, { iterations: 4 }, { parallelism: 16 },
    { salt: 'noncanonical=' }, { ciphertext: 'a'.repeat(65) }]) {
    const envelopes = { ...setup.envelopes, passphrase_envelope: { ...setup.envelopes.passphrase_envelope, ...field } }
    await expect(unlockVault(vaultId, envelopes, phrase)).rejects.toThrow()
  }
  expect(startedWorker).not.toHaveBeenCalled()
})

it('rejects wrong credentials and envelope substitution', async () => {
  await expect(unlockVault(vaultId, setup.envelopes, phrase + '!')).rejects.toThrow()
  await expect(recoverVault('another-vault', setup.envelopes, setup.recoveryCode)).rejects.toThrow()
  const changed = setup.recoveryCode.replace(/^PV1-(.)/, (_, first) => 'PV1-' + (first === 'A' ? 'B' : 'A'))
  await expect(recoverVault(vaultId, setup.envelopes, changed)).rejects.toThrow()
  const recovery = { ...setup.envelopes.recovery_envelope, ciphertext: setup.envelopes.passphrase_envelope.ciphertext }
  await expect(recoverVault(vaultId, { ...setup.envelopes, recovery_envelope: recovery }, setup.recoveryCode)).rejects.toThrow()
})

it('authenticates record identity, ciphertext, nonce and format and uses fresh nonces on retries', async () => {
  const retry = await encryptEntry(vaultId, entryId, setup.key, entry)
  expect(retry.nonce).not.toEqual(record.nonce)
  for (const fields of [{ nonce: retry.nonce }, { ciphertext: retry.ciphertext }, { version: 2 }, { nonce: record.nonce + '=' }]) {
    await expect(decryptEntry(vaultId, entryId, setup.key, { ...record, ...fields })).rejects.toThrow()
  }
  await expect(decryptEntry('different-vault', entryId, setup.key, record)).rejects.toThrow()
  await expect(decryptEntry(vaultId, 'different-id', setup.key, record)).rejects.toThrow()
})

it('counts UTF-8 bytes and the tag for the 16 KiB limit', async () => {
  const spare = 16384 - 16 - new TextEncoder().encode(JSON.stringify(entry)).length
  const allowed = { ...entry, notes: 'a'.repeat(spare) }
  const encrypted = await encryptEntry(vaultId, entryId, setup.key, allowed)
  expect(await decryptEntry(vaultId, entryId, setup.key, encrypted)).toEqual(allowed)
  await expect(encryptEntry(vaultId, entryId, setup.key, { ...allowed, notes: allowed.notes + 'é' })).rejects.toThrow()
})

it('recovers the original data key and independently replaces both credentials', async () => {
  const nextPhrase = 'new fictional sample passphrase'
  const rotated = await rotateEnvelopes(vaultId, setup.envelopes, setup.recoveryCode, nextPhrase, 'recovery')
  expect(rotated.recoveryCode).not.toEqual(setup.recoveryCode)
  for (const key of [await unlockVault(vaultId, rotated.envelopes, nextPhrase), await recoverVault(vaultId, rotated.envelopes, rotated.recoveryCode)]) {
    expect(await decryptEntry(vaultId, entryId, key, record)).toEqual(entry)
  }
  await expect(recoverVault(vaultId, rotated.envelopes, setup.recoveryCode)).rejects.toThrow()
  await expect(unlockVault(vaultId, rotated.envelopes, phrase)).rejects.toThrow()
  // Cancelling / discarding the proposal leaves the originally stored envelopes usable.
  expect(await decryptEntry(vaultId, entryId, await unlockVault(vaultId, setup.envelopes, phrase), record)).toEqual(entry)
})

it('verifies the current passphrase locally to rotate the code from an unlocked session', async () => {
  await expect(rotateEnvelopes(vaultId, setup.envelopes, 'incorrect', phrase, 'passphrase')).rejects.toThrow()
  const rotated = await rotateEnvelopes(vaultId, setup.envelopes, phrase, phrase, 'passphrase')
  const key = await recoverVault(vaultId, rotated.envelopes, rotated.recoveryCode)
  expect(await decryptEntry(vaultId, entryId, key, record)).toEqual(entry)
  await expect(recoverVault(vaultId, rotated.envelopes, setup.recoveryCode)).rejects.toThrow()
})

it('avoids encoding the passphrase when the browser cannot start a worker', async () => {
  const encode = vi.spyOn(TextEncoder.prototype, 'encode')
  vi.stubGlobal('Worker', class { constructor() { throw new Error('Worker unavailable') } })
  try {
    await expect(unlockVault(vaultId, setup.envelopes, phrase)).rejects.toThrow()
    expect(encode).not.toHaveBeenCalledWith(phrase)
  } finally {
    vi.stubGlobal('Worker', TestWorker)
    encode.mockRestore()
  }
})

it('clears the worker password and derived bytes before returning a key', async () => {
  const password = new TextEncoder().encode(phrase)
  const importKey = vi.spyOn(crypto.subtle, 'importKey')
  const originalPost = scope.postMessage
  let clearedAtReply = false
  try {
    scope.postMessage = () => {
      const keyBytes = importKey.mock.calls[0]?.[1]
      clearedAtReply = password.every(byte => byte === 0) &&
        keyBytes instanceof Uint8Array && keyBytes.length === 32 && keyBytes.every(byte => byte === 0)
    }
    await scope.onmessage({ data: { password, salt: new Uint8Array(16) } })
    expect(clearedAtReply).toBe(true)
  } finally {
    scope.postMessage = originalPost
    importKey.mockRestore()
  }
})
