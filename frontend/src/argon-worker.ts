import { argon2id } from 'hash-wasm'

// The caller checks the wire parameters. This worker only implements profile 1.
self.onmessage = async ({ data }: MessageEvent<{ password: Uint8Array; salt: Uint8Array }>) => {
  let derived: Uint8Array | undefined
  let reply: { key: CryptoKey } | { failed: true }
  try {
    derived = await argon2id({
      password: data.password,
      salt: data.salt,
      memorySize: 65536,
      iterations: 3,
      parallelism: 4,
      hashLength: 32,
      outputType: 'binary',
    })
    if (!(derived.buffer instanceof ArrayBuffer)) throw new Error('Unsupported key buffer.')
    const bytes = new Uint8Array(derived.buffer, derived.byteOffset, derived.byteLength)
    const key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
    reply = { key }
  } catch {
    reply = { failed: true }
  } finally {
    data.password.fill(0)
    derived?.fill(0)
  }
  self.postMessage(reply)
}
