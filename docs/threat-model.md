# Threat model

The vault protects the contents of login entries and the usable vault key from someone who obtains the PostgreSQL data or an API payload dump without unlock material. The stored vault identifiers, revisions, owners, timestamps, entry counts, and ciphertext sizes are observable. The passphrase envelope permits offline guesses, so its confidentiality depends on passphrase strength and the Argon2id cost. Recovery codes contain 256 random bits.

The Django server authenticates and scopes requests to the account. The separate vault passphrase and recovery code stay in the browser. The browser generates the vault key and authenticates encrypted data against its expected identity and purpose before reading it. Users trust the HTTPS origin and the JavaScript it serves. A compromised deployment, browser, device, or extension could capture credentials during use. The clipboard retains copied values according to device behavior.

Authenticated encryption detects modified ciphertext and record substitutions. A server with storage control can delete entries, delay updates, or replay an older valid snapshot. Conditional revisions prevent accidental stale writes through the API. They provide no server-independent freshness guarantee.

Recovery re-encrypts the same vault key and updates both current envelopes atomically. It changes the passphrase and recovery code that work against current envelopes. Someone who already obtained the vault key, or can decrypt an older matching envelope, can still decrypt data encrypted with that key. Losing the passphrase and recovery code leaves no service-held method to decrypt the stored entries. A recovery code cannot sign in to the account.

References: [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html), [Web Crypto AES-GCM parameters](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams).
