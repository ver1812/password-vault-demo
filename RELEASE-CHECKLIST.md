# Password Vault v1.1.0 release record

[Live demo](https://password-vault-demo.onrender.com/) · [GitHub release](https://github.com/ver1812/password-vault-demo/releases/tag/v1.1.0) · [Approved plan](https://github.com/ver1812/personal-notes-demo/blob/main/plan/plan_v1.1.0.md)

On 16 December 2026, Render deployed `65c837159db2e97eab9881595f1b7754a5fed20f`. The fetched v1.1.0 tag resolved to that same commit.

- [x] [Implementation PR](https://github.com/ver1812/password-vault-demo/pull/4) and [CI](https://github.com/ver1812/password-vault-demo/actions/runs/49905516802) passed the PostgreSQL, crypto, browser and dependency checks.
- [x] [Initial successful deployment](https://dashboard.render.com/web/srv-dchg7heq1p3s73amo6ng/deploys/dep-dchgf261egvs73a24tm0) returned a healthy database response. HTTP redirected to HTTPS with 301. A signed-out entries request returned 401 with no-store and HSTS.
- [x] Hosted Chrome verified setup, local search, password reveal, reload, lock, recovery after a committed response was dropped, old passphrase rejection and unlock at 390 × 844. Advancing the test clock five minutes locked the app. A delayed response after manual lock did not redisplay entries.
- [x] A current update succeeded, replaying the stale revision returned 409 and another demo account received 404 for the same entry. A read-only Neon check returned format 1, revision 2, a 16-character encoded nonce and 270 characters of ciphertext. The synthetic plaintext markers were absent from the entry and vault rows.
- [x] After the [second deployment](https://dashboard.render.com/web/srv-dchg7heq1p3s73amo6ng/deploys/dep-dchggmmq1p3s73ank450), the same browser session reloaded and unlocked the saved login. Changing the ciphertext in an intercepted response caused the browser to reject it.

## Repeating the checks

Follow the [deployment guide](docs/deploy.md) for the automated browser walkthrough. The hosted rehearsal added two-account checks and paused before its tamper test to redeploy. Use a second disposable account, check the original entry is inaccessible, and repeat the original unlock after the new instance goes live. Test accounts expire after 24 hours. Narrow viewport testing used desktop Chrome.

## Decisions from design review

- After an interrupted envelope replacement, reload the stored envelopes and verify the newly confirmed recovery code locally before stating which code is active.
- Rotating envelopes changes current unlock credentials. It does not revoke a previously acquired vault key or invalidate older snapshots.
- On page resume, enforce the lock deadline before showing decrypted data. Ignore pending operations from an earlier unlocked session.
- Use fixed v1 formats and authenticated IDs, with synthetic fixtures for all verification.
