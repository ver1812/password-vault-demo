# Password Vault v1.1.0 release checklist

Approved scope: [implementation plan](https://github.com/ver1812/personal-notes-demo/blob/main/plan/plan_v1.1.0.md).

| Part | Owner | Status | Evidence |
| --- | --- | --- | --- |
| 1. Account foundation and encrypted-store API | Backend agent | In progress | Separate GitHub repository created |
| 2. Encryption, unlock, and recovery | Crypto agent | In progress | Independent design review complete |
| 3. Vault UI and browser verification | UI agent and orchestrator | In progress | Wire contract agreed |
| 4. Hosted deployment and release | Orchestrator | Pending | |

## Decisions from design review

- After an interrupted envelope replacement, reload the stored envelopes and verify the newly confirmed recovery code locally before stating which code is active.
- Rotating envelopes changes current unlock credentials. It does not revoke a previously acquired vault key or invalidate older snapshots.
- On page resume, enforce the lock deadline before showing decrypted data. Ignore pending operations from an earlier unlocked session.
- Use fixed v1 formats and authenticated IDs, with synthetic fixtures for all verification.

## Resume

The implementation working directory is `password-vault/` inside the Personal Notes workspace. It will be published to the separate [Password Vault repository](https://github.com/ver1812/password-vault-demo). Keep the existing Notes workspace changes out of vault commits.
