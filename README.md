# Password Vault

[Try the live demo](https://password-vault-demo.onrender.com/) · [Release and verification](RELEASE-CHECKLIST.md)

A browser-encrypted vault for fictional credentials. This portfolio demo shows how sign-in, client-side encryption, encrypted synchronisation, and a user-held recovery key can work together. Use sample values such as `example.test` and passwords created only for this walkthrough.

## Try it locally

With Docker and Compose running:

```sh
docker compose up --build --wait
```

Open [the local vault](http://127.0.0.1:8000). Create a disposable account, choose a separate vault passphrase, and save the generated recovery key. Add a fictional login, lock the vault, then recover it using the saved key. Recovery sets a fresh passphrase and replaces the recovery code. A demo account expires 24 hours after creation.

```sh
docker compose exec -T app python manage.py test
docker compose run --build --rm browser npm test
docker compose run --rm browser
docker compose down
```

The PostgreSQL volume persists across normal shutdowns. Use an isolated Compose project for disposable tests.

## How it works

The browser encrypts each login using a random vault key and AES-GCM. It sends Django ciphertext and operational metadata. The vault key is stored in two encrypted envelopes. One is opened with a separate passphrase and Argon2id. The other is opened with a randomly generated, user-held recovery code. Read the [threat model](docs/threat-model.md) for what the browser and server each trust. Track release evidence in the [checklist](RELEASE-CHECKLIST.md).
