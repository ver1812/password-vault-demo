# Deploy the vault

Use a separate Render web service and Neon PostgreSQL project for the fictional-data vault. The service builds the repository's Dockerfile and starts Django and Gunicorn. Migrations and expired-workspace cleanup run on startup. PostgreSQL holds state across deploys.

1. Choose a reviewed commit with green CI. Create a Free Docker web service in Render using this public repository. Use `/api/health/` as its health check and disable automatic deployment so the release can be tied to a specific commit.
2. Set `DJANGO_ENV=production` and `DJANGO_PROXY_MODE=render`. Django derives the allowed hostname from the Render service. Use a fresh strong `DJANGO_SECRET_KEY` and the separate vault project's `DATABASE_URL` with `sslmode=verify-full&channel_binding=require`. Set both values in Render’s environment settings. Ensure the signing key has at least 50 characters. The initial Blueprint-generated value failed that check. Replace Neon’s default sslmode=require with sslmode=verify-full. Keep both out of commands, screenshots, and repository files.
3. Deploy the reviewed commit. Confirm that HTTPS and the health endpoint work, HTTP redirects to HTTPS, and the dashboard identifies the intended commit. Run the browser checks against the HTTPS URL. Repeat a read with the same disposable account after a redeploy and before account expiry.
4. Record the deployed SHA, verification run, result and known limitations in the release checklist. Tag that exact commit once the hosted checks pass.

To run the hosted browser test using the local browser image, supply its verified HTTPS origin:

```sh
docker build --target browser -t vault-browser .
docker run --rm -e VAULT_TEST_ORIGIN=https://YOUR-VAULT.onrender.com vault-browser
```

The check creates one disposable demo account. Let it expire under the standard 24-hour policy. Compose shares the browser container's network namespace with the app for local HTTP loopback tests because browsers require a secure context for Web Crypto.
