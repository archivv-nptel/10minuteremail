# 10 Minute REmail setup

Use Node.js 24 with Corepack. Each JavaScript project declares its pnpm version. Python 3.12 and Docker Compose are used by the optional SMTP/IMAP proxy.

## Local development

From the repository root, install the Worker and frontend dependencies.

```sh
(cd worker && corepack pnpm install --frozen-lockfile)
(cd frontend && corepack pnpm install --frozen-lockfile)
```

Copy the Worker template to `worker/wrangler.toml`. Change `DOMAINS` and `DEFAULT_DOMAINS` to `["example.test"]` for local mailbox creation. The template already has a placeholder D1 ID that Wrangler can use locally. Generate a local JWT secret on the first setup.

```sh
cd worker
cp -n wrangler.toml.template wrangler.toml
(umask 077; if [ ! -e .dev.vars ]; then printf 'JWT_SECRET=%s\n' "$(openssl rand -hex 32)" > .dev.vars; fi)
corepack pnpm exec wrangler d1 execute DB --local --file=../db/schema.sql
corepack pnpm dev --local --ip 127.0.0.1 --port 8787
```

In a second terminal, start the frontend from the repository root.

```sh
cd frontend
VITE_API_BASE=http://127.0.0.1:8787 corepack pnpm dev --host 127.0.0.1 --port 5173 --strictPort
```

Open the frontend on port 5173. The Worker settings endpoint is `/open_api/settings` on port 8787.

```sh
(cd frontend && corepack pnpm build && corepack pnpm typecheck && corepack pnpm test)
(cd worker && corepack pnpm build && corepack pnpm typecheck && corepack pnpm lint && node --test src/email/junk_mail_policy.test.mjs)
(cd e2e && npm ci && npm run test:unit)
```

For the SMTP/IMAP proxy, point `REMAIL_PROXY_URL` at a Worker address reachable from the container, such as a deployed Worker. The default reaches port 8787 via the Docker host, so a local Worker must listen on an interface accessible from the Docker bridge. Compose publishes SMTP and IMAP on host loopback.

```sh
docker compose -f smtp_proxy_server/docker-compose.local.yml config
docker compose -f smtp_proxy_server/docker-compose.local.yml up --build -d
```

When the Docker build needs a custom trusted CA bundle for PyPI, pass it as a build secret.

```sh
docker build --secret "id=pip_ca_bundle,src=$SSL_CERT_FILE" \
  -f smtp_proxy_server/dockerfile -t 10minuteremail-smtp-proxy:local smtp_proxy_server
```

## Deploy Workers, D1 and Pages

1. In `worker/`, authenticate and create your D1 database.

   ```sh
   corepack pnpm install --frozen-lockfile
   corepack pnpm exec wrangler login
   corepack pnpm exec wrangler d1 create 10minuteremail
   cp -n wrangler.toml.template wrangler.toml
   ```

2. In `worker/wrangler.toml`, set the `DB` binding's `database_id` to the ID you received. Set `DOMAINS` and `DEFAULT_DOMAINS` to your own receiving domains. Set optional bindings only when enabling their features. Apply the full schema to the new database.

   ```sh
   corepack pnpm exec wrangler d1 execute DB --remote --file=../db/schema.sql
   ```

3. Supply a production JWT secret at the first Worker deploy. Reruns should keep that same secret unless you intend to invalidate existing tokens. Store the secret securely outside the checkout.

   ```sh
   REMAIL_SECRETS_FILE="$(mktemp)"
   chmod 600 "$REMAIL_SECRETS_FILE"
   printf 'JWT_SECRET=%s\n' "$(openssl rand -hex 32)" > "$REMAIL_SECRETS_FILE"
   corepack pnpm exec wrangler deploy --minify --secrets-file "$REMAIL_SECRETS_FILE"
   ```

   Save the secret securely and delete the temporary file. In the Cloudflare dashboard, enable Email Routing for your receiving domain and create a catch-all route that sends incoming mail to the deployed Worker.

4. Build the same-origin frontend and deploy the Pages Functions from their directory. The `BACKEND` binding forwards API requests to the Worker. If you changed the Worker's name, set the same `service` name in `pages/wrangler.toml`.

   ```sh
   cd ../frontend
   corepack pnpm install --frozen-lockfile
   corepack pnpm build:pages
   cd ../pages
   cp -n wrangler.toml.template wrangler.toml
   corepack pnpm install --frozen-lockfile
   corepack pnpm exec wrangler pages project create 10minuteremail --production-branch main
   corepack pnpm exec wrangler pages deploy ../frontend/dist --project-name 10minuteremail --branch main
   ```

5. Open the Pages URL and check `/open_api/settings`. Create a mailbox and send it a test email from an external address to verify the Email Routing setup.
