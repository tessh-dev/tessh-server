# Install and HTTPS

## HTTPS with a reverse proxy

The apps need HTTPS, so put a reverse proxy in front of port 8080. The server reads `X-Forwarded-Proto`
and `X-Forwarded-Host`, which both examples below send. Set `PUBLIC_URL` to the proxy's address (for example
`https://sync.example.com`) and the setup link in the log uses it. Without it the link says
`http://localhost:8080/start#…`: swap in the proxy's address before opening it, so the apps save the HTTPS
address. The part after `#` is the setup code; browsers never send it to the server, so it stays out of the
proxy's access log.

The proxy must also send `X-Forwarded-For` (both examples do), or every client shares the proxy's address for rate limits.

If the proxy runs on the same machine, change the compose port to `"127.0.0.1:8080:8080"` so the server is
only reachable through it.

### Caddy

Caddy gets and renews the certificate on its own:

```caddyfile
sync.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

### nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name sync.example.com;

    ssl_certificate     /etc/letsencrypt/live/sync.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sync.example.com/privkey.pem;

    client_max_body_size 2m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}

server {
    listen 80;
    server_name sync.example.com;
    return 301 https://$host$request_uri;
}
```

The server uses a single public URL: `/v1/...` is the API, `/start` and `/admin` are the setup link's page and the panel,
`/join/<code>` is the invite page, and everything else is key pages. It must be served from the root of a
domain or subdomain, not under a path.


## Upgrading

If you installed with the one-line installer, run it again. It says whether there's a new version, updates and
keeps your data:

```sh
curl -fsSL https://tessh.dev/self-host/install.sh | sh
```

By hand, where your compose file is:

```sh
docker compose pull
docker compose up -d
```

Database migrations run automatically at start. Each one runs once, in a transaction, so restarting is
always safe. Take a backup before upgrading. When a newer release exists, the panel says so in the sidebar
and under **Maintenance**. Releases are tagged `vX.Y.Z`; pin a tag such as `ghcr.io/tessh-dev/tessh-server:1.1.0`
instead of `latest` if you prefer to upgrade by hand. To build the image yourself instead, run
`docker compose up -d --build`.


## Locked out

If you can't sign in to your Tessh account, first try your recovery code in the app. If that's gone too, make
a new owner account. Your data and everyone's accounts are untouched, and your old account stays as a
member.

```sh
docker compose exec tessh-server tessh-server reset-owner
docker compose restart tessh-server
docker compose logs tessh-server
```

The log prints a new setup link. Open it and make the new owner account in the app.

[← Back to the README](../README.md)
