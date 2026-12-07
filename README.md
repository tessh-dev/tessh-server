<p align="center">
  <img src="docs/logo.png" width="80" height="80" alt="Tessh">
</p>

<h1 align="center">Tessh Server</h1>

<p align="center">
  Run your own sync server for <a href="https://tessh.dev">Tessh</a>, the SSH app for Mac, Windows and iPhone.<br>
  One Docker container. One SQLite file. End-to-end encrypted.
</p>

![The panel](docs/screenshots/panel-overview.png)

## Install

```sh
curl -fsSLO https://raw.githubusercontent.com/tessh-dev/tessh-server/main/docker-compose.yml
docker compose up -d
docker compose logs tessh-server   # prints your setup link
```

Open the setup link from the log and press **Open in Tessh** (or scan its QR code with your phone). The app
makes your Tessh account, and that account owns the server: it also signs you in to the admin page at
`/admin`. No app nearby? Type the server's address and the code from the log under **Your own server ›
Create account**.

Put it behind HTTPS before anyone signs in: [reverse proxy examples](docs/install.md).

![The setup link's page](docs/screenshots/setup-start.png)

## Connect the apps

Choose **Your own server** when signing in to Tessh. Everyone you invite just opens their invite link, or
types the address and their invite code (any case, the dash is optional).

| Invite page | Your public key page |
|---|---|
| ![Invite page](docs/screenshots/join-page.png) | ![Key page](docs/screenshots/key-page.png) |

## What it does

- **Sync** hosts, snippets, settings and synced keys. Encrypted on the device; the server only stores blobs.
- **Key pages** at `https://your-server/<username>` with a one-line installer for your servers.
- **Passkeys, device approval and panel sign-in with the app**: sign in with a passkey in the Tessh apps, approve new devices from one you already use, and sign in to the panel by approving in the app or with a passkey made for the panel.
- **A panel** for people, invites, storage, backups and updates.

## Docs

- [Install, HTTPS, upgrading, locked out](docs/install.md)
- [The panel and key pages](docs/panel.md)
- [Backups and configuration](docs/operations.md)
- [Security](docs/security.md)
- [Development](docs/development.md)

## Licence

Tessh Server is **free to use and source-available** under the [Elastic License 2.0](LICENSE), with one
extra permission so you can host it for other people at no charge.

**Why:** Tessh sync is free. We don't want anyone taking this server and charging people for
something that's meant to cost nothing.

| We're cool with | We're not cool with |
|---|---|
| Running it for yourself, your family or friends | Selling hosted Tessh sync, or bundling it into a paid service |
| Running it for your team or company, including people outside it | Charging anyone for access, directly or indirectly |
| Reading, changing and fixing the code, and sharing your changes | Removing the licence or copyright notices |
| Using it at work, commercially, behind your own login | |

Not sure if your use is fine? Ask: [help@tessh.dev](mailto:help@tessh.dev).
