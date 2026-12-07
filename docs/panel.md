# The panel and key pages

## The panel

Open `/admin` and sign in with your Tessh account: the email and master password you use in the app (and a
code from your authenticator, if two-step sign-in is on). The page works out the key from your password in
the browser, the same way the apps do, so the password never reaches the server.

Or choose **Use the Tessh app**: the page shows a code, and you approve it in the app (Account → Sign in a new
device). It works with or without a password, so it's the way in if your account uses a passkey only.

Or add a **passkey for this page** (Settings → Passkeys for this page → Add a passkey). Your browser makes it
for the server's own address, and once you have one the sign-in page leads with **Sign in with a passkey**.
It signs you in to the panel only, and counts as two-step. It is a different passkey from the one your Tessh
app uses: it never touches your vault and the app can't use it. Adding one needs a sign-in from the last 10
minutes (or your master password again); you can have up to 10, and remove them in Settings.

Passkeys for this page need the panel on an https address with a domain name (or `http://localhost`); on an
IP address or plain http the option isn't shown. They belong to the address's host name, so if you change
the host in `PUBLIC_URL` (or the saved address) they stop working: add new ones at the new address. They are
deleted when the owner changes.

A server set up with an older version kept a separate admin login. It keeps working until you make your
Tessh account with the owner code on the Overview page; after your first sign-in with that account it stops.

- **Overview**: whether the server is running, its last backup and version, your devices (or your team)
  and recent activity.
- **Devices** (just me): your own devices and storage. Sign a device out.
- **Team**: everyone with an account, their devices and storage. Sign a device out, set a storage limit
  for one person, suspend or remove them.
- **Invites**: make an invite link, copy it, cancel it. A link works once and can be set to expire.
- **Activity**: every change made in the panel and every sign-up, newest first.
- **Settings**: server name, address, who can join, default storage, your signed-in browsers and the
  panel's appearance. Your password and two-step sign-in are your Tessh account's: change them in the app.
- **Maintenance**: backups and updates.

On a just-me server, Team and Invites are hidden and Devices takes their place.

| Team | Invites |
|---|---|
| ![Team](screenshots/panel-team.png) | ![Invites](screenshots/panel-invites.png) |

Who can join is one of **just me** (where a new server starts), **invite only** or **anyone with the
address** (fine on a private network such as Tailscale).

The panel only ever shows counts, sizes, dates, emails, usernames and device names. It cannot show anyone's
hosts, keys, passwords or vault contents: the server doesn't have them.


## Key pages

Once someone sets a username in the app and publishes their keys, anyone can fetch them:

| Path | What it serves |
|---|---|
| `/<username>` | A web page in a browser; the raw `authorized_keys` list for `curl` |
| `/<username>/install.sh` | Installer that checks the signature, adds new keys and removes revoked ones |
| `/<username>/authorized_keys`, `/revoked` | The signed lists |
| `/<username>/authorized_keys.sig`, `/revoked.sig` | Their SSH signatures |
| `/<username>/allowed_signers` | The signer line for `ssh-keygen -Y verify` |
| `/<username>/keys.json` | Keys with type, fingerprint and date |

```sh
curl -fsSL https://sync.example.com/alice/install.sh | sh
```

The lists are signed on the person's own devices with a key the server never has. The server checks the
signature before storing a list, and the installer checks it again on the machine it runs on, so the
server can't add a key to anyone's page. Pages show no device names or key labels.

![Key page](screenshots/key-page.png)

[← Back to the README](../README.md)
