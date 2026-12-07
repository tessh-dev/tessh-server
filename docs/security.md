# Security

## Security notes

- **End-to-end encryption.** The apps encrypt everything before upload. The server stores a hash of a
  key derived from the master password (never the password itself), the encrypted vault key and
  encrypted items. Someone with the database cannot read anyone's vault.
- **Always use HTTPS** in front of the server. Sign-in tokens and the owner session travel in headers and
  cookies. Setup warns you when the address isn't HTTPS.
- **Protect the owner login.** Use a long password and turn on the authenticator code. Panel writes are
  refused from other sites, and downloading a backup needs the owner password (and code) again, or an approval in the Tessh app, which stands in for the two-step check. Turning the authenticator off needs the password (and code).
- **App passkeys** work through the Tessh apps only, using the shared passkey for `tessh.dev`. Passkey sign-in is tied to the server's public address (`PUBLIC_URL`, or the address saved at setup). If you change it, the apps must use the new address, or passkey sign-in fails.
- **Passkeys for the panel** are separate: made in a browser on your server's own domain (the RP ID is the host name of `PUBLIC_URL`, or the address saved at setup; only that exact origin is accepted). They sign the owner in to `/admin` and nothing else: no PRF, no vault key, and the apps can't use them. User verification is required, so one stands in for two-step. They need https and a domain name (not an IP address; plain http only on `localhost`). Changing the address's host makes them stop working. Adding one needs a sign-in from the last 10 minutes or the master password; failed passkey sign-ins count against the address like wrong passwords. They are deleted when the owner changes or the owner's account is deleted.
- **"Use the Tessh app" requests** are limited per client address. If your reverse proxy doesn't send `X-Forwarded-For`, every client shares one address, so anyone can keep replacing the owner's pending request.
- **Rate limits.** Password and two-step attempts are limited per account (10 per 15 minutes), recovery
  code attempts more tightly (5 per hour). Owner sign-ins allow 5 failures per address in 15 minutes, and
  after 200 failures from all addresses together everyone waits out the 15 minutes. Wrong invite codes, at sign-up
  and on invite links together, allow 10 per address and 200 in all per 15 minutes. Consider rate limiting at your proxy as well.
- **Client addresses.** The server trusts `X-Forwarded-For` only when the connection comes from a loopback
  or private address (a reverse proxy on the same machine or network). Anything else is limited by the
  address it connects from, so don't expose a private-network proxy that passes through headers from
  untrusted clients.
- **Logs** never contain request bodies, tokens or keys.
- **`secrets.json`** is created with mode `0600`. Keep backups of it as private as the database.
- **No tracking, one outbound call.** The only request the server makes is the daily update check
  (`UPDATE_CHECK=false` stops it).
- The container runs as the unprivileged `node` user and needs nothing but its volume.
- Found a security problem? Please open a private security advisory on GitHub rather than a public issue.

[← Back to the README](../README.md)
