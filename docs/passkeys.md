# Passkeys on the dashboard

A passkey is a key your phone or computer keeps, unlocked with your
fingerprint, face or the device's PIN. Phoenix keeps only its public half, so
there is nothing to type and nothing on the server worth stealing.

With a passkey you can:

- **sign in** to the dashboard with one tap, instead of the password;
- **open, change and approve** with one tap: showing, copying or changing a
  secret, saying yes to an agent's request or a permission change, and every
  switch on the Settings page. Saying **No** never needs a tap.

Each tap is tied to the one thing it was asked for, with every field of the
form: a tap to show one secret can't show another, a tap for "Once" can't
answer "Always", and a tap to change a description can't change the link.

Before you add your first passkey, nothing changes: the dashboard works with the
password as it always did.

## What the server needs (for the operator)

Browsers allow passkeys only on a secure page with a host name. That is
WebAuthn's rule, not Phoenix's.

1. **An https address with a host name**, such as
   `https://phoenix.example.com`, and **a certificate the phone already
   trusts** (a public one, such as Let's Encrypt). A self-signed certificate
   won't do. **An IP address never works.** A private certificate authority
   works only if every device has its root installed as trusted, which is
   fiddly on phones.
2. **One setting**, inside `"dashboard"` in the config:

   ```json
   "passkey_origin": "https://phoenix.example.com"
   ```

   Then restart Phoenix. That is all: with it set, passkeys are offered. Each
   passkey is tied to that host name; changing the name later means adding the
   passkeys again.
3. **Behind a reverse proxy**, the proxy must pass the original host name
   (`Host`) and say it was https (`X-Forwarded-Proto: https`). List it in
   `dashboard.trusted_proxies` too, so the audit log shows real addresses. The browser signs the address it really used and
   Phoenix checks that, so a wrong header can only hide the button, never let a
   tap through.

`http://localhost` also works, for trying it on the same machine.

`phoenix-server --init` asks for the address and writes `passkey_origin` when
you give one. Without it, or at another address (the IP, another name), the
Passkeys page says plainly what is missing and where passkeys work.

To stop offering passkeys, remove `passkey_origin` and restart. The dashboard
then works with the password alone, as before passkeys; the passkey file is
kept for when you set it again.

## Add your first passkey

The first passkey needs a **one-time code** from the server. Otherwise whoever
learned the password first could add their own passkey before you.

1. On the server, as root or as the account Phoenix runs as:

   ```bash
   sudo phoenix-server --passkey-code --config /etc/phoenix/config.json
   ```

   It prints a code like `K7QM-2XRA-9WHC`. It works once, for 15 minutes. It is
   used up just before the passkey is saved; if saving then fails, make a new
   one. A code made while Phoenix is stopped is logged and pinged when it
   starts.
   Docker: `docker exec -it <container> phoenix-server --passkey-code --config /data/config.json`.
2. Open the dashboard at the `passkey_origin` address, go to **Passkeys**
   (sidebar, or **More** on a phone).
3. Type a name for the device ("Pixel 9", "MacBook") and the code, press
   **Add a passkey**, and confirm with your fingerprint, face or PIN.

Only root or the server's own account can make a code: the command writes into
the server's data folder, which nobody else can open. Any other login, an
agent's included, is refused. Agents never make or ask for this code.

## Add more, remove one

- **Add a second one** (a laptop, another phone, or a security key), so losing a
  device never locks you out. With a passkey already added, adding another takes
  a tap of one you have. The password alone never adds a passkey.
- **Synced passkeys** (Google Password Manager, iCloud Keychain) come back on a
  new phone. The page shows what each one last reported: "Synced: backed up",
  "Can sync, but not backed up yet", or "This device only". Only the first
  survives losing the device.
- **Remove** one with a tap of any passkey. It stops working at once. The last
  one can't be removed: add another first.
- Up to 20. A tap adds up to 19: the last place is kept for the one-time code,
  so someone who lost them all can get back in. If all 20 places are taken
  anyway, the code makes room: on the Passkeys page, click "Lost them all? Use
  a one-time code", type the code and press **Remove** on a lost passkey. Then
  make a new code to add one.

## Lost them all

Make a new code on the server (as above), type it on the Passkeys page with a
name, and add a new passkey. Then remove the lost one.

A thief with your phone still needs your fingerprint, face or the phone's PIN.
Remove that passkey from another device.

If the passkey file can't be read (damaged, or written by a newer Phoenix), the
page says why. Adding a passkey with a code then moves the old file aside (as
`dashboard-passkeys.json.corrupt-<time>`) and starts a new one.

## The password fallback

The password stays a fallback for everything a tap does, so you are never
locked out. When a passkey can't be used (no phone at hand, the wrong address),
the page first says why, then offers **Use the password instead**. It never
switches to the password by itself. Each time:

- the audit line says `password_fallback` instead of `passkey`, and
- you get a ping: "The password was used instead of a passkey to ...", so you
  notice one you didn't do. Whether the action then worked is in its own audit
  line.

When your fingerprint or face isn't read, the phone falls back to its own PIN by
itself. That is still the passkey, not the password.

**Switching it off:** the Settings page has **Password instead of a passkey**.
Off, only a passkey opens, changes and approves; the password still signs you
in and shows lists. Switching it on again takes a passkey tap. The page switches
only within the config: `"passkey_password_fallback": false` inside
`"dashboard"` turns it off for good, and then the page can't turn it on.

With the fallback off and all passkeys gone, the one-time code is the way back.

## Phones and browsers

- **Android**, in Chrome and the home-screen app (the installed dashboard), with
  Google Password Manager or another passkey app.
- **iPhone**, Safari and home-screen apps, iOS 16 and later (iCloud Keychain,
  Face ID).
- **Desktop**: Chrome, Edge, Firefox and Safari. Touch ID on a Mac, Windows
  Hello on Windows, or "use a phone" with a QR code (needs Bluetooth on the
  desktop).

In a browser tab, the password comes first with the passkey under it.
The installed app remembers locally whether you have added or successfully
used a passkey here. It stores a flag, never the passkey. After an upgrade or
if you clear site data, tap **Unlock** once to sign in with your passkey.
If browser storage is blocked, use **Unlock** each time.

When your session ends, the installed app uses that flag to ask for a passkey
once when the app is visible and focused. A background window waits for focus. Your phone and browser choose the picker and
verification method. If you cancel, tap **Unlock** to try again or **Use the
password instead**. Signing out clears the flag until you use a passkey again.
If passkeys are unavailable, sign in with the password. The separate rules
for approving requests and opening secrets still apply.

## What is logged

| Action | When |
|---|---|
| `dashboard.login` | Signed in; metadata `dashboard.auth`: `password` or `passkey`. A refused passkey sign-in is denied with reason `passkey_<why>` |
| `dashboard.passkey` | A tap for one action (metadata `dashboard.action`, path = the secret, request or switch), or refused with the reason: `challenge` (too slow or used twice), `origin`, `rp_id`, `no_user_verification`, `signature`, `counter`, `unknown_passkey`, `malformed` |
| `dashboard.passkey_fallback` | The password used instead of a tap (allowed, pinged), or refused with `fallback_off` |
| `dashboard.passkey_add` / `dashboard.passkey_remove` | A passkey added (metadata `dashboard.auth`: `passkey` or `one_time_code`) or removed (`passkey`, `one_time_code` or `password_fallback`); pinged |
| `dashboard.passkey_code` | A code was made (path `made`, logged and pinged within 15 seconds of the server seeing it), used (`used`), or a typed one refused (`wrong`, `expired`, `none`, `rate_limited`) |

The secret and Settings lines of an action done after a tap carry
`dashboard.auth`: `passkey` or `password_fallback`. For an approval (a request
or a permission change), the `dashboard.passkey` or `dashboard.passkey_fallback`
line just before it names the request ID and the answer; the approval's own
line is unchanged.

## Storage

- `dashboard-passkeys.json`, next to the ACL file: public keys, names, counters
  and dates only, mode 0600, written the safe way (temp file, flush, rename). A
  file other accounts could write is refused, like a damaged one: whoever can
  write it could add their own passkey.
- `dashboard-passkey-code.json`, next to it: only the hash of a waiting one-time
  code. Removed when used.
- The settings file remembers that a passkey was added (`passkeys_required`),
  saved before the first one. So a passkey file that goes missing or breaks never
  quietly brings back the password alone: the fallback (logged and pinged) or
  the code decides. A settings file that can't be read counts as required too
  (and the fallback as off), on a server with `passkey_origin` set.

**Downgrading** to a Phoenix before 0.28 ignores the passkey files: the
dashboard goes back to the password alone.

## For agents

Agents can't use passkeys and never need to. They never make, ask for or pass
on a one-time code, and never ask a person for one.
