<div align="center">

<img src="src-tauri/icons/icon.png" alt="TutaBridge logo" width="120" height="120" />

# TutaBridge

**Use [Tuta](https://tuta.com) encrypted email in Thunderbird, Apple Mail, or any standard mail client.**

A local IMAP/SMTP bridge that talks to Tuta's API and handles the end-to-end
encryption transparently, so your favourite desktop client just works.

<br/>

[![CI](https://github.com/spartanz51/tutabridge/actions/workflows/ci.yml/badge.svg)](https://github.com/spartanz51/tutabridge/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/spartanz51/tutabridge?include_prereleases&sort=semver)](https://github.com/spartanz51/tutabridge/releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20Docker-lightgrey)](#download)
[![Docker pulls](https://img.shields.io/docker/pulls/spartanz51/tutabridge?logo=docker&logoColor=white)](https://hub.docker.com/r/spartanz51/tutabridge)
[![GHCR](https://img.shields.io/badge/ghcr.io-spartanz51%2Ftutabridge-blue?logo=docker&logoColor=white)](https://github.com/spartanz51/tutabridge/pkgs/container/tutabridge)
[![Built with Rust + Tauri](https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri-dea584?logo=rust)](#build-from-source)

[**Download**](#download) · [**Docker**](#docker) · [**Getting started**](#getting-started) · [**Features**](#features) · [**Backup**](#backup) · [**Architecture**](#architecture)

<br/>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/live-dark.gif" />
  <img src="docs/screenshots/live-light.gif" alt="TutaBridge live view: connected mail apps and activity as it happens" width="700" />
</picture>

</div>

> ## ⚠️ Please read before using
>
> **TutaBridge goes against Tuta's end-to-end philosophy, and Tuta does not
> endorse it.** Tuta has no official bridge on purpose. Decrypting your mail
> outside their apps and handing it to a local mail client widens your attack
> surface: a compromised device, a shady client add-on, or a buggy MCP client
> now sees your messages in plaintext. Tuta has explained this stance publicly
> ([1](https://www.reddit.com/r/tutanota/comments/tewuzq/comment/i0uu74i/),
> [2](https://www.reddit.com/r/tutanota/comments/cga5dv/can_we_please_get_an_imap_bridge/)).
>
> **So who is it for?** Advanced users who trust their own device but not
> necessarily the email provider, and who want to keep full control of their
> data: read it in any client, back it up to plain files, search it locally,
> automate it. The threat model is "I trust my machine, I just don't want to be
> locked into one vendor's apps." If that isn't you, stay on Tuta's official
> apps. The released binaries are also **not code-signed**, so your OS will warn
> on first launch (see [Download](#download)).

---

## Features

|  |  |
|---|---|
| **IMAP + SMTP** | Local TLS servers on `127.0.0.1`, so any standard mail client connects. |
| **Realtime sync** | Tuta's WebSocket event bus pushes new mail, reads, moves and deletes; a heartbeat reconnects dead sockets automatically. |
| **Whole mailbox** | Every folder and message is listed, not just a recent slice. |
| **Honest search** | Subject, sender and date search the entire mailbox; full-text body search via an encrypted on-disk index. |
| **Attachments** | Both ways. Incoming served as `multipart/mixed`, outgoing uploaded to Tuta on send. |
| **Folders & flags** | Drafts, custom and nested folders, move, trash, read/unread. |
| **Encrypted cache** | Metadata in SQLCipher, bodies as individually encrypted files. Usable instantly on relaunch, only the delta is fetched. |
| **Complete backup** | Export every message to portable `.eml` files. |
| **2FA (TOTP)** | Two-factor login supported. |

---

## Download

Download the app for your OS (see [all releases](https://github.com/spartanz51/tutabridge/releases) for the CLI binaries and checksums):

| OS | Desktop app |
|----|-------------|
| 🍎 **macOS** (Apple Silicon) | [Download `.dmg`](https://github.com/spartanz51/tutabridge/releases/latest/download/TutaBridge-macOS.dmg) |
| 🪟 **Windows** (x64) | [Download installer `.exe`](https://github.com/spartanz51/tutabridge/releases/latest/download/TutaBridge-Windows-setup.exe) |
| 🐧 **Linux** (x64) | [`.AppImage`](https://github.com/spartanz51/tutabridge/releases/latest/download/TutaBridge-Linux.AppImage) · [`.deb`](https://github.com/spartanz51/tutabridge/releases/latest/download/TutaBridge-Linux.deb) · [`.rpm`](https://github.com/spartanz51/tutabridge/releases/latest/download/TutaBridge-Linux.rpm) |

The build is not code-signed, so the first launch needs one click to allow it:

* **macOS**: right-click the app, then **Open**, then **Open**.
* **Windows**: **More info**, then **Run anyway**.
* **Linux**: `chmod +x` the AppImage, or install the `.deb` / `.rpm`.

> Prefer the command line? Every release also ships a single **CLI binary** per
> OS (run it from a terminal; it has no extension, so double-clicking won't work).

**Arch Linux:** on the AUR, the desktop app is
[`tutabridge-desktop-bin`](https://aur.archlinux.org/packages/tutabridge-desktop-bin)
(prebuilt) or
[`tutabridge-desktop-git`](https://aur.archlinux.org/packages/tutabridge-desktop-git)
(built from source), and the headless CLI daemon is
[`tutabridge-bin`](https://aur.archlinux.org/packages/tutabridge-bin) or
[`tutabridge-git`](https://aur.archlinux.org/packages/tutabridge-git),
e.g. `yay -S tutabridge-desktop-bin`.

**Nix (community-maintained):** [`tutabridge-nix`](https://github.com/ninjapanzer/tutabridge-nix),
e.g. `nix run github:ninjapanzer/tutabridge-nix#tutabridge-desktop` or
`nix profile add github:ninjapanzer/tutabridge-nix#tutabridge-cli`:

* `#tutabridge-cli`, `#tutabridge-desktop`, `#tutabridge-all`: the latest release
* `#tutabridge-cli-rc`, `#tutabridge-desktop-rc`, `#tutabridge-all-rc`: release candidates
* `#tutabridge-cli-nightly`, `#tutabridge-desktop-nightly`, `#tutabridge-all-nightly`: `develop`, nightly

### Docker

```sh
docker run -d --name tutabridge --restart unless-stopped \
  -p 127.0.0.1:1143:1143 -p 127.0.0.1:1025:1025 \
  -v tutabridge:/data ghcr.io/spartanz51/tutabridge
docker exec -it tutabridge init      # sign in to Tuta, once
docker exec tutabridge password      # password for your mail client
```

<details>
<summary>On a NAS, or with the mail client on another computer</summary>

Publish the ports on your local network with `-p 1143:1143 -p 1025:1025`
and point the mail client at the NAS address. Never forward these ports on
your router. From a NAS interface, run `init` and `password` in the
container's terminal.

</details>

More in the [Docker guide](docs/DOCKER.md).

---

## Updates

The desktop app keeps itself current: at startup and every 6 hours it looks
for a new release on GitHub, downloads it, checks its signature against the
key built into the app, and installs it. The new version runs at the next
launch, or right away from the banner or tray menu. Windows asks you to
start installation because its installer closes and restarts the app.
Linux packages installed through a package manager use that manager; only
the AppImage updates itself. Turn automatic checks off in
**Config, Updates** if you prefer to update by hand; the app then never
contacts GitHub on its own, and the same screen still lets you check when
you want to. The running version shows in the window header, in the tray
menu and on that screen; the CLI prints it with `tutabridge --version`.

Keeping up matters: Tuta only accepts clients above a minimum version that
moves from time to time, and TutaBridge announces the version of the SDK it
embeds. The CLI does not update itself; on Arch the AUR packages follow the
releases.

---

## Getting started

For a server or a NAS, use the [Docker image](#docker) instead.

The desktop app has a tray icon (the menu bar on macOS). Closing its window
keeps the bridge running; use **Open TutaBridge** to bring it back or
**Quit TutaBridge** to stop the app. Launching the app again also restores
the existing window. The normal minimize button still minimizes the window;
**Hide to tray** removes it from view without stopping the bridge.

On Linux, the desktop must support AppIndicator/StatusNotifier icons.
GNOME may need the AppIndicator extension. If no tray host is available,
closing the window exits normally instead of leaving an inaccessible app.

To have the bridge ready when you log in to your computer, turn on **Start
TutaBridge when I log in** in the settings. The app then starts in the tray
and connects by itself. The window opens only if you have to sign in, if the
bridge cannot start, or if the desktop has no tray.

1. **Open TutaBridge** and sign in with your Tuta address. Password and 2FA are
   asked on the first run only; the session is saved to your OS keychain
   afterwards.
2. Note the **bridge password** it shows. It is generated locally for your mail
   client and is **not** your Tuta password.
3. **Add an account** in your mail client with the settings below, then accept
   the self-signed certificate when prompted.

| | Server | Port | Security |
|---|--------|------|----------|
| **IMAP** (incoming) | `127.0.0.1` | `1143` | SSL/TLS |
| **SMTP** (outgoing) | `127.0.0.1` | `1025` | SSL/TLS |

**Username:** your Tuta address. **Password:** the bridge password from step 2.

Keep TutaBridge running while you use your mail client. It is the local server
the client talks to.

**Deleting mail.** A message that your mail client marks as deleted goes to the
Tuta Trash right away, and you can still recover it there. In Trash and Spam it
stays until the folder is expunged, and is then deleted permanently.

**Deleting for good in Thunderbird.** Delete moves a message to Trash.
Shift+Delete does too, and TutaBridge deletes it permanently five minutes later,
unless you undo it first (Ctrl+Z, the message then stays in Trash) or TutaBridge
stops in the meantime. Thunderbird sends the same command, with the same effect,
for a message that you delete in Trash or move to another account or to Local
Folders, for the older versions of a draft, and for every message you delete if
the account is set to "Mark as deleted without moving" or "Delete immediately".
Do not undo a move to Local Folders after these five minutes: Thunderbird would
remove the local copy, the only one left.

**mbsync (Maildir)** defaults to STARTTLS, which causes an `unexpected EOF`
when connecting to TutaBridge. In your `IMAPAccount`, use `Port 1143` and
`TLSType IMAPS` (`SSLType IMAPS` on mbsync 1.4) for TLS from the start.
Point `CertificateFile` at the bridge's public certificate, for example
`CertificateFile ~/.config/tutabridge/cert.pem` on Linux.

> Search runs in your mail client. Subject, sender and date cover the whole
> mailbox; full-text body search covers messages whose body has been downloaded
> (enable "keep every message body offline" for full coverage).

---

## Architecture

Store-backed: the IMAP server answers from memory and the encrypted disk cache.

```
Tuta API / WebSocket  ->  Syncer + event bus  ->  MailStore (in-memory)  <-  IMAP server  <-  mail client
                                                                         <-  GUI (stats)
```

* At startup the **syncer** loads the on-disk encrypted cache into an
  in-memory `MailStore`; after that, Tuta's **event bus** keeps it current in
  real time (new mail, moves, deletions, read state).
* The **IMAP server** reads from the store. Its only network read is the
  body of a mail not downloaded yet, fetched when a client opens it; the
  other network calls are mutations: mark read/unread, move and trash.
  Sending goes through
  SMTP to Tuta's `DraftService` and `SendDraftService`.

The storage key is derived from your Tuta session, so there is no extra password
to manage, and the cache is encrypted at rest.

---

## Backup

Export every email to a folder of plain `.eml` files, one per message, in a tree
mirroring your IMAP folders. It enumerates all mail from the server, not just
what is currently synced, so nothing is silently left out.

```
<output>/
├── INBOX/
│   ├── 20260528-144935_OtjDuDU--3-9.eml
│   └── ...
├── Sent/
├── Trash/
└── Café/Projets/...
```

```bash
tutabridge backup ~/TutaBackup        # CLI
```

In the **GUI**, use the **Backup** tab: pick a folder and watch per-folder
progress. The bridge must be running, since the backup reuses its signed-in
session.

* **Format**: `.eml` (RFC 2822). Opens natively in Thunderbird, Apple Mail and
  Outlook, survives Windows filesystems, and one corrupt file never sinks the
  archive. Filenames are date-prefixed so a listing sorts chronologically.
* **Resumable**: re-running into the same folder skips messages already on disk,
  so an interrupted backup resumes and a periodic re-backup only fetches new mail.
* **Scope**: every folder, including Trash and Spam.

---

## Build from source

Requires Rust, Python 3 (preparation only), Git and the official `tuta-repo` submodule
(`git clone --recursive`, or `git submodule update --init --recursive`):

```bash
python3 scripts/sdk-prepare.py    # prepare and verify the patched SDK
cargo build --locked             # CLI + core
cargo build -p tutabridge-core   # core library only
cargo run                        # run the CLI from source
./dev.sh                         # GUI in dev mode (cargo tauri dev)
```

---

## Files & locations

Config and cache live under your platform's app-data directory. On macOS that is
`~/Library/Application Support/tutabridge/`:

```
config.toml                       account + ports + bridge_password + sync_limit
cache-<id>/store.db               SQLCipher metadata + full-text body index
cache-<id>/mails/<mail>.eml.enc   per-mail encrypted bodies
```

Each storage key has its own cache. Switching accounts keeps the previous
cache on disk. Older installations keep using the original `store.db` and
`mails/` in place when the signed-in account can decrypt them.

`sync_limit` controls how many recent message bodies are kept offline. The full
mailbox is always listed and metadata-searchable regardless. Set it to `0` (or
tick "keep every message body offline" in the GUI) to download everything.

### Logs

The desktop app writes its log to `~/Library/Logs/TutaBridge/` on macOS,
`~/.local/share/tutabridge/logs/` on Linux and
`%LOCALAPPDATA%\tutabridge\logs\` on Windows. **Show logs** in the tray menu
opens it, even when the window does not. It names your folders and address,
so look it over before sharing it.

### Keeping the session in pass

By default the login session is saved to your OS keychain (on Linux, a Secret
Service provider such as GNOME Keyring or KeePassXC). On systems without one,
you can keep it in [pass](https://www.passwordstore.org/) instead, encrypted
with your GPG key. Add a `pass_path` to `config.toml`:

```toml
pass_path = "Tuta/Bridge"
```

The session is then stored as `Tuta/Bridge/<your address>`. `pass` must be on
`PATH`, and `gpg-agent` must be able to decrypt the entry when the bridge
starts, so a bridge started without a terminal needs a cached passphrase or a
graphical pinentry. Log in once after setting it; an existing keychain session
is not moved.

### Threading replies

A reply threads when its `In-Reply-To` names a mail the bridge sent, served
over IMAP, or holds within the `sync_limit` window. Anything else, such as a
reply to your own mail sent more than an hour ago, goes out as a new thread. If
that is worse than not sending, as when answering a mailing list with
`git send-email`, the bridge can refuse such a reply instead:

```toml
strict_threading = true
```

This only refuses sending: a draft saved over IMAP is kept either way.

### Reading the bridge password from authinfo

If your mail client already keeps its logins in an `authinfo` or `netrc`
file (such as Emacs Gnus / `auth-source`), the bridge can read its local
password from there instead of duplicating it in `config.toml`:

```toml
authinfo_path = "~/.authinfo.gpg"
```

The bridge uses the `password` of the first entry for `127.0.0.1`,
`localhost`, `::1`, or a `default` entry (which matches any host) whose
`login` is your address and whose `port` / `protocol` (if given) matches
the IMAP or SMTP service (numeric port or `imap` / `imaps` / `smtp` /
`smtps`):

```
machine 127.0.0.1 port 1143 login you@tuta.io password <bridge password>
machine 127.0.0.1 port 1025 login you@tuta.io password <bridge password>
```

A `.gpg` file is decrypted on demand with `gpg`, so as with `pass`,
`gpg-agent` must be able to decrypt it when the bridge starts. The bridge
only reads the file and never copies the password into `config.toml`.
Without a matching entry, `config.toml`'s `bridge_password` is used;
with one, change the password in the authinfo file rather than
regenerating it in the GUI.

---

## Testing

```bash
cargo test --workspace        # unit + integration tests
python3 scripts/test_imap.py  # integration test against a running bridge
```

The IMAP integration test connects to the local server and verifies TLS, auth,
folder list, mail count, body fetch and search. It reads the bridge password
from `config.toml` automatically.

---

## SDK

TutaBridge builds on Tuta's official Rust SDK release plus a small series of
patches. `tuta-repo` points directly at the official release commit;
`python3 scripts/sdk-prepare.py` prepares and verifies a local copy in
`sdk/generated`. No SDK fork is needed for new builds. See [`docs/SDK_PATCHES.md`](docs/SDK_PATCHES.md)
for the patches and [`docs/SDK_UPSTREAM.md`](docs/SDK_UPSTREAM.md) for the
ones proposed to Tuta.

---

## License

[GPL-3.0-or-later](LICENSE). TutaBridge links Tuta's Rust SDK (part of the
GPLv3-licensed [tutanota](https://github.com/tutao/tutanota) project), so it is
distributed under the same license.
