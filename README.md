# Cairn

Self-hosted file sync with versioned history that keeps everything about your files: symlinks, modes,
owners, xattrs, ACLs, capabilities, hard links, sparse files, and filename bytes. A central server keeps
every version; clients sync a real filesystem. Files only: no groupware, no app platform.

This README is the way in: read it first, to try Cairn, use the phone apps or build it. The client day to day,
the server's users and web interface, macOS and Windows, and the comparison each have a doc listed under Docs.
The longer README it was cut from, with the measurements and superseded steps, stays in the maintainer's
checkout: history/2026-12/2026-12-01-0042-readme-doc-as-it-stood-35-kb.md

**Status: 0.1.40, early.** Clients for Linux x86_64 and aarch64, macOS and Windows, with only Linux in CI; the
server on Linux. Users with folders of their own and shared ones, read-only or not; a web interface in the server
with shares of any file or folder and public links, passwords, devices paired by a code, thumbnails, resumable
uploads and each folder's retention; on Windows each file's state on its icon in Explorer; and phone apps for
iPhone and Android, in neither store yet (the iPhone's built from source, Android's APK among each release's
files), that back up photos and videos and open the server's files on demand. It has been through a harsh failure
harness and syncs real trees, but has not yet passed its test of weeks on them with no silent loss, so keep
another copy of anything you put through it. [CHANGELOG.md](CHANGELOG.md) says what is and is not there, and
[PLAN.md](PLAN.md) where it is going.

## Cairn vs Nextcloud vs Seafile vs Syncthing

Cairn keeps symlinks as links, and modes, owners, xattrs, ACLs, hard links and sparse layout, where Nextcloud
keeps none of them and Seafile and Syncthing some; versions share chunks and only new chunks are sent; both
sides of a conflict are kept; a missing disk pauses sync; and it runs as native binaries with embedded SQLite,
with no database server or language runtime. The table, with sizes and each figure's source:
[docs/comparison.md](docs/comparison.md).

## Why the name Cairn?

A cairn is a lasting stone marker that helps you find your way: reliable storage, and a history you can trace
back to earlier versions.

## Promises

These outrank features and speed, and each has failure tests in `crates/harness`

1. A commit acknowledged by the server is durable, and its chunks were durable first.
2. A device never erases what it cannot represent.
3. Arrival order never decides which content survives: competing edits both remain.
4. A crash never leaves a half-written file at a synced path, and never loses a queued operation.
5. An empty folder is not a mass delete until proven so.
6. Sync never traverses a symlink, and path operations cannot be redirected through one.
7. Every restore creates a new revision, so a restore can be undone too.
8. Anything skipped is shown with its reason and a recovery action.

## Try it

Each release's files are at [cairn.storage/download](https://cairn.storage/download/) and in
[GitHub's releases](https://github.com/cairnstorage/cairn/releases), each with its SHA-256; or build it (Build
and test, below).

```sh
# The server
cairn-server init --data ~/cairn-data
cairn-server serve --data ~/cairn-data           # 127.0.0.1:8733; plain HTTP, so loopback only

# A client
cairn init --server http://127.0.0.1:8733 --token-file ~/cairn-data/token ~/Sync
cd ~/Sync && echo hello > hello.txt
cairn sync                                       # or keep it in sync: cairn daemon --root ~/Sync

# What happened, and going back
cairn log
cairn history hello.txt
cairn restore hello.txt --at 1
cairn export --at 1 /tmp/as-it-was               # into a new folder; changes nothing else
cairn conflicts                                  # the copies kept, until each is deleted, renamed or moved
cairn deleted                                    # what was deleted in the last 30 days, each with its ID
cairn undelete <ID>                              # bring it back as it was, beside anything now at its name
```

Beyond one machine, put a TLS-terminating reverse proxy in front, start the server with `--behind-tls-proxy`
and use an `https://` URL. A proxy read timeout above 25 seconds lets changes arrive at once (nginx's default of
60 is fine); with a shorter one the daemon asks more often. The daemon under systemd, updates and what a device
leaves out: [docs/client.md](docs/client.md). More users, shared folders and the web interface:
[docs/server.md](docs/server.md).

## The iPhone app

ios/ is the app, for iOS 26.4 and later, on the Rust core it shares with the Android app (crates/mobile). Sign in
with the server's address, a token made for the phone (`cairn-server token add alice --label iphone`) and a name
for the device.

- **Photos:** each photo and video goes to the folder and path chosen, as it was taken: HEIC, MOV and RAW
  originals, a Live Photo's video beside its photo, none converted. By default each is named as Nextcloud's iOS
  app named them, `24-05-12 11-49-15 0003.heic`, so that a folder it filled goes on as it was; or as on the
  phone, `IMG_0003.HEIC`, optionally in a folder for each year and month. The system sends them through Photos'
  upload extension, also while the app is closed, on its own schedule; the app sends what waits while it is
  open, overnight on power, and at Upload now. A photo deleted from the phone stays on the server; what could not
  be sent is listed with the server's reason, and Retry.
- **Browse:** the server's folders as they are now, with thumbnails; a file is downloaded only when it is opened,
  into a cache the system empties as it needs room, and a video streams.
- **Files:** each folder chosen in Settings is a location in the Files app, where a file is downloaded when it
  is opened and kept only if Keep Downloaded is chosen. New files and folders can be added there, as can anything
  shared into it; renaming, moving, deleting and editing in place are not offered yet.

A photo is sent as one request, `PUT /v1/ns/{ns}/file` (docs/protocol.md "One-request uploads"), whose IDs the
phone chooses and keeps before it is sent: a kill at any step, a lost answer, or the system and the app sending
the same photo still make one file, and a name taken by other bytes gets ` (2)`. `bash scripts/release-ios.sh
--sim` builds it for the simulator on a Mac with Xcode, `--device` for the phones registered to the team, signed
by the team in `ios/Config/Local.xcconfig` (copied from Local.xcconfig.example). Photos' upload extension sends
only to the server named there, `CAIRN_UPLOAD_URL_BASE`, and does not run in the simulator.

## The Android app

android/ is the app, for Android 11 and later, on the same core (its Kotlin bindings made by uniffi), signed in
the same way (`--label android`): the same backup, browsing and Files picker, which also queues a file any app
saves through it like a photo. Each release has its APK, `cairn-<v>-android.apk`, signed by the project's key, on
[cairn.storage/download](https://cairn.storage/download/) and GitHub; [docs/android.md](docs/android.md) is its
manual: installing, signing in and each screen, with screenshots.

`bash scripts/release-android.sh` builds a signed APK in build/android, and for a release the same as
`dist/cairn-<v>-android.apk`; `--emulator` installs it on the emulator, `--debug` signs it by the machine's debug
key. It needs the Android SDK and NDK, `cargo-ndk` and `rustup target add aarch64-linux-android
x86_64-linux-android`. Android installs an update only over an app signed by the same key, so a phone with the
released APK takes only released ones, and one with an APK of your own key only yours.

## Build and test

```sh
cargo build --release -p cairn-cli -p cairn-server
bash scripts/ci.sh              # format, lints, every test, the failure matrix; the round trip as root if sudo works
bash scripts/ci.sh --quick      # the same in about a minute, less the tests that sweep every step of a sync
bash scripts/release.sh         # static binaries in dist/ and their SHA-256, after a smoke test over TLS
```

release.sh builds the client for x86_64 and aarch64 and the server for x86_64, each static (musl). The aarch64
client is cross-built by cargo-zigbuild (`cargo install cargo-zigbuild --locked`, zig on the PATH, `rustup target
add aarch64-unknown-linux-musl`), and its checks and smoke test run under qemu-aarch64 (the qemu-user package).
macOS and Windows are built as docs/desktop.md says.

The tests run under cargo-nextest (`cargo install cargo-nextest --locked`), each test a process of its own and
every long sweep split into parts that run at once; the full run takes as long as the disk takes over its fsyncs,
about 11 minutes on two NVMe drives in RAID1. `CAIRN_SEEDS=500 cargo nextest run -p cairn-harness --test random`
runs more random seeds, and `CAIRN_SEED=n` reproduces one.

## Docs

- [docs/client.md](docs/client.md): the daemon and its unit, updates, leaving things out, exit codes, metadata.
- [docs/server.md](docs/server.md): users, folders, tokens and sharing; the web interface and public links.
- [docs/desktop.md](docs/desktop.md): macOS (app bundle, launchd agent, signing, Local Network) and Windows
  (running the daemon, Defender, Explorer's badges, building cairn.exe).
- [docs/android.md](docs/android.md): the Android app's manual.
- [docs/comparison.md](docs/comparison.md): Cairn beside Nextcloud, Seafile and Syncthing, with sources.
- [CHANGELOG.md](CHANGELOG.md): each release. [PLAN.md](PLAN.md): the design, the decisions and their reasons,
  the build order.
- [docs/protocol.md](docs/protocol.md): the HTTP API. [docs/format.md](docs/format.md): what is on disk, on
  server and client.

## License

The server and storage `cairn-server` `cairn-store` and the test harness are
[AGPL-3.0-only](LICENSE-AGPL). The protocol, engine, client, tray, Explorer, mobile, release and failpoint
crates, and the iPhone and Android apps, are [Apache-2.0](LICENSE-APACHE), so any client can embed them. A
contribution is under the license of what it changes.
