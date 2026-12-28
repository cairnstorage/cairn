# macOS and Windows

What the client needs on macOS and Windows beyond what [README.md](../README.md) and [client.md](client.md) say for
every platform: on macOS the daemon run from its app bundle under launchd, the signing and the Local Network
permission; on Windows Defender's scans, Explorer's badges and building cairn.exe with them. Read it before
installing, running or building the client there.

## macOS

Run the daemon from its app bundle, Cairn.app, so that System Settings shows it as Cairn with its icon, in Login
Items and in the privacy lists, rather than as a bare `cairn`. Each release has it as
`cairn-<v>-macos-universal.app.tar.gz`, and the tray as `cairn-<v>-macos-universal-tray.app.tar.gz`, to unpack into
`~/Applications`. From tray/, `bash macos/bundle.sh ../target/release/cairn "$HOME/Applications/Cairn.app"` makes
one around a binary of your own (with Xcode installed it compiles the icon by actool, without which macOS 26 and
later draw it on a gray tile at small sizes). Link `~/.local/bin/cairn` to `Contents/MacOS/cairn` inside it, and start
the daemon with a launchd user agent that names the bundle's identifier, storage.cairn: one agent per root, each
with a label of its own, as `~/Library/LaunchAgents/storage.cairn.daemon.home.plist` for a root called home
(`daemon` in it keeps a root called tray off the tray's agent, `storage.cairn.tray`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>storage.cairn.daemon.home</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/you/Applications/Cairn.app/Contents/MacOS/cairn</string>
    <string>daemon</string><string>--root</string><string>/Users/you/Sync</string>
  </array>
  <key>AssociatedBundleIdentifiers</key><array><string>storage.cairn</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/you/Library/Logs/cairn-home.log</string>
  <key>StandardErrorPath</key><string>/Users/you/Library/Logs/cairn-home.log</string>
</dict>
</plist>
```

`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/storage.cairn.daemon.home.plist` starts it. Cairn
Tray.app is made the same way, `bash macos/bundle.sh target/release/cairn-tray "$HOME/Applications/Cairn Tray.app"`,
and `cairn-tray --login on` writes its agent, `storage.cairn.tray`.

Sign both with a certificate Apple issued: `CAIRN_SIGN` for bundle.sh, one of `security find-identity -v -p
codesigning`. Login Items ties an agent to its app only for such a signature, and macOS keeps the Local Network
answer below for the same certificate and identifier from one build to the next, where an ad-hoc build is a new
program at each upgrade and asks again. A signed bundle put where an ad-hoc one was can be left under the
certificate's team name in Login Items: load the agent once from an ad-hoc copy, then from the signed bundle with
its plist written anew, and it is filed under its app.

On macOS 15 and later, a daemon that launchd starts as a user agent needs the Local Network permission to reach a
server on the same local network (one started from Terminal or SSH does not, which is why `cairn sync` there
works). macOS asks once, "Allow "Cairn" to find devices on local networks?"; until someone answers, every
connection fails with "No route to host" and nothing syncs, though nothing is lost. A server reached through a
router, not on the Mac's own network, needs no permission.

A file of data protection class A, as WhatsApp saves its images, cannot be read by any program while the Mac is
locked. If a sync needs to read one then, because it changed just before the lock, it says `waiting for this Mac
to be unlocked`, holds it as it was, nothing of it sent or deleted, and reads it once the Mac is unlocked; the
rest syncs meanwhile.

## Windows

Run the daemon under something that starts it again whenever it exits, as a scheduled task with a script that
restarts it: to restart into an update it exits with 75, since a running program there cannot replace itself.

Microsoft Defender's real-time protection scans the files the client opens, and on a tree of many small files that
can be most of a first sync's time. A process exclusion, set once from an administrator's PowerShell, spares it:

```powershell
Add-MpPreference -ExclusionProcess "$env:USERPROFILE\.local\bin\cairn.exe"   # the path of the cairn.exe you run
```

Its cost: what the client writes into the tree is scanned only when another program opens it. `Get-MpPreference`
lists the exclusions, and `Remove-MpPreference -ExclusionProcess <path>` takes one back.

Explorer can show each entry's state on its icon: a green check once synced, a blue arrow while a change here
waits or a sync moves it, a red cross on what is not synced (`cairn status` says why) and on a root whose last sync
failed, and a yellow mark on each folder above one, on a file whose metadata the filesystem refused, and on a
paused root. What you exclude has none. The
daemon decides each badge; Explorer only asks it.

```powershell
cairn explorer on       # once; Windows asks for an administrator, as Explorer lists overlay handlers per machine
cairn explorer status   # whether they are on, and where they come among Explorer's overlay handlers
cairn explorer off
```

Explorer shows them once it starts again: sign out and in, or restart Windows Explorer from Task Manager. A daemon
on a newer version points them at its own version's handler, which Explorer takes up the same way. Explorer shows
only the first 11 overlay handlers by name, which other sync programs compete for: Cairn's come before OneDrive's,
and `cairn explorer status` lists them all.

A cairn.exe that carries Explorer's handler is built after it, as scripts/release-windows.ps1 does: `cargo build
--profile explorer -p cairn-explorer`, then the build of cairn-cli with `CAIRN_EXPLORER_DLL` set to the full path
of `target\explorer\cairn_explorer.dll`, or of the signed copy a release makes of it. `cairn explorer on --dll
<that file>` takes one without rebuilding.

Windows 7 and Server 2008 R2 do not start that build. For them a release has `cairn-<version>-windows7-x86_64.exe`,
the same cairn.exe built for Rust's `x86_64-win7-windows-msvc` target with the C runtime linked in, with no tray and
no Explorer badges; installed as `cairn.exe`, it updates itself to the next such build. Building it needs nightly
Rust with its source (`rustup toolchain install nightly --component rust-src`):

```powershell
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo +nightly build -Z build-std=std,panic_abort --target x86_64-win7-windows-msvc --release --locked -p cairn-cli
```
