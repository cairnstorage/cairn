# The client day to day: the daemon, updates, leaving things out

How `cairn` keeps a root in sync once [README.md](../README.md) "Try it" has made one: the daemon and its unit, how a
release build updates itself, what a device leaves out, `cairn sync`'s exit codes and the metadata a client
applies. Read it before running the daemon or changing what a device syncs; macOS and Windows add
[desktop.md](desktop.md).

## The daemon

```sh
cairn daemon --root ~/Sync       # stays in the foreground; run one per root under your service manager
cairn status                     # what it last said, and what a sync would do now
cairn status --all               # every root of yours on this machine, and which have gone
cairn forget ~/Old               # take one that has gone off that list (--even-if-present for one still there)
cairn pause                      # no sync starts until `cairn resume`, through restarts too
```

It syncs when something changes here or on the server, and every hour regardless (`--reconcile-secs`), since
events can be lost; on Windows that hourly look at the whole tree goes by what each folder's listing says of its
files, which spares a hard disk most of its reads. A sync takes what changed alone; once a day (`--full-sync-secs`) one also decides everything the
full way and takes that answer, and says in its output if the two differed, which is a bug to report. Its output
says what it did and what it could not do, each thing once, and `cairn status` keeps what this filesystem refused
(a mode on a file another user owns, say) until it is put right. A paused or failing root keeps being retried, and
`cairn sync` beside it works as usual; `cairn log` `history` `export` and `conflicts` only ask the server, so they
answer during a sync too. `cairn status` and the tray reach the daemon on a local socket that answers only your
user (`--json` gives the same objects; [protocol.md](protocol.md)). As a systemd user unit:

```ini
[Service]
ExecStart=%h/.local/bin/cairn daemon --root %h/Sync
Restart=always

[Install]
WantedBy=default.target
```

On a big tree the kernel's limit on watches (`fs.inotify.max_user_watches`) may need raising: the daemon says so,
and until then a full sync every 5 minutes, rather than every hour, catches what changes in the folders it does
not watch.

## Updates

A release build keeps itself up to date. Each daemon asks about once an hour for the latest release, at
cairn.storage or, when that does not answer, GitHub's latest release (`cairn update` says which did), and when there
is a newer one downloads it beside the installed program, checks it, puts it in place and restarts into it between
syncs; the tray installed beside `cairn` is updated with it and restarts too. No permission is asked again: macOS
keeps them for the same bundle identifier signed by the same team, which every release has, and Windows by the
path, which does not change.

```sh
cairn update                     # what is installed, how updates are set, what the feed offered last
cairn update now                 # check and install now, whatever the setting, then wait for the daemons
cairn update check               # only say what there is
cairn update notify              # only say a new release is there, here and in the tray; `auto` (the default) or `off`
cairn update rollback            # back to the version before, which is then not installed again unless asked
```

The tray's Settings tab has the same choice and a Check for updates button, which says what it found, installed
or could not do. It installs only what the release's own key signed: every file's size and SHA-256 are in a signed
`update.json`, and on macOS the new bundle must also be signed by the team of the one it replaces, on Windows
the new program by the Authenticode publisher of the one it replaces, where that one is signed. A kill or a full
disk at any step leaves the old program or the new one in place, whole; the one before is kept beside it in
`.cairn-update`, and a version on which a daemon keeps dying before it gets through a sync is taken back by itself.
A release on a newer protocol waits until the server speaks it, so upgrade the server first: it never updates
itself. Where the program's folder is not yours to write, as for a `/usr/local/bin` owned by root, `cairn update`
says so, and `sudo cairn update now` installs it; the daemons restart into it.

A build of your own names no feed and is never updated by anyone's releases. To update it from releases of your
own, build with `CAIRN_UPDATE_FEED` (the URL of your `update.json`, or several comma-separated, asked in order) and
`CAIRN_UPDATE_KEYS` (your public keys), or name them as `feed` and `keys` in `update-settings.json` beside the
registry of roots. `cairn-release` (crates/release) makes the key and signs the file, and protocol.md "Updates"
has its format.

## Leaving things out

Nothing is left out unless you say so. Rules go in `.cairn/ignore` in `.gitignore` syntax, for this device only:

```gitignore
*.log
/build/
node_modules/
```

To keep a server folder off this device, including one that does not exist here yet:

```sh
cairn exclude photos                  # stays excluded if it is renamed; the copy here stays too
cairn exclude photos --remove-local   # removes the copy here, except what differs from the server
cairn include photos                  # brings it back
cairn include photos --merge          # the same, with a copy left here merging in
```

Either way, what this device does not sync stays untouched on the server and on other devices, and deleting your
copy deletes nothing else. A copy merging in counts as new: what changed keeps both versions, and an old copy can
bring back what was deleted since, which is why that has to be asked for. Moving something into a left-out path
here is a delete for everyone, as in git; a rule is about paths, so your own `mv` out of it uploads. If a sync
moves the folder instead, because another device renamed it, what the rule covered stays out and is listed.
`cairn status` lists what is left out.

`cairn sync` exits 0 when both sides agree (anything excluded is listed), 2 when it paused and is waiting for you,
3 when another run is needed, and 1 on an error. In every case nothing is lost.

By default a client applies modes, and on Linux `user.*` xattrs and POSIX ACLs, on macOS every xattr but the five
that describe the machine rather than the file, on Windows none. Owners (`--owners`), setuid and setgid
(`--setid`) and capabilities (`--capabilities`) need an explicit choice at `cairn init`; whatever a client does not
apply stays stored for those that do. `cairn export --exact` applies all of it, given privileges.
