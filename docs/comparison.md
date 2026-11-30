# Cairn vs Nextcloud vs Seafile vs Syncthing

How Cairn compares with the file sync it is most often weighed against: desktop filesystem sync and the services
needed to run it. Read it when choosing between them; the rest of Cairn is in [README.md](../README.md). Cairn
focuses on preserving the whole filesystem and its history. Metadata support depends on the operating system,
filesystem and privileges, and each figure's source and the version it was measured on are in its footnote.

✅ Supported · ⚠️ Partial or conditional support · ❌ Not supported

| Feature | **Cairn**[^cairn] | Nextcloud[^nextcloud] | Seafile[^seafile] | Syncthing[^syncthing] |
|---|---|---|---|---|
| Installed application size (macOS)[^macos-size] | **17.1 MB** — tray + sync daemon, Apple Silicon | **414.4 MB** — desktop client, universal Intel + Apple Silicon | Not measured | Not measured |
| Application download size (Linux x86-64)[^downloads] | **10.4 MiB** — CLI and daemon; server separate | 60.3 MiB — desktop AppImage; server separate | 13.7 MiB CLI / 184.3 MiB desktop AppImage; server separate | 13.4 MiB — archive, including web UI |
| RAM use / requirements[^performance] | Chunk-buffered file I/O; tree and chunk metadata also consume RAM; no measured baseline | Server: 128 MB minimum / 512 MB recommended per PHP process, plus other services | CE server stack: 2 GB minimum | Depends on files, peers and concurrency; buffers and Go memory target are tunable |
| Implementation languages | **Rust** — CLI, daemon and server; HTML/JavaScript web UI | C++ desktop; PHP server | C sync engine; C++ desktop; C/Go server; Python/JavaScript web UI | Go sync engine; HTML/JavaScript web UI |
| Run without a separate database server or language runtime | ✅ Native binaries with embedded SQLite | ❌ PHP and a web server; usually a separate database | ❌ Server stack includes a database, cache and web services | ✅ Native binary; no central server required |
| Preserve symlinks | ✅ Preserved as links | ❌ Skipped | ❌ Targets copied instead of preserving links | ⚠️ Preserved, except on Windows |
| Preserve full filesystem metadata | ✅ Modes, owners, xattrs, ACLs, hard links and sparse layout | ❌ No full Unix metadata round-trip | ⚠️ Executable bit on Unix; not full modes or ownership | ⚠️ Modes; owners and xattrs opt-in; hard links not preserved |
| Sync speed: avoid whole-file re-uploads[^performance] | ✅ Incremental scans; only new content-defined chunks transferred | ❌ Whole changed file uploaded again | ✅ Only new content-defined blocks transferred | ✅ Only changed fixed-size blocks transferred; downloads from peers in parallel |
| Versions share chunks | ✅ Shared chunks | ❌ Whole-file versions | ✅ Shared blocks | ❌ Whole-file archives of changes received from peers; off by default |
| Keep both sides of a conflict | ✅ Three-way merge; both versions kept, with an inbox | ⚠️ Local conflict copy; not uploaded by default | ✅ Both versions kept; one renamed as a conflict file | ✅ Both versions kept; one renamed as a conflict file |
| Guard against missing disks / mass deletion | ✅ Mount checks; sync pauses and asks | ⚠️ Confirmation before mass deletion | ⚠️ Confirmation above a deletion-count threshold | ✅ Sync stops if the folder's `.stfolder` marker is missing |

[^macos-size]: Installed bundles measured on an Apple Silicon Mac:
    Cairn 0.1.5 — `Cairn Tray.app` 9.1 MB + `Cairn.app` 8.0 MB; Nextcloud 34.0.5 — `Nextcloud.app` 414.4 MB.
    Sizes sum regular-file bytes inside each bundle, excluding symlinks, with 1 MB = 1,000,000 bytes.
    These are installed application files, not download sizes or allocated disk space; user data and
    server components are excluded. Nextcloud's executable is universal (Intel + Apple Silicon), while
    these Cairn builds are Apple Silicon only. Seafile and Syncthing were not installed for measurement.
[^downloads]: Download sizes: [Cairn 0.1.23](https://github.com/cairnstorage/cairn/releases/tag/v0.1.23),
    [Nextcloud Desktop 35.0.3](https://download.nextcloud.com/desktop/releases/Linux/),
    [Seafile Client 9.0.22](https://github.com/haiwen/seafile-client/releases/tag/v9.0.22),
    [Syncthing 2.1.7](https://github.com/syncthing/syncthing/releases/tag/v2.1.7).
    Cairn's client, `cairn-0.1.23-linux-x86_64`, is 10,869,968 bytes, the program alone and uncompressed,
    without its tray or server; 1 MiB = 1,048,576 bytes. Archives are `.tar.gz`; AppImages bundle desktop or CLI
    dependencies. These packages contain different components, and their download sizes are not installed sizes.
[^performance]: RAM entries describe implementation behavior or upstream requirements, not measured
    consumption on the same workload. Cairn has no published RAM or comparative throughput benchmark.
    Sync speed depends on file count, edit patterns, disk, network and settings; the speed row compares
    the work needed to transfer edits, not measured MB/s.
[^cairn]: Cairn: [Rust workspace](../Cargo.toml), [release packaging](../scripts/release.sh),
    [streaming chunker](../crates/engine/src/chunker.rs), [chunk uploads](../crates/engine/src/sync.rs),
    [incremental sync](../crates/engine/src/incr.rs), [SQLite storage](../crates/store/src/sqlite.rs).
[^nextcloud]: Nextcloud: [symlinks](https://docs.nextcloud.com/server/latest/user_manual/en/desktop/usage.html),
    [metadata and delta-sync roadmap](https://github.com/nextcloud/desktop/issues/9636),
    [versions](https://docs.nextcloud.com/server/latest/user_manual/en/files/version_control.html),
    [conflicts](https://docs.nextcloud.com/server/latest/user_manual/en/desktop/conflicts.html),
    [deletion confirmation](https://github.com/nextcloud/desktop/blob/master/src/gui/folder.cpp),
    [server requirements](https://docs.nextcloud.com/server/stable/admin_manual/installation/system_requirements.html),
    [desktop source](https://github.com/nextcloud/desktop), [server source](https://github.com/nextcloud/server).
[^seafile]: Seafile: [symlink handling](https://github.com/haiwen/seafile/blob/master/daemon/repo-mgr.c),
    [Unix modes](https://github.com/haiwen/seafile/blob/master/common/index/index.h),
    [blocks and version storage](https://manual.seafile.com/14.0/develop/data_model/),
    [conflicts](https://help.seafile.com/syncing_client/file_conflicts/),
    [deletion confirmation](https://help.seafile.com/faq/#meaning-file-syncing-errors),
    [server requirements](https://manual.seafile.com/14.0/setup/system_requirements/),
    [sync engine source](https://github.com/haiwen/seafile), [desktop source](https://github.com/haiwen/seafile-client),
    [server source](https://github.com/haiwen/seafile-server), [web UI source](https://github.com/haiwen/seahub).
[^syncthing]: Syncthing: [metadata and missing-folder protection](https://docs.syncthing.net/users/faq.html),
    [blocks, conflicts and temporary files](https://docs.syncthing.net/users/syncing.html),
    [versioning](https://docs.syncthing.net/users/versioning.html),
    [memory and performance tuning](https://docs.syncthing.net/users/tuning.html),
    [source](https://github.com/syncthing/syncthing).

