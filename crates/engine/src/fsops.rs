//! Filesystem access that cannot be redirected through a symlink (invariant 6).
//!
//! Every directory is reached one component at a time from an open root with `O_NOFOLLOW`, and every
//! operation then names a single entry inside that directory's descriptor. No full path is ever
//! handed to the kernel, so swapping a directory for a symlink mid-run cannot move an operation
//! outside the tree.

use cairn_protocol::{Name, Timestamp};
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
use rustix::fd::AsRawFd;
pub use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
pub use rustix::fs::FileType;
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags, Timespec, Timestamps};
#[cfg(any(target_os = "linux", target_os = "android"))]
use rustix::fs::{Statx, StatxFlags, CWD};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

fn os(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

/// Whether this platform makes symlinks. Every Unix does.
pub const HOLDS_SYMLINKS: bool = true;

/// The mode a scan here reads of a file or folder stored with `mode`. Unix holds every bit.
pub fn mode_as_read(_dir: bool, mode: u32) -> u32 {
    mode
}

/// Why a name refused for its bytes cannot be held.
pub const BAD_NAME: &str = "this filesystem refuses this name's bytes";

/// What this platform has against a name, beyond what its filesystem says. Nothing on Unix.
pub fn name_problem(_: &[u8]) -> Option<&'static str> {
    None
}

/// What a scan says of an entry whose type it does not know.
pub const UNKNOWN_TYPE: &str = "unknown file type";

/// A name's bytes as one path component, for the calls that take paths.
pub fn push_name(path: &mut PathBuf, name: &[u8]) {
    path.push(OsStr::from_bytes(name));
}

pub fn name_path(name: &[u8]) -> PathBuf {
    os(name).to_path_buf()
}

/// A path component's bytes as a name holds them.
pub fn os_name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    Some(name.as_bytes().to_vec())
}

/// `stat` of an open descriptor.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn fstat(fd: BorrowedFd<'_>) -> io::Result<Stat> {
    Ok(from_statx(fs::statx(
        fd,
        "",
        AtFlags::EMPTY_PATH,
        STATX_WANT,
    )?))
}

#[cfg(target_vendor = "apple")]
pub fn fstat(fd: BorrowedFd<'_>) -> io::Result<Stat> {
    Ok(from_stat(fs::fstat(fd)?))
}

/// Set a file's size. Growing it leaves a hole, which is how a file written from a manifest gets its
/// holes; `sparse` is for the platforms that have to be told first.
pub fn set_len(fd: BorrowedFd<'_>, size: u64, _sparse: bool) -> io::Result<()> {
    Ok(fs::ftruncate(fd, size)?)
}

/// One positional read, going on through interrupts.
pub fn read_at(fd: BorrowedFd<'_>, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match rustix::io::pread(fd, &mut *buf, offset) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// The data runs of a file, as (offset, length), from `SEEK_DATA`/`SEEK_HOLE`.
pub fn data_runs(fd: BorrowedFd<'_>, size: u64) -> io::Result<Vec<(u64, u64)>> {
    use rustix::fs::{seek, SeekFrom};
    let mut runs = Vec::new();
    let mut at = 0;
    while at < size {
        let start = match seek(fd, SeekFrom::Data(at)) {
            Ok(o) => o,
            // No data at or after `at`: the rest is a hole.
            Err(Errno::NXIO) => break,
            // Not supported here: treat all of it as data.
            Err(Errno::INVAL | Errno::OPNOTSUPP) => return Ok(vec![(0, size)]),
            Err(e) => return Err(e.into()),
        };
        if start >= size {
            break;
        }
        let end = match seek(fd, SeekFrom::Hole(start)) {
            Ok(o) => o.min(size),
            Err(Errno::NXIO) => size,
            Err(e) => return Err(e.into()),
        };
        runs.push((start, end - start));
        at = end;
    }
    Ok(runs)
}

fn is_errno(e: &io::Error, errno: Errno) -> bool {
    e.raw_os_error() == Some(errno.raw_os_error())
}

/// A directory that still holds something.
pub fn is_not_empty(e: &io::Error) -> bool {
    is_errno(e, Errno::NOTEMPTY)
}

/// A full disk or quota.
pub fn is_disk_full(e: &io::Error) -> bool {
    is_errno(e, Errno::NOSPC) || is_errno(e, Errno::DQUOT)
}

/// A full disk or quota met by an entry in `dir`, as opposed to a field this filesystem cannot hold at
/// all: ext4 refuses an xattr too large for its block with ENOSPC, room or not. Out of room is no block or
/// no inode left for this user.
pub fn is_out_of_room(dir: &Dir, e: &io::Error) -> bool {
    if is_errno(e, Errno::DQUOT) {
        return true;
    }
    if !is_errno(e, Errno::NOSPC) {
        return false;
    }
    match rustix::fs::fstatvfs(dir.fd()) {
        Ok(st) => st.f_bavail == 0 || (st.f_files > 0 && st.f_favail == 0),
        Err(_) => true,
    }
}

/// A name whose bytes this filesystem refuses.
pub fn is_bad_name(e: &io::Error) -> bool {
    is_errno(e, Errno::ILSEQ)
}

pub fn is_name_too_long(e: &io::Error) -> bool {
    is_errno(e, Errno::NAMETOOLONG)
}

/// What `readlink` says of something that is not a symlink.
pub fn is_invalid(e: &io::Error) -> bool {
    is_errno(e, Errno::INVAL)
}

/// A file another program holds so that it cannot be read now. Unix has no such thing.
pub fn is_busy(_: &io::Error) -> bool {
    false
}

/// The error a name refused for its bytes gives, for tests.
pub fn bad_name_error() -> io::Error {
    Errno::ILSEQ.into()
}

pub fn exists_error() -> io::Error {
    Errno::EXIST.into()
}

/// Whether this process passes every permission check.
/// A birth time, where it tells a reused inode number from the file that had it: on Unix always.
pub fn birth_mark(btime: Option<Timestamp>) -> Option<Timestamp> {
    btime
}

pub fn is_superuser() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn hostname() -> String {
    let name = rustix::system::uname();
    let name = name.nodename().to_string_lossy().into_owned();
    if name.is_empty() {
        "unknown".into()
    } else {
        name
    }
}

/// An exclusive lock on an open file, for as long as it stays open: `Ok(false)` if another process
/// holds it.
pub fn try_lock(file: &std::fs::File) -> io::Result<bool> {
    match fs::flock(file, fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(Errno::WOULDBLOCK) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Files only this user can read.
pub fn private_file(opts: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600)
}

pub fn make_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Make a directory's entries durable, by its path.
pub fn sync_dir_path(path: &Path) -> io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

/// An open directory, reached without following any symlink.
#[derive(Debug)]
pub struct Dir(pub OwnedFd);

/// What `stat` says about an entry, all of it from one call.
#[derive(Clone, Debug)]
pub struct Stat {
    pub file_type: fs::FileType,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub size: u64,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub btime: Option<Timestamp>,
    /// Which mount it is on. macOS has no bind mounts, so there the device number says it.
    pub mnt_id: u64,
}

/// The number a `Stat` gives the volume the system numbers `raw`: its own, or the one the root's rows
/// were recorded with when the system has numbered it otherwise since (renumber.rs). A test moves every
/// number by `fsops.renumber_by`, as a restart that mounts another volume first does.
fn device(raw: u64) -> u64 {
    static BY: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let by = *BY.get_or_init(|| cairn_failpoint::tuned("fsops.renumber_by", 0));
    crate::renumber::as_recorded(raw.wrapping_add(by))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn stamp(t: rustix::fs::StatxTimestamp) -> Timestamp {
    Timestamp {
        sec: t.tv_sec,
        nsec: t.tv_nsec,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn from_statx(s: Statx) -> Stat {
    Stat {
        file_type: fs::FileType::from_raw_mode(u32::from(s.stx_mode)),
        mode: u32::from(s.stx_mode) & 0o7777,
        uid: s.stx_uid,
        gid: s.stx_gid,
        dev: device((u64::from(s.stx_dev_major) << 32) | u64::from(s.stx_dev_minor)),
        ino: s.stx_ino,
        nlink: u64::from(s.stx_nlink),
        size: s.stx_size,
        mtime: stamp(s.stx_mtime),
        ctime: stamp(s.stx_ctime),
        btime: (s.stx_mask & StatxFlags::BTIME.bits() != 0).then(|| stamp(s.stx_btime)),
        mnt_id: s.stx_mnt_id,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const STATX_WANT: StatxFlags = StatxFlags::BASIC_STATS
    .union(StatxFlags::BTIME)
    .union(StatxFlags::MNT_ID);

#[cfg(target_vendor = "apple")]
fn from_stat(s: fs::Stat) -> Stat {
    let at = |sec: i64, nsec: i64| Timestamp {
        sec,
        nsec: nsec as u32,
    };
    Stat {
        file_type: fs::FileType::from_raw_mode(s.st_mode as _),
        mode: u32::from(s.st_mode) & 0o7777,
        uid: s.st_uid,
        gid: s.st_gid,
        dev: device(s.st_dev as u64),
        ino: s.st_ino,
        nlink: u64::from(s.st_nlink),
        size: s.st_size as u64,
        mtime: at(s.st_mtime, s.st_mtime_nsec),
        ctime: at(s.st_ctime, s.st_ctime_nsec),
        btime: Some(at(s.st_birthtime, s.st_birthtime_nsec)),
        mnt_id: s.st_dev as u64,
    }
}

/// `true` when this error says an xattr is not there.
pub fn is_no_xattr(e: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let absent = Errno::NODATA;
    #[cfg(target_vendor = "apple")]
    let absent = Errno::NOATTR;
    e.raw_os_error() == Some(absent.raw_os_error())
}

/// What survives a power cut. On macOS a plain `fsync` stops at the drive's cache, and only
/// `F_FULLFSYNC` goes past it; the filesystems that refuse it get what they do offer.
pub fn sync_fd(fd: BorrowedFd<'_>) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    if fs::fcntl_fullfsync(fd).is_ok() {
        return Ok(());
    }
    Ok(fs::fsync(fd)?)
}

pub fn is_not_found(e: &io::Error) -> bool {
    e.raw_os_error() == Some(Errno::NOENT.raw_os_error())
}

pub fn is_permission(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(c) if c == Errno::ACCESS.raw_os_error() || c == Errno::PERM.raw_os_error())
}

pub fn is_exists(e: &io::Error) -> bool {
    e.raw_os_error() == Some(Errno::EXIST.raw_os_error())
}

/// Whether another program has this file open for writing: the kernel grants a read lease only when
/// none has. `None` where that cannot be asked: a file of another user's, a filesystem whose leases
/// mean something else (NFS refuses one for every file it holds no delegation for), or not Linux.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn open_for_writing(fd: BorrowedFd<'_>) -> Option<bool> {
    use std::ffi::c_int;
    extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    }
    // A test's filesystem without leases, as NFS, SMB and FUSE are.
    if cairn_failpoint::unsupported("fs.lease") {
        return None;
    }
    const F_SETSIG: c_int = 10;
    const F_SETLEASE: c_int = 1024;
    const F_RDLCK: c_int = 0;
    const F_UNLCK: c_int = 2;
    // What a writer opening the file in the instant the lease is held sends instead of SIGIO, which
    // would end the process: ignored unless handled, and nothing here handles it.
    const SIGURG: c_int = 23;
    // Local filesystems that use the kernel's own leases: ext2 to 4, XFS, Btrfs, tmpfs, F2FS,
    // bcachefs, ZFS.
    const GENERIC_LEASES: [i64; 7] = [
        0xEF53,
        0x5846_5342,
        0x9123_683E,
        0x0102_1994,
        0xF2F5_2010,
        0xCA45_1A4E,
        0x2FC1_2FC1,
    ];
    // The width of `f_type` differs between architectures.
    #[allow(clippy::unnecessary_cast)]
    let kind = fs::fstatfs(fd).ok()?.f_type as i64;
    if !GENERIC_LEASES.contains(&kind) {
        return None;
    }
    let raw = fd.as_raw_fd();
    // SAFETY: the descriptor is open for these calls, and each takes an integer argument.
    unsafe {
        if fcntl(raw, F_SETSIG, SIGURG) == -1 {
            return None;
        }
        if fcntl(raw, F_SETLEASE, F_RDLCK) == -1 {
            let busy =
                io::Error::last_os_error().raw_os_error() == Some(Errno::AGAIN.raw_os_error());
            return busy.then_some(true);
        }
        fcntl(raw, F_SETLEASE, F_UNLCK);
    }
    Some(false)
}

#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn open_for_writing(_: BorrowedFd<'_>) -> Option<bool> {
    None
}

/// The file a writer's `fd` holds, opened again to be watched before the writer closes, where that is
/// cheaper than opening it again by its name after (Windows). Not here: the watch takes the file opened
/// by its name once the writer has closed, so that the writer's own close is not seen.
pub fn reopen_to_watch(_: BorrowedFd<'_>) -> Option<OwnedFd> {
    None
}

/// Whether a process this one can see has this file open for writing, by every process's open files:
/// where the kernel has no cheaper answer, macOS and a Linux filesystem without leases, for a file just
/// emptied, which is what a program saving it leaves while it writes. Costly, a look at each open file
/// of each process, so asked of nothing else. `Some(true)`, or `None` when none is seen, which proves
/// nothing: another user's processes, and on a shared filesystem another machine's, are out of sight.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn seen_writing(fd: BorrowedFd<'_>) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let st = fs::fstat(fd).ok()?;
    // A path to tell the few descriptors worth a `stat` from the rest, which on a network filesystem
    // could each cost a round trip.
    let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
    for process in std::fs::read_dir("/proc").ok()?.flatten() {
        let pid = process.file_name();
        if !pid.as_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(open) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for one in open.flatten() {
            if std::fs::read_link(one.path()).ok().as_ref() != Some(&path) {
                continue;
            }
            let same = std::fs::metadata(one.path())
                .is_ok_and(|m| (m.dev(), m.ino()) == (st.st_dev, st.st_ino));
            let info = process.path().join("fdinfo").join(one.file_name());
            // `flags:` in octal; its access mode is the low two bits, 1 to write and 2 to read and write.
            let writes = std::fs::read_to_string(info).ok().is_some_and(|text| {
                text.lines()
                    .find_map(|l| l.strip_prefix("flags:"))
                    .and_then(|f| u32::from_str_radix(f.trim(), 8).ok())
                    .is_some_and(|flags| flags & 3 != 0)
            });
            if same && writes {
                return Some(true);
            }
        }
    }
    None
}

/// As on Linux, by libproc, as `lsof` asks: each process's descriptors, and of each one on a file
/// what it is and how it was opened.
#[cfg(target_os = "macos")]
pub fn seen_writing(fd: BorrowedFd<'_>) -> Option<bool> {
    use std::ffi::{c_int, c_void};
    extern "C" {
        fn proc_listallpids(buffer: *mut c_void, size: c_int) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            size: c_int,
        ) -> c_int;
        fn proc_pidfdinfo(
            pid: c_int,
            fd: c_int,
            flavor: c_int,
            buffer: *mut c_void,
            size: c_int,
        ) -> c_int;
    }
    const PROC_PIDLISTFDS: c_int = 1;
    const PROX_FDTYPE_VNODE: u32 = 1;
    const PROC_PIDFDVNODEINFO: c_int = 1;
    const FWRITE: u32 = 2;
    /// `struct proc_fdinfo`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Descriptor {
        fd: i32,
        kind: u32,
    }
    /// `struct vnode_fdinfo`, 176 bytes: `pfi.fi_openflags` at 0, `pvi.vi_stat.vst_dev` at 24 and
    /// `vst_ino` at 32 (sys/proc_info.h).
    #[repr(C, align(8))]
    struct VnodeInfo([u8; 176]);
    let st = fs::fstat(fd).ok()?;
    let (dev, ino) = (st.st_dev as u32, st.st_ino);
    // SAFETY: each call writes at most the size it is given into a buffer of that size, and says how
    // much it wrote; nothing past that is read.
    unsafe {
        let n = proc_listallpids(std::ptr::null_mut(), 0);
        if n <= 0 {
            return None;
        }
        // Room for processes started since.
        let mut pids: Vec<c_int> = vec![0; n as usize + 64];
        let size = (pids.len() * std::mem::size_of::<c_int>()) as c_int;
        let n = proc_listallpids(pids.as_mut_ptr().cast(), size);
        if n <= 0 {
            return None;
        }
        pids.truncate(n as usize);
        let unit = std::mem::size_of::<Descriptor>();
        let mut fds: Vec<Descriptor> = Vec::new();
        let mut info = VnodeInfo([0; 176]);
        for pid in pids {
            let need = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if need <= 0 {
                // Another user's, or gone.
                continue;
            }
            fds.clear();
            fds.resize(need as usize / unit + 16, Descriptor::default());
            let got = proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * unit) as c_int,
            );
            if got <= 0 {
                continue;
            }
            for d in &fds[..got as usize / unit] {
                if d.kind != PROX_FDTYPE_VNODE {
                    continue;
                }
                let size = std::mem::size_of::<VnodeInfo>() as c_int;
                let wrote = proc_pidfdinfo(
                    pid,
                    d.fd,
                    PROC_PIDFDVNODEINFO,
                    (&mut info as *mut VnodeInfo).cast(),
                    size,
                );
                if wrote != size {
                    continue;
                }
                let b = &info.0;
                let flags = u32::from_ne_bytes(b[0..4].try_into().ok()?);
                let at_dev = u32::from_ne_bytes(b[24..28].try_into().ok()?);
                let at_ino = u64::from_ne_bytes(b[32..40].try_into().ok()?);
                if (at_dev, at_ino) == (dev, ino) && flags & FWRITE != 0 {
                    return Some(true);
                }
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
pub fn seen_writing(_: BorrowedFd<'_>) -> Option<bool> {
    None
}

/// Writes to files this process has just written, seen through inotify: a record can vouch for a file
/// nothing was done to without making anyone wait, as a watch holds nothing back. Only on filesystems
/// whose every write goes through this kernel, which a watch then sees.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct WriteWatch {
    fd: OwnedFd,
    /// Watches that saw a write, a change of metadata or a writer's close since they were added.
    touched: std::collections::HashSet<i32>,
    /// Events were lost: nothing can be vouched for.
    overflowed: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl WriteWatch {
    pub fn new() -> Option<Self> {
        use rustix::fs::inotify::{self, CreateFlags};
        Some(Self {
            fd: inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).ok()?,
            touched: Default::default(),
            overflowed: false,
        })
    }

    /// Watch the file behind `fd`, which this process opened refusing symlinks. `None` on a filesystem
    /// another kernel may write through, or past the limit on watches.
    pub fn watch(&mut self, fd: BorrowedFd<'_>) -> Option<i32> {
        use rustix::fs::inotify::WatchFlags;
        self.add(
            fd,
            WatchFlags::MODIFY | WatchFlags::ATTRIB | WatchFlags::CLOSE_WRITE,
        )
    }

    /// Watch the file behind `fd` for what could write to it, before this process changes its metadata:
    /// a write, an open, which any new writer makes, and a writer's close. A change of its metadata is
    /// this process's own until `and_metadata`.
    pub fn watch_writes(&mut self, fd: BorrowedFd<'_>) -> Option<i32> {
        use rustix::fs::inotify::WatchFlags;
        self.add(
            fd,
            WatchFlags::MODIFY | WatchFlags::OPEN | WatchFlags::CLOSE_WRITE,
        )
    }

    /// Once this process has changed the metadata of the file of `wd` (behind `fd`): any change of it
    /// from here on is someone else's, and counts. False if that could not be watched.
    pub fn and_metadata(&mut self, fd: BorrowedFd<'_>, wd: i32) -> bool {
        use rustix::fs::inotify::WatchFlags;
        // The same inode's watch, its mask replaced: the same descriptor, or something went wrong.
        let mask =
            WatchFlags::MODIFY | WatchFlags::OPEN | WatchFlags::CLOSE_WRITE | WatchFlags::ATTRIB;
        self.add(fd, mask) == Some(wd)
    }

    fn add(&mut self, fd: BorrowedFd<'_>, mask: rustix::fs::inotify::WatchFlags) -> Option<i32> {
        use rustix::fs::inotify;
        // Local filesystems: ext2 to 4, XFS, Btrfs, tmpfs, F2FS, bcachefs, ZFS.
        const LOCAL: [i64; 7] = [
            0xEF53,
            0x5846_5342,
            0x9123_683E,
            0x0102_1994,
            0xF2F5_2010,
            0xCA45_1A4E,
            0x2FC1_2FC1,
        ];
        #[allow(clippy::unnecessary_cast)]
        if !fs::fstatfs(fd).is_ok_and(|s| LOCAL.contains(&(s.f_type as i64))) {
            return None;
        }
        let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
        inotify::add_watch(&self.fd, path.as_str(), mask).ok()
    }

    /// Once this run's own last change of the file of `wd` is made, where a watch can end there and
    /// say at once what the file's record may vouch for (Windows). Not here: inotify watches until a
    /// later write would move the timestamps, and the watch goes on.
    pub fn finish(&mut self, _: BorrowedFd<'_>, _: i32) -> Option<Option<Stat>> {
        None
    }

    /// Whether nothing was written to the file of `wd`, its metadata changed, it was opened, or a
    /// writer of it closed, since it was watched for that.
    pub fn untouched(&mut self, wd: i32) -> bool {
        self.read();
        !self.overflowed && !self.touched.contains(&wd)
    }

    pub fn forget(&mut self, wd: i32) {
        self.read();
        let _ = rustix::fs::inotify::remove_watch(&self.fd, wd);
        self.touched.remove(&wd);
    }

    fn read(&mut self) {
        use rustix::fs::inotify::{ReadFlags, Reader};
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = Reader::new(&self.fd, &mut buf);
        loop {
            match reader.next() {
                Ok(event) => {
                    let flags = event.events();
                    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                        self.overflowed = true;
                    } else if flags.intersects(
                        ReadFlags::MODIFY
                            | ReadFlags::ATTRIB
                            | ReadFlags::CLOSE_WRITE
                            | ReadFlags::OPEN,
                    ) {
                        self.touched.insert(event.wd());
                    }
                }
                Err(Errno::AGAIN) => return,
                Err(Errno::INTR) => {}
                // What could not be read may have been a write.
                Err(_) => {
                    self.overflowed = true;
                    return;
                }
            }
        }
    }
}

/// Writes to files this process has just written, seen through kqueue: a vnode filter on a descriptor of
/// each, which the watch holds open until it forgets the file, as the filter lasts as long as its
/// descriptor. What a probe of each found on APFS (macOS 27): a write from any descriptor or process is a
/// `NOTE_WRITE`, a file grown a `NOTE_EXTEND`, and its mode, owner, times or xattrs set, a truncation, an
/// overwriting open or any mapping of it made a `NOTE_ATTRIB`. A hole punched (`F_PUNCHHOLE`) is none,
/// but moves the mtime, which the watch's end compares. A write through a mapping moves no time and is
/// no event until it is flushed by `msync`, a `NOTE_WRITE`, and the mapping let go of moves the change
/// time alone: a mapping made after the watch began is seen as made, and one made before needs a
/// program to have mapped this run's temporary by its name in the moment after it was written. Times
/// are taken from a clock finer than a microsecond.
///
/// A file whose metadata alone a sync sets is not watched here, and is read again: nothing tells of a
/// program that has it mapped to write from before (macOS refuses `F_SETLEASE` to a process without an
/// entitlement, and no event says a file was opened), and such a program letting go of its mapping
/// between the sync's check of the file and its own change would move the change time alone, which
/// that change then overwrites, so that an edit made through the mapping would never show. APFS and
/// HFS+ on a local disk: elsewhere every placed file is read again by the next scan.
#[cfg(target_os = "macos")]
pub struct WriteWatch {
    kq: OwnedFd,
    /// Each file watched, by the number of the watch's own descriptor of it.
    held: std::collections::HashMap<i32, OwnedFd>,
    /// Watches that saw something since they were added.
    touched: std::collections::HashSet<i32>,
    /// The queue could not be read: nothing can be vouched for.
    overflowed: bool,
    /// How many files it may watch at once, each a descriptor.
    room: usize,
}

#[cfg(target_os = "macos")]
impl WriteWatch {
    pub fn new() -> Option<Self> {
        Some(Self {
            kq: rustix::event::kqueue::kqueue().ok()?,
            held: Default::default(),
            touched: Default::default(),
            overflowed: false,
            room: watch_room(),
        })
    }

    /// Watch the file behind `fd`, which this process opened refusing symlinks, for a write, a new size
    /// or any change of its metadata. `None` on a filesystem another kernel may write through, or with
    /// no descriptor to spare.
    pub fn watch(&mut self, fd: BorrowedFd<'_>) -> Option<i32> {
        use rustix::event::kqueue::{kevent, Event, EventFilter, EventFlags, VnodeEvents};
        if self.held.len() >= self.room || !watchable(fd) {
            return None;
        }
        let own = rustix::io::fcntl_dupfd_cloexec(fd, 0).ok()?;
        let wd = own.as_raw_fd();
        let change = Event::new(
            EventFilter::Vnode {
                vnode: wd,
                flags: VnodeEvents::WRITE | VnodeEvents::EXTEND | VnodeEvents::ATTRIBUTES,
            },
            EventFlags::ADD | EventFlags::CLEAR,
            std::ptr::null_mut(),
        );
        let mut none: [std::mem::MaybeUninit<Event>; 0] = [];
        // SAFETY: `own` is open, and stays so in `held` for as long as its filter is there.
        let added = unsafe {
            kevent(
                &self.kq,
                &[change],
                &mut none[..],
                Some(std::time::Duration::ZERO),
            )
        };
        added.ok()?;
        // A number this watch held before and let go of: nothing of that file is still to be read.
        self.touched.remove(&wd);
        self.held.insert(wd, own);
        Some(wd)
    }

    /// Not here: a file whose metadata alone a sync sets is read again (above).
    pub fn watch_writes(&mut self, _: BorrowedFd<'_>) -> Option<i32> {
        None
    }

    pub fn and_metadata(&mut self, _: BorrowedFd<'_>, _: i32) -> bool {
        false
    }

    /// Once this run's own last change of the file of `wd` is made, where a watch can end there and say
    /// at once what the file's record may vouch for (Windows). Not here: the watch goes on until a later
    /// write would move the timestamps.
    pub fn finish(&mut self, _: BorrowedFd<'_>, _: i32) -> Option<Option<Stat>> {
        None
    }

    /// Whether nothing was written to the file of `wd`, its size or its metadata changed, or a mapping
    /// of it made, since it was watched.
    pub fn untouched(&mut self, wd: i32) -> bool {
        self.read();
        !self.overflowed && self.held.contains_key(&wd) && !self.touched.contains(&wd)
    }

    pub fn forget(&mut self, wd: i32) {
        self.read();
        // Its filter goes with its descriptor.
        self.held.remove(&wd);
        self.touched.remove(&wd);
    }

    fn read(&mut self) {
        use rustix::buffer::spare_capacity;
        use rustix::event::kqueue::{kevent, Event, EventFilter};
        let mut events: Vec<Event> = Vec::with_capacity(64);
        loop {
            events.clear();
            // Into the spare capacity: a `&mut Vec` is taken at its length, none once cleared, and
            // kevent would return no event ever.
            // SAFETY: every filter's descriptor is held open in `held`.
            let got = unsafe {
                kevent(
                    &self.kq,
                    &[],
                    spare_capacity(&mut events),
                    Some(std::time::Duration::ZERO),
                )
            };
            match got {
                Ok(0) => return,
                Ok(_) => {
                    for e in &events {
                        if let EventFilter::Vnode { vnode, flags } = e.filter() {
                            if !flags.is_empty() {
                                self.touched.insert(vnode);
                            }
                        }
                    }
                }
                Err(Errno::INTR) => {}
                // What could not be read may have been a write.
                Err(_) => {
                    self.overflowed = true;
                    return;
                }
            }
        }
    }
}

/// Whether a kqueue watch sees every write to the file behind `fd`: on APFS and HFS+ on a local disk,
/// whose every write goes through this kernel. Not a network filesystem, nor FUSE, whose writes can come
/// from elsewhere.
#[cfg(target_os = "macos")]
fn watchable(fd: BorrowedFd<'_>) -> bool {
    const MNT_LOCAL: u32 = 0x0000_1000;
    let Ok(s) = fs::fstatfs(fd) else {
        return false;
    };
    let name: Vec<u8> = s
        .f_fstypename
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    s.f_flags & MNT_LOCAL != 0 && matches!(&name[..], b"apfs" | b"hfs")
}

/// How many files the watch may hold a descriptor of at once: the applier watches some 64 placed files
/// at a time. macOS starts a process with a soft limit of 256 open files, which a sync's own folders,
/// files and batches need, so the limit is raised once to what the system allows a process (`OPEN_MAX`,
/// 10,240, or the hard limit below it); where it stays under 1,024, none, and every placed file is read
/// again.
#[cfg(target_os = "macos")]
fn watch_room() -> usize {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    static ROOM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *ROOM.get_or_init(|| {
        const OPEN_MAX: u64 = 10_240;
        let limit = getrlimit(Resource::Nofile);
        let most = limit.maximum.map_or(OPEN_MAX, |m| m.min(OPEN_MAX));
        if limit.current.is_some_and(|c| c < most) {
            let _ = setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(most),
                    maximum: limit.maximum,
                },
            );
        }
        match getrlimit(Resource::Nofile).current {
            Some(n) if n < 1_024 => 0,
            _ => 256,
        }
    })
}

/// No watch to be had here: every placed file is read again by the next scan.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
pub struct WriteWatch;

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
impl WriteWatch {
    pub fn new() -> Option<Self> {
        None
    }

    pub fn watch(&mut self, _: BorrowedFd<'_>) -> Option<i32> {
        None
    }

    pub fn watch_writes(&mut self, _: BorrowedFd<'_>) -> Option<i32> {
        None
    }

    pub fn and_metadata(&mut self, _: BorrowedFd<'_>, _: i32) -> bool {
        false
    }

    pub fn finish(&mut self, _: BorrowedFd<'_>, _: i32) -> Option<Option<Stat>> {
        None
    }

    pub fn untouched(&mut self, _: i32) -> bool {
        false
    }

    pub fn forget(&mut self, _: i32) {}
}

/// The bytes free to this user on the filesystem holding `dir`.
pub fn free_space(dir: &Dir) -> io::Result<Option<u64>> {
    let s = fs::fstatvfs(&dir.0)?;
    Ok(Some(s.f_bavail.saturating_mul(s.f_frsize)))
}

/// `F_PUNCHHOLE`, which rustix does not have. Both must be multiples of the filesystem's block.
#[cfg(target_vendor = "apple")]
pub fn punch_hole(fd: BorrowedFd<'_>, offset: u64, len: u64) -> io::Result<()> {
    use rustix::fd::AsRawFd;
    #[repr(C)]
    struct PunchHole {
        flags: u32,
        reserved: u32,
        offset: i64,
        length: i64,
    }
    extern "C" {
        fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
    }
    const F_PUNCHHOLE: std::ffi::c_int = 99;
    let arg = PunchHole {
        flags: 0,
        reserved: 0,
        offset: offset as i64,
        length: len as i64,
    };
    // SAFETY: the descriptor is open for the call, and the argument is the struct this command reads.
    if unsafe { fcntl(fd.as_raw_fd(), F_PUNCHHOLE, &arg as *const PunchHole) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Dir {
    /// Open a root by its path. The last component must be a real directory; symlinks above it are
    /// the user's own choice of where the root lives.
    pub fn open_root(path: &Path) -> io::Result<Dir> {
        let fd = fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Dir(fd))
    }

    pub fn dup(&self) -> io::Result<Dir> {
        // Closed on exec, as every descriptor this opens: the daemon restarts into an update in place.
        Ok(Dir(rustix::io::fcntl_dupfd_cloexec(&self.0, 0)?))
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// A child directory. Fails on a symlink, whatever it points at.
    pub fn open_dir(&self, name: &[u8]) -> io::Result<Dir> {
        let fd = fs::openat(
            &self.0,
            os(name),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Dir(fd))
    }

    /// A chain of child directories.
    pub fn open_path<'a>(&self, path: impl IntoIterator<Item = &'a Name>) -> io::Result<Dir> {
        let mut at = self.dup()?;
        for name in path {
            at = at.open_dir(name.as_bytes())?;
        }
        Ok(at)
    }

    /// The directory at this path below, as `open_path(path)?.stat_self()` finds it, through no
    /// symlink on the way: on Linux in one `openat2`, refusing any symlink and anything above this
    /// directory, and on macOS in one `fstatat` refusing any symlink in the path (no name is `..`, so
    /// nothing above), where the walk from here costs an open and a close a level. A path too long for
    /// one call is walked.
    pub fn stat_dir_at(&self, path: &[Name]) -> io::Result<Stat> {
        if path.is_empty() {
            return self.stat_self();
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        let joined = {
            let mut joined = Vec::with_capacity(path.iter().map(|n| n.as_bytes().len() + 1).sum());
            for (i, name) in path.iter().enumerate() {
                if i > 0 {
                    joined.push(b'/');
                }
                joined.extend_from_slice(name.as_bytes());
            }
            joined
        };
        #[cfg(target_vendor = "apple")]
        {
            use std::sync::atomic::{AtomicBool, Ordering};
            /// `AT_SYMLINK_NOFOLLOW_ANY` (sys/fcntl.h, macOS 11 and later): no symlink anywhere in the
            /// path, the last name included.
            const NOFOLLOW_ANY: u32 = 0x0800;
            /// The system does not know the flag: the walk from here.
            static REFUSED: AtomicBool = AtomicBool::new(false);
            if !REFUSED.load(Ordering::Relaxed) {
                match fs::statat(
                    &self.0,
                    OsStr::from_bytes(&joined),
                    AtFlags::from_bits_retain(NOFOLLOW_ANY),
                ) {
                    Ok(st) => {
                        let st = from_stat(st);
                        if st.file_type != fs::FileType::Directory {
                            return Err(Errno::NOTDIR.into());
                        }
                        return Ok(st);
                    }
                    Err(Errno::INVAL) => REFUSED.store(true, Ordering::Relaxed),
                    Err(Errno::NAMETOOLONG) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::sync::atomic::{AtomicBool, Ordering};
            /// The kernel, or a filter in front of it, does not take `openat2`: the walk from here.
            static REFUSED: AtomicBool = AtomicBool::new(false);
            if !REFUSED.load(Ordering::Relaxed) {
                match fs::openat2(
                    &self.0,
                    OsStr::from_bytes(&joined),
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                    fs::ResolveFlags::BENEATH
                        | fs::ResolveFlags::NO_SYMLINKS
                        | fs::ResolveFlags::NO_MAGICLINKS,
                ) {
                    Ok(fd) => {
                        return Ok(from_statx(fs::statx(
                            &fd,
                            "",
                            AtFlags::EMPTY_PATH,
                            STATX_WANT,
                        )?))
                    }
                    Err(Errno::NOSYS | Errno::PERM | Errno::INVAL | Errno::TOOBIG) => {
                        REFUSED.store(true, Ordering::Relaxed);
                    }
                    Err(Errno::NAMETOOLONG) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        self.open_path(path.iter())?.stat_self()
    }

    /// Create a chain of directories as needed, without following symlinks. For state directories.
    pub fn ensure_dir(&self, name: &[u8], mode: u32) -> io::Result<Dir> {
        match fs::mkdirat(&self.0, os(name), Mode::from_raw_mode(mode as _)) {
            Ok(()) => {}
            Err(Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        self.open_dir(name)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn stat_self(&self) -> io::Result<Stat> {
        Ok(from_statx(fs::statx(
            &self.0,
            "",
            AtFlags::EMPTY_PATH,
            STATX_WANT,
        )?))
    }

    #[cfg(target_vendor = "apple")]
    pub fn stat_self(&self) -> io::Result<Stat> {
        Ok(from_stat(fs::fstat(&self.0)?))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn stat(&self, name: &[u8]) -> io::Result<Stat> {
        Ok(from_statx(fs::statx(
            &self.0,
            os(name),
            AtFlags::SYMLINK_NOFOLLOW,
            STATX_WANT,
        )?))
    }

    #[cfg(target_vendor = "apple")]
    pub fn stat(&self, name: &[u8]) -> io::Result<Stat> {
        Ok(from_stat(fs::statat(
            &self.0,
            os(name),
            AtFlags::SYMLINK_NOFOLLOW,
        )?))
    }

    pub fn try_stat(&self, name: &[u8]) -> io::Result<Option<Stat>> {
        match self.stat(name) {
            Ok(s) => Ok(Some(s)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// As `list`, with what the folder itself says of each regular file: nothing here, where a folder holds
    /// names alone. On Windows it is what spares a reconcile an open of every file.
    pub fn list_stats(&self) -> io::Result<Vec<(Vec<u8>, Option<Stat>)>> {
        #[cfg(feature = "failpoints")]
        if let how @ 1.. = cairn_failpoint::tuned("scan.list_stats", 0) {
            return self.list_stats_as_ntfs(how == 2);
        }
        Ok(self.list()?.into_iter().map(|n| (n, None)).collect())
    }

    /// For the harness: a folder's listing as NTFS gives it, each regular file as it is but for how many
    /// names it has; or, `behind`, as this process first found it, whatever was done to it since.
    #[cfg(feature = "failpoints")]
    fn list_stats_as_ntfs(&self, behind: bool) -> io::Result<Vec<(Vec<u8>, Option<Stat>)>> {
        use std::sync::Mutex;
        type First = std::collections::BTreeMap<(u64, u64), Stat>;
        static FIRST: Mutex<First> = Mutex::new(First::new());
        let mut first = FIRST.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for name in self.list()? {
            let now = self.try_stat(&name)?;
            let says = now
                .filter(|st| st.file_type == FileType::RegularFile)
                .map(|st| {
                    let st = Stat { nlink: 1, ..st };
                    match behind {
                        true => first.entry((st.dev, st.ino)).or_insert(st).clone(),
                        false => st,
                    }
                });
            out.push((name, says));
        }
        Ok(out)
    }

    /// Entry names, sorted so that a scan is deterministic.
    pub fn list(&self) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut d = fs::Dir::read_from(&self.0)?;
        // The descriptor may have been listed before.
        d.rewind();
        for entry in d {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                out.push(name.to_vec());
            }
        }
        out.sort();
        Ok(out)
    }

    /// The names of entries that are, or may be, directories. Most filesystems say without a stat.
    pub fn subdirs(&self) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut d = fs::Dir::read_from(&self.0)?;
        d.rewind();
        for entry in d {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"."
                && name != b".."
                && matches!(
                    entry.file_type(),
                    fs::FileType::Directory | fs::FileType::Unknown
                )
            {
                out.push(name.to_vec());
            }
        }
        Ok(out)
    }

    /// Open a regular file for reading. `O_NONBLOCK` so that a FIFO swapped in cannot hang a scan.
    pub fn open_read(&self, name: &[u8]) -> io::Result<OwnedFd> {
        Ok(fs::openat(
            &self.0,
            os(name),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    }

    /// As `open_read`, for a file read through once, as a scan reads one to hash it or an upload one
    /// of its chunks: what it reads is let go of with `read_once_done`.
    pub fn open_read_once(&self, name: &[u8]) -> io::Result<OwnedFd> {
        let fd = self.open_read(name)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = fs::fadvise(&fd, 0, None, fs::Advice::Sequential);
        Ok(fd)
    }

    /// Create a new file, refusing anything already there.
    pub fn create_new(&self, name: &[u8], mode: u32) -> io::Result<OwnedFd> {
        Ok(fs::openat(
            &self.0,
            os(name),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode as _),
        )?)
    }

    pub fn read_link(&self, name: &[u8]) -> io::Result<Vec<u8>> {
        Ok(fs::readlinkat(&self.0, os(name), Vec::new())?.into_bytes())
    }

    pub fn symlink(&self, target: &[u8], name: &[u8]) -> io::Result<()> {
        Ok(fs::symlinkat(os(target), &self.0, os(name))?)
    }

    pub fn mkdir(&self, name: &[u8], mode: u32) -> io::Result<()> {
        Ok(fs::mkdirat(
            &self.0,
            os(name),
            Mode::from_raw_mode(mode as _),
        )?)
    }

    pub fn unlink(&self, name: &[u8]) -> io::Result<()> {
        Ok(fs::unlinkat(&self.0, os(name), AtFlags::empty())?)
    }

    /// Remove an empty directory; a directory that gained an entry stays.
    pub fn rmdir(&self, name: &[u8]) -> io::Result<()> {
        Ok(fs::unlinkat(&self.0, os(name), AtFlags::REMOVEDIR)?)
    }

    /// Atomic rename that fails rather than replace anything at the destination.
    pub fn rename_new(&self, from: &[u8], to_dir: &Dir, to: &[u8]) -> io::Result<()> {
        Ok(fs::renameat_with(
            &self.0,
            os(from),
            &to_dir.0,
            os(to),
            RenameFlags::NOREPLACE,
        )?)
    }

    /// Atomically swap two entries. `Ok(false)` where this filesystem cannot.
    pub fn exchange(&self, a: &[u8], b: &[u8]) -> io::Result<bool> {
        if cairn_failpoint::unsupported("fs.exchange") {
            return Ok(false);
        }
        match fs::renameat_with(&self.0, os(a), &self.0, os(b), RenameFlags::EXCHANGE) {
            Ok(()) => Ok(true),
            Err(Errno::INVAL | Errno::NOSYS) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic rename over whatever is at the destination.
    pub fn rename_over(&self, from: &[u8], to_dir: &Dir, to: &[u8]) -> io::Result<()> {
        Ok(fs::renameat(&self.0, os(from), &to_dir.0, os(to))?)
    }

    pub fn hard_link(&self, from: &[u8], to_dir: &Dir, to: &[u8]) -> io::Result<()> {
        Ok(fs::linkat(
            &self.0,
            os(from),
            &to_dir.0,
            os(to),
            AtFlags::empty(),
        )?)
    }

    pub fn sync(&self) -> io::Result<()> {
        sync_fd(self.fd())
    }

    /// The path that addresses one entry through this descriptor, for the calls that only take a
    /// path. The kernel resolves the descriptor's magic link to this very directory; the entry's
    /// last component is then looked up by the `l*` call without following a symlink.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn proc_entry(&self, name: &[u8]) -> io::Result<PathBuf> {
        let mut path = PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()));
        path.push(os(name));
        Ok(path)
    }

    /// macOS has no such link and no xattr call relative to a descriptor, so this asks the kernel for
    /// the directory's path as it is now. A parent swapped for a symlink in the instant after that can
    /// redirect this one call: the one place here where invariant 6 is weaker than on Linux.
    #[cfg(target_vendor = "apple")]
    fn proc_entry(&self, name: &[u8]) -> io::Result<PathBuf> {
        let dir = fs::getpath(&self.0)?;
        let mut path = PathBuf::from(OsStr::from_bytes(dir.as_bytes()));
        path.push(os(name));
        Ok(path)
    }

    pub fn list_xattrs(&self, name: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let path = self.proc_entry(name)?;
        let mut buf = vec![0u8; 4096];
        loop {
            match fs::llistxattr(&path, &mut buf[..]) {
                Ok(n) => {
                    return Ok(buf[..n]
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .map(<[u8]>::to_vec)
                        .collect());
                }
                Err(Errno::RANGE) => buf.resize(buf.len() * 4, 0),
                Err(Errno::NOTSUP) => return Ok(Vec::new()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn get_xattr(&self, name: &[u8], key: &[u8]) -> io::Result<Vec<u8>> {
        let path = self.proc_entry(name)?;
        let mut buf = vec![0u8; 4096];
        loop {
            match fs::lgetxattr(&path, os(key), &mut buf[..]) {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(Errno::RANGE) => buf.resize(buf.len() * 4, 0),
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn set_xattr(&self, name: &[u8], key: &[u8], value: &[u8]) -> io::Result<()> {
        fs::lsetxattr(
            self.proc_entry(name)?,
            os(key),
            value,
            fs::XattrFlags::empty(),
        )?;
        // For the harness: as macOS does on writing a resource fork, the file's other stream.
        if cairn_failpoint::unsupported("fs.xattr.keeps_mtime") {
            let now = Timespec {
                tv_sec: 0,
                tv_nsec: fs::UTIME_NOW,
            };
            let times = Timestamps {
                last_access: now,
                last_modification: now,
            };
            fs::utimensat(&self.0, os(name), &times, AtFlags::SYMLINK_NOFOLLOW)?;
        }
        Ok(())
    }

    pub fn remove_xattr(&self, name: &[u8], key: &[u8]) -> io::Result<()> {
        Ok(fs::lremovexattr(self.proc_entry(name)?, os(key))?)
    }

    pub fn chown(&self, name: &[u8], uid: u32, gid: u32) -> io::Result<()> {
        let (u, g) = (fs::Uid::from_raw(uid), fs::Gid::from_raw(gid));
        Ok(fs::chownat(
            &self.0,
            os(name),
            Some(u),
            Some(g),
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }

    /// `chmod` of the entry itself. A descriptor opened with `O_PATH | O_NOFOLLOW` pins the inode,
    /// and its magic link reaches that inode and nothing else. Refuses symlinks.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn chmod(&self, name: &[u8], mode: u32) -> io::Result<()> {
        let fd = fs::openat(
            &self.0,
            os(name),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let st = fs::fstat(&fd)?;
        if fs::FileType::from_raw_mode(st.st_mode) == fs::FileType::Symlink {
            return Err(Errno::LOOP.into());
        }
        Ok(fs::chmodat(
            CWD,
            format!("/proc/self/fd/{}", fd.as_raw_fd()),
            Mode::from_raw_mode(mode as _),
            AtFlags::empty(),
        )?)
    }

    /// macOS can do this directly: the flag never follows a symlink, so one swapped in at the last
    /// moment gets the mode itself and nothing else does. Refuses symlinks otherwise.
    #[cfg(target_vendor = "apple")]
    pub fn chmod(&self, name: &[u8], mode: u32) -> io::Result<()> {
        if self.stat(name)?.file_type == fs::FileType::Symlink {
            return Err(Errno::LOOP.into());
        }
        Ok(fs::chmodat(
            &self.0,
            os(name),
            Mode::from_raw_mode(mode as _),
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }

    pub fn set_mtime(&self, name: &[u8], mtime: Timestamp) -> io::Result<()> {
        // With the access time as it is, and not left out: the mtime alone reads to inotify as a write
        // (IN_MODIFY), and a run that watches a file for writes would take its own change for one.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let last_access = match fs::statx(
            &self.0,
            os(name),
            AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::ATIME,
        ) {
            Ok(s) if s.stx_mask & StatxFlags::ATIME.bits() != 0 => Timespec {
                tv_sec: s.stx_atime.tv_sec,
                tv_nsec: i64::from(s.stx_atime.tv_nsec) as _,
            },
            _ => Timespec {
                tv_sec: 0,
                tv_nsec: fs::UTIME_OMIT,
            },
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let last_access = Timespec {
            tv_sec: 0,
            tv_nsec: fs::UTIME_OMIT,
        };
        let times = Timestamps {
            last_access,
            last_modification: Timespec {
                tv_sec: mtime.sec,
                tv_nsec: i64::from(mtime.nsec) as _,
            },
        };
        Ok(fs::utimensat(
            &self.0,
            os(name),
            &times,
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }

    pub fn fstype_precision_ns(&self) -> u32 {
        // Filesystems whose timestamps are coarser than a nanosecond; others keep what they are given.
        const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
        // The width of `f_type` differs between architectures.
        #[allow(clippy::unnecessary_cast)]
        match fs::fstatfs(&self.0) {
            Ok(s) if s.f_type as i64 == MSDOS_SUPER_MAGIC => 2_000_000_000,
            _ => 1,
        }
    }
}

/// Done with these bytes of a file opened with `open_read_once`. On Linux its clean pages leave the
/// cache at once: a scan that reads a tree bigger than memory would otherwise push out what is read
/// again and again, the state above all, whose every step then waits on the disk. Pages still to be
/// written, or mapped by a program, stay.
pub fn read_once_done(fd: BorrowedFd<'_>, offset: u64, len: u64) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(len) = std::num::NonZeroU64::new(len) {
        let _ = fs::fadvise(fd, offset, Some(len), fs::Advice::DontNeed);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (fd, offset, len);
}

/// Keep going on interrupts; a short positional read is otherwise a real end of data.
pub fn read_exact_at(fd: BorrowedFd<'_>, buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match read_at(fd, &mut buf[filled..], offset)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => {
                filled += n;
                offset += n as u64;
            }
        }
    }
    Ok(())
}

pub fn write_all_at(fd: BorrowedFd<'_>, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::io::pwrite(fd, buf, offset) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder below found in one call as the walk to it finds it; through a symlink anywhere on the way,
    /// the last name too, or at a file, nothing; a path too long for one call, walked.
    #[test]
    fn a_folder_below_is_stated_through_no_symlink() {
        let top = std::env::temp_dir().join(format!("cairn-statat-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(top.join("a/b/c")).unwrap();
        std::fs::write(top.join("a/b/f"), b"x").unwrap();
        std::os::unix::fs::symlink("a", top.join("l")).unwrap();
        std::os::unix::fs::symlink("c", top.join("a/b/m")).unwrap();
        let root = Dir::open_root(&top).unwrap();
        let names = |p: &str| -> Vec<Name> {
            p.split('/')
                .map(|n| Name::new(n.as_bytes()).unwrap())
                .collect()
        };
        let walked = root
            .open_path(names("a/b/c").iter())
            .unwrap()
            .stat_self()
            .unwrap();
        let once = root.stat_dir_at(&names("a/b/c")).unwrap();
        assert_eq!((once.dev, once.ino), (walked.dev, walked.ino));
        assert_eq!((once.mtime, once.ctime), (walked.mtime, walked.ctime));
        for bad in ["l/b/c", "a/b/m", "a/b/f", "a/b/none"] {
            assert!(root.stat_dir_at(&names(bad)).is_err(), "{bad}");
        }
        // Past PATH_MAX on Linux (4,096) and macOS (1,024).
        let long = "d".repeat(200);
        let mut at = root.dup().unwrap();
        let mut deep = Vec::new();
        for _ in 0..24 {
            at = at.ensure_dir(long.as_bytes(), 0o755).unwrap();
            deep.push(Name::new(long.as_bytes()).unwrap());
        }
        let want = at.stat_self().unwrap();
        let got = root.stat_dir_at(&deep).unwrap();
        assert_eq!((got.dev, got.ino), (want.dev, want.ino));
        drop(at);
        std::fs::remove_dir_all(&top).unwrap_or_else(|_| {
            let _ = std::process::Command::new("rm")
                .arg("-rf")
                .arg(&top)
                .status();
        });
    }

    #[test]
    fn a_file_open_for_writing_says_so() {
        let dir = std::env::temp_dir().join(format!("cairn-lease-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("f");
        std::fs::write(&path, b"x").unwrap();
        let read = std::fs::File::open(&path).unwrap();
        let Some(idle) = open_for_writing(read.as_fd()) else {
            crate::skip("this filesystem cannot say whether a file is open for writing");
            return;
        };
        assert!(!idle);
        let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(open_for_writing(read.as_fd()), Some(true));
        drop(writer);
        assert_eq!(open_for_writing(read.as_fd()), Some(false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Where no lease answers, the processes' open files do: this one's writer among them, and a reader
    /// not taken for one.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_file_open_for_writing_is_seen_among_the_processes_open_files() {
        let dir = std::env::temp_dir().join(format!("cairn-seen-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("f");
        std::fs::write(&path, b"x").unwrap();
        let read = std::fs::File::open(&path).unwrap();
        let other = std::fs::File::open(&path).unwrap();
        assert_eq!(seen_writing(read.as_fd()), None);
        let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(seen_writing(read.as_fd()), Some(true));
        drop(writer);
        assert_eq!(seen_writing(read.as_fd()), None);
        let appending = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .unwrap();
        assert_eq!(seen_writing(read.as_fd()), Some(true));
        drop((appending, other));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A placed file's watch lets its own rename into place through, and sees each thing that can be
    /// done to the file after: a write from another descriptor, keeping the size, a new size, a mode,
    /// times put back, an xattr, a mapping made, a read-only one too. A number let go of and taken again
    /// starts untouched.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_watch_sees_whatever_is_done_to_a_placed_file_but_its_rename() {
        use std::os::unix::fs::{FileExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("cairn-kq-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let mut watch = WriteWatch::new().unwrap();
        type Done = fn(&std::path::Path);
        let done: [(&str, Done); 7] = [
            ("written", |p| {
                let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
                f.write_all_at(b"Y", 0).unwrap();
            }),
            ("grown", |p| {
                let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
                f.set_len(10_000).unwrap();
            }),
            ("mode", |p| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }),
            ("times", |p| {
                let f = std::fs::File::open(p).unwrap();
                let t = f.metadata().unwrap().modified().unwrap();
                f.set_modified(t).unwrap();
            }),
            ("xattr", |p| {
                let f = std::fs::File::open(p).unwrap();
                fs::fsetxattr(&f, "user.cairn", b"1", fs::XattrFlags::empty()).unwrap();
            }),
            ("mapped to write", |p| map(p, true)),
            ("mapped to read", |p| map(p, false)),
        ];
        fn map(p: &std::path::Path, write: bool) {
            use std::os::fd::AsRawFd;
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(write)
                .open(p)
                .unwrap();
            let prot = libc::PROT_READ | if write { libc::PROT_WRITE } else { 0 };
            // SAFETY: a fresh mapping of an open file, let go of at once.
            unsafe {
                let at = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    prot,
                    libc::MAP_SHARED,
                    f.as_raw_fd(),
                    0,
                );
                assert_ne!(at, libc::MAP_FAILED);
                libc::munmap(at, 4096);
            }
        }
        for (i, (what, act)) in done.iter().enumerate() {
            let (temp, name) = (dir.join(format!("t{i}")), dir.join(format!("f{i}")));
            std::fs::write(&temp, vec![b'x'; 5000]).unwrap();
            let fd = std::fs::File::open(&temp).unwrap();
            let Some(wd) = watch.watch(fd.as_fd()) else {
                crate::skip("no kqueue watch on this filesystem");
                return;
            };
            std::fs::rename(&temp, &name).unwrap();
            assert!(watch.untouched(wd), "{what}: its rename let through");
            act(&name);
            assert!(!watch.untouched(wd), "{what}: seen");
            watch.forget(wd);
        }
        // A number let go of and taken again, the file it now names untouched.
        let path = dir.join("again");
        std::fs::write(&path, b"z").unwrap();
        let fd = std::fs::File::open(&path).unwrap();
        let wd = watch.watch(fd.as_fd()).unwrap();
        assert!(watch.untouched(wd));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
