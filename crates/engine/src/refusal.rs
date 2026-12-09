//! The system refusing this process a file that is there, told apart from the file being gone. A path
//! refused is held as it was: never a delete, never a new revision, reported by name with the system's
//! own words, and tried again until it is let in. Matched by kind, never by which program refused: an
//! antivirus, another program holding the file, an access list or a failing disk all come to these.

use std::io;

/// What kind of refusal an error is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not allowed: an access list or mode, a policy, or a program that guards files saying no.
    Permission,
    /// Another program has it open and shares it with no one, or has locked it, for now.
    Busy,
    /// The device failed to read or write it.
    Io,
}

/// Said beside a refusal on Windows, where it is often another program's: no more than that, since
/// nothing tells which one, and naming none is the only way to be right about all of them.
pub const WINDOWS_HINT: &str = "it may be blocked by another program or security software";

/// Windows' codes, by the names Microsoft gives them (System Error Codes 0-499 and 1000-1299 and on).
mod win {
    pub const ERROR_ACCESS_DENIED: i32 = 5;
    pub const ERROR_WRITE_PROTECT: i32 = 19;
    pub const ERROR_CRC: i32 = 23;
    pub const ERROR_SECTOR_NOT_FOUND: i32 = 27;
    pub const ERROR_WRITE_FAULT: i32 = 29;
    pub const ERROR_READ_FAULT: i32 = 30;
    pub const ERROR_GEN_FAILURE: i32 = 31;
    pub const ERROR_SHARING_VIOLATION: i32 = 32;
    pub const ERROR_LOCK_VIOLATION: i32 = 33;
    pub const ERROR_NETWORK_ACCESS_DENIED: i32 = 65;
    /// "Operation did not complete successfully because the file contains a virus or potentially
    /// unwanted software."
    pub const ERROR_VIRUS_INFECTED: i32 = 225;
    /// The same, and the file has been removed: gone by the next look, which makes that a delete.
    pub const ERROR_VIRUS_DELETED: i32 = 226;
    pub const ERROR_DEVICE_HARDWARE_ERROR: i32 = 483;
    pub const ERROR_IO_DEVICE: i32 = 1117;
    pub const ERROR_USER_MAPPED_FILE: i32 = 1224;
    pub const ERROR_ACCESS_DISABLED_BY_POLICY: i32 = 1260;
    pub const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    pub const ERROR_FILE_CORRUPT: i32 = 1392;
    pub const ERROR_DISK_CORRUPT: i32 = 1393;
    pub const ERROR_CANT_ACCESS_FILE: i32 = 1920;
}

/// What a raw Windows error code is, as a refusal.
pub fn of_windows_code(code: i32) -> Option<Refusal> {
    use win::*;
    match code {
        ERROR_ACCESS_DENIED
        | ERROR_WRITE_PROTECT
        | ERROR_NETWORK_ACCESS_DENIED
        | ERROR_VIRUS_INFECTED
        | ERROR_VIRUS_DELETED
        | ERROR_ACCESS_DISABLED_BY_POLICY
        | ERROR_PRIVILEGE_NOT_HELD
        | ERROR_CANT_ACCESS_FILE => Some(Refusal::Permission),
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_USER_MAPPED_FILE => {
            Some(Refusal::Busy)
        }
        ERROR_CRC
        | ERROR_SECTOR_NOT_FOUND
        | ERROR_WRITE_FAULT
        | ERROR_READ_FAULT
        | ERROR_GEN_FAILURE
        | ERROR_DEVICE_HARDWARE_ERROR
        | ERROR_IO_DEVICE
        | ERROR_FILE_CORRUPT
        | ERROR_DISK_CORRUPT => Some(Refusal::Io),
        _ => None,
    }
}

/// What a Unix errno is, as a refusal. ETXTBSY is a program running from the file, which Linux lets
/// nobody write while it runs.
#[cfg(unix)]
pub fn of_errno(code: i32) -> Option<Refusal> {
    use rustix::io::Errno;
    let is = |e: Errno| code == e.raw_os_error();
    if is(Errno::ACCESS) || is(Errno::PERM) || is(Errno::ROFS) {
        Some(Refusal::Permission)
    } else if is(Errno::TXTBSY) {
        Some(Refusal::Busy)
    } else if is(Errno::IO) {
        Some(Refusal::Io)
    } else {
        None
    }
}

/// What this error is, as a refusal, on the system this runs on. A file not there is none: that is
/// the file gone, whatever made it go.
pub fn of(e: &io::Error) -> Option<Refusal> {
    let code = e.raw_os_error()?;
    #[cfg(windows)]
    return of_windows_code(code);
    #[cfg(unix)]
    return of_errno(code);
}

/// The system's own words for it, with the hint where it helps: only Windows has programs that
/// refuse files to others as a matter of course.
pub fn describe(e: &io::Error) -> String {
    match of(e) {
        Some(Refusal::Permission) if cfg!(windows) => format!("{e}; {WINDOWS_HINT}"),
        _ => e.to_string(),
    }
}

/// What a file a locked Mac keeps from every program is, said before the system's own words for it.
pub const MAC_LOCKED_WHY: &str =
    "data protection class A, which macOS lets no program read while the Mac is locked";

/// Whether this file, refused, is one macOS keeps from every program for now rather than from this
/// user: a file of data protection class A (NSFileProtectionComplete), whose key macOS drops while
/// the Mac is locked (on an M3 with macOS 27, 10 s after its screen locked, though Apple's guide
/// has it at log out on Apple silicon), with this user's keybag locked. Asked only of a refusal: a
/// file of another class, one refused with the Mac unlocked, or one this cannot tell about is the
/// refusal it was. WhatsApp saves its images in class A.
pub fn locked_out(dir: &crate::fsops::Dir, name: &[u8]) -> bool {
    if let Some(held) = cairn_failpoint::locked_mac(Some(name)) {
        return held;
    }
    #[cfg(target_os = "macos")]
    return mac::class_a(dir.fd(), name) && matches!(mac::keybag(), Some(1 | 2));
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (dir, name);
        false
    }
}

/// Whether this Mac is locked now, its user's keybag with it, so that no file of class A can be read:
/// while it is, what only such a file holds back waits for the unlock. Locking, the screen locked and
/// the key not yet dropped, is not: those files are read then.
pub fn mac_locked() -> bool {
    if let Some(locked) = cairn_failpoint::locked_mac(None) {
        return locked;
    }
    #[cfg(target_os = "macos")]
    return mac::keybag() == Some(1);
    #[cfg(not(target_os = "macos"))]
    false
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::{c_int, c_void, CString};
    use std::os::fd::{AsRawFd, BorrowedFd};
    use std::sync::OnceLock;

    /// PROTECTION_CLASS_A, of sys/fcntl.h.
    pub const CLASS_A: u32 = 1;

    /// Whether this entry of the folder is a file of data protection class A, by `getattrlistat`,
    /// which macOS answers of a locked file too, as it does a stat.
    pub fn class_a(dir: BorrowedFd<'_>, name: &[u8]) -> bool {
        let Ok(name) = CString::new(name) else {
            return false;
        };
        let mut want = libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: libc::ATTR_CMN_DATA_PROTECT_FLAGS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        };
        // The length of what follows, then the class.
        let mut got = [0u32; 2];
        // SAFETY: a folder's descriptor, a C string, and a buffer of the size given.
        let done = unsafe {
            libc::getattrlistat(
                dir.as_raw_fd(),
                name.as_ptr(),
                std::ptr::from_mut(&mut want).cast::<c_void>(),
                got.as_mut_ptr().cast::<c_void>(),
                std::mem::size_of_val(&got),
                libc::FSOPT_NOFOLLOW.into(),
            )
        };
        done == 0 && got[1] == CLASS_A
    }

    type GetLockState = unsafe extern "C" fn(*const c_void) -> c_int;

    /// This user's keybag, as MobileKeyBag's `MKBGetDeviceLockState` says it: 0 unlocked, 1 locked,
    /// 2 locking (the screen locked, the key still held), 3 no passcode; `None` if it cannot be asked.
    /// A private framework, loaded once and for good, as a system's own is let into a signed program.
    pub fn keybag() -> Option<c_int> {
        static GET: OnceLock<Option<GetLockState>> = OnceLock::new();
        let get = (*GET.get_or_init(|| {
            // SAFETY: a system framework, never closed.
            let lib = unsafe {
                libc::dlopen(
                    c"/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag"
                        .as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            if lib.is_null() {
                return None;
            }
            // SAFETY: a handle dlopen gave, and a symbol name that is a C string.
            let f = unsafe { libc::dlsym(lib, c"MKBGetDeviceLockState".as_ptr()) };
            // SAFETY: `int MKBGetDeviceLockState(CFDictionaryRef options)`, the framework kept loaded.
            (!f.is_null()).then(|| unsafe { std::mem::transmute::<*mut c_void, GetLockState>(f) })
        }))?;
        // SAFETY: no options, which it takes as the device's own state.
        Some(unsafe { get(std::ptr::null()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_codes_map_by_kind() {
        // What an antivirus gives, among them Defender's for a file it blocks or has taken.
        for code in [5, 19, 65, 225, 226, 1260, 1314, 1920] {
            assert_eq!(of_windows_code(code), Some(Refusal::Permission), "{code}");
        }
        for code in [32, 33, 1224] {
            assert_eq!(of_windows_code(code), Some(Refusal::Busy), "{code}");
        }
        for code in [23, 27, 29, 30, 31, 483, 1117, 1392, 1393] {
            assert_eq!(of_windows_code(code), Some(Refusal::Io), "{code}");
        }
        // Not found, path not found, and a full disk are no refusal: the first two are the file
        // gone, the last is the whole sync's to stop for.
        for code in [2, 3, 112, 0] {
            assert_eq!(of_windows_code(code), None, "{code}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_errnos_map_by_kind() {
        use rustix::io::Errno;
        let kind = |e: Errno| of(&io::Error::from_raw_os_error(e.raw_os_error()));
        assert_eq!(kind(Errno::ACCESS), Some(Refusal::Permission));
        assert_eq!(kind(Errno::PERM), Some(Refusal::Permission));
        assert_eq!(kind(Errno::ROFS), Some(Refusal::Permission));
        assert_eq!(kind(Errno::TXTBSY), Some(Refusal::Busy));
        assert_eq!(kind(Errno::IO), Some(Refusal::Io));
        assert_eq!(kind(Errno::NOENT), None);
        assert_eq!(kind(Errno::NOSPC), None);
        // An error with no code at all is none either.
        assert_eq!(of(&io::Error::other("x")), None);
    }

    #[test]
    fn the_hint_names_no_program() {
        assert!(!WINDOWS_HINT.to_lowercase().contains("defender"));
        assert!(!WINDOWS_HINT.to_lowercase().contains("antivirus"));
    }

    /// On a Mac: a file made class A is told from one of the default class C, by the folder's
    /// descriptor and its name, and the keybag answers. Locked, macOS lets no file be made class A,
    /// which is the lock itself.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_class_a_file_is_told_and_the_keybag_answers() {
        use std::os::fd::AsRawFd;
        /// F_SETPROTECTIONCLASS, of sys/fcntl.h.
        const F_SETPROTECTIONCLASS: std::ffi::c_int = 64;
        let state = mac::keybag();
        assert!(matches!(state, Some(0..=3)), "{state:?}");
        let at = std::env::temp_dir().join(format!("cairn-class-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&at).unwrap();
        std::fs::write(at.join("c"), b"c").unwrap();
        let a = std::fs::File::create(at.join("a")).unwrap();
        // SAFETY: a descriptor of a file just made, and an int argument.
        let set = unsafe {
            libc::fcntl(
                a.as_raw_fd(),
                F_SETPROTECTIONCLASS,
                mac::CLASS_A as std::ffi::c_int,
            )
        };
        let dir = crate::fsops::Dir::open_root(&at).unwrap();
        if state == Some(1) {
            assert_eq!(set, -1, "made class A while locked");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        } else {
            assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
            assert!(mac::class_a(dir.fd(), b"a"));
            // Unlocked: a refusal of it is anything but the lock.
            assert!(!locked_out(&dir, b"a"));
        }
        assert!(!mac::class_a(dir.fd(), b"c"));
        assert!(!mac::class_a(dir.fd(), b"missing"));
        assert!(!locked_out(&dir, b"c"));
        drop(a);
        std::fs::remove_dir_all(&at).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_refusal_on_windows_carries_the_hint_and_the_systems_words() {
        let e = io::Error::from_raw_os_error(225);
        let text = describe(&e);
        assert!(text.contains("os error 225"), "{text}");
        assert!(text.ends_with(WINDOWS_HINT), "{text}");
        assert_eq!(of(&e), Some(Refusal::Permission));
    }
}
