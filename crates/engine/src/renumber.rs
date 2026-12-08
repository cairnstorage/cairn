//! A volume the system numbers otherwise since it started. macOS numbers each volume in the order it
//! mounts them, so one more mounted first at a boot, a disk image or another disk, moves the number of
//! every one after it; Linux does the same to a btrfs subvolume's and a device-mapper volume's. A row's
//! fingerprint holds the number its scan read (state.rs `Fingerprint`), so after such a start no row
//! would speak for its file, and the next sync would read the whole tree again, every byte of it: on a
//! Mac with 1.8 TiB under its root, an hour and twenty minutes of a full load after each restart.
//!
//! The root's own row says what its volume was numbered. Found on another number, the same folder by
//! its inode and birth time, this process takes the new number for the old one and the old for the
//! new, in every `Stat` it makes (fsops.rs), so the rows, the ledger and whatever else holds an inode
//! go on as they were recorded, and what is recorded from here on is recorded the same way. A swap
//! rather than one way, so that no two volumes ever read as one: an inode is a number on its volume.
//! Any other folder found there is no root of this state's, which the marker already refuses.

use crate::fsops::{birth_mark, Dir};
use crate::state::State;
use anyhow::Result;
use cairn_failpoint::hit;
use cairn_protocol::ObjectId;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;

/// Pairs of numbers, the system's now and the one recorded, each taken for the other. A table once
/// published is never changed or freed, so a `Stat` reads it without a lock: a new one replaces it,
/// a few bytes left behind each time a volume is found renumbered in this process's life.
static PAIRS: AtomicPtr<Vec<(u64, u64)>> = AtomicPtr::new(std::ptr::null_mut());
static TAKING: Mutex<()> = Mutex::new(());

/// The number this process gives the volume the system numbers `dev`. Its own inverse.
#[inline]
pub fn as_recorded(dev: u64) -> u64 {
    let table = PAIRS.load(Ordering::Acquire);
    if table.is_null() {
        return dev;
    }
    // SAFETY: a published table lives as long as the process and is never written again.
    for &(now, then) in unsafe { &*table } {
        if dev == now {
            return then;
        }
        if dev == then {
            return now;
        }
    }
    dev
}

/// Take `now`, the system's number for a volume, for `recorded`, and the other way round. False when
/// either is taken for another already: what is on it is then read again, as it would be without this.
fn take(now: u64, recorded: u64) -> bool {
    let _taking = TAKING.lock().unwrap_or_else(|e| e.into_inner());
    let published = PAIRS.load(Ordering::Acquire);
    let mut pairs = match published.is_null() {
        true => Vec::new(),
        // SAFETY: as in `as_recorded`.
        false => unsafe { (*published).clone() },
    };
    if pairs
        .iter()
        .any(|&(a, b)| [a, b].contains(&now) || [a, b].contains(&recorded))
    {
        return false;
    }
    pairs.push((now, recorded));
    PAIRS.store(Box::into_raw(Box::new(pairs)), Ordering::Release);
    true
}

/// When the root's volume is numbered otherwise than its row says, take the one for the other: what to
/// say so, the first time in this process. Nothing before the root has a row, or when the folder there
/// is not the one the row was read from.
pub fn follow(dir: &Dir, state: &State) -> Result<Option<String>> {
    let Some(row) = state.rows_of(&[ObjectId::ROOT])?.remove(&ObjectId::ROOT) else {
        return Ok(None);
    };
    let st = dir.stat_self()?;
    let recorded = row.fp.dev;
    if st.dev == recorded
        || st.ino != row.fp.ino
        || birth_mark(st.btime) != birth_mark(row.fp.btime)
    {
        return Ok(None);
    }
    // Not in a pair, so the system's own number.
    let now = st.dev;
    if !take(now, recorded) {
        return Ok(None);
    }
    hit("root.renumbered");
    Ok(Some(format!(
        "this root's volume is numbered {now} since the system started, {recorded} before: the same volume, \
         so what is on it is not read again for that"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_swaps_both_ways_and_a_number_in_one_is_not_taken_again() {
        // Numbers no volume has.
        let (now, then) = (u64::MAX - 10, u64::MAX - 11);
        assert_eq!(as_recorded(now), now);
        assert!(take(now, then));
        assert_eq!(as_recorded(now), then);
        assert_eq!(as_recorded(then), now);
        assert_eq!(as_recorded(as_recorded(now)), now);
        assert_eq!(as_recorded(u64::MAX - 12), u64::MAX - 12);
        assert!(!take(now, u64::MAX - 12));
        assert!(!take(u64::MAX - 12, then));
        assert!(take(u64::MAX - 12, u64::MAX - 13));
        assert_eq!(as_recorded(u64::MAX - 13), u64::MAX - 12);
        assert_eq!(as_recorded(now), then);
    }
}
