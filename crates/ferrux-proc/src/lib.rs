#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::str;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Gid, Pid, Uid};

/// Maximum number of processes tracked by a default [`ProcTable`].
pub const MAX_PROCS: usize = 64;

/// Maximum byte length of a process's current working directory path.
pub const MAX_CWD_LEN: usize = 128;

/// Default POSIX file creation mask (`0o022`).
pub const DEFAULT_UMASK: u32 = 0o022;

/// Sentinel parent PID representing a root process with no parent.
pub const ROOT_PPID: Pid = Pid(0);

/// Fixed-capacity metadata for a single process: hierarchy, session/group,
/// POSIX credentials, umask, and current working directory.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ProcMeta {
    pub pid: Pid,
    pub ppid: Pid,
    pub pgid: Pid,
    pub sid: Pid,
    pub uid: Uid,
    pub euid: Uid,
    pub gid: Gid,
    pub egid: Gid,
    pub umask: u32,
    cwd: [u8; MAX_CWD_LEN],
    cwd_len: usize,
    has_execed: bool,
}

impl ProcMeta {
    /// Creates a new root process metadata entry rooted at `/`.
    #[must_use]
    pub const fn new_root(pid: Pid, uid: Uid, gid: Gid) -> Self {
        let mut cwd = [0u8; MAX_CWD_LEN];
        cwd = set_root_slash(cwd);
        Self {
            pid,
            ppid: ROOT_PPID,
            pgid: pid,
            sid: pid,
            uid,
            euid: uid,
            gid,
            egid: gid,
            umask: DEFAULT_UMASK,
            cwd,
            cwd_len: 1,
            has_execed: false,
        }
    }

    /// Returns `true` if this process has performed an `execve` since creation.
    #[must_use]
    pub const fn has_execed(&self) -> bool {
        self.has_execed
    }

    /// Returns the raw byte slice of the process's current working directory.
    #[must_use]
    pub fn cwd_bytes(&self) -> &[u8] {
        self.cwd.get(..self.cwd_len).unwrap_or(b"/")
    }

    /// Returns the process's current working directory as a validated UTF-8 slice.
    pub fn cwd_str(&self) -> Result<&str, Errno> {
        let bytes = self.cwd.get(..self.cwd_len).ok_or(Errno::Einval)?;
        str::from_utf8(bytes).map_err(|_| Errno::Einval)
    }

    fn set_cwd_path(&mut self, path: &str) -> Result<(), Errno> {
        let bytes = validate_cwd_path(path)?;
        let mut next = [0u8; MAX_CWD_LEN];
        for (dst, src) in next.iter_mut().zip(bytes.iter().copied()) {
            *dst = src;
        }
        self.cwd = next;
        self.cwd_len = bytes.len();
        Ok(())
    }
}

const fn set_root_slash(mut buf: [u8; MAX_CWD_LEN]) -> [u8; MAX_CWD_LEN] {
    if let Some(first) = buf.first_mut() {
        *first = b'/';
    }
    buf
}

fn validate_cwd_path(path: &str) -> Result<&[u8], Errno> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CWD_LEN {
        return Err(Errno::Einval);
    }
    if bytes.first().copied() != Some(b'/') {
        return Err(Errno::Einval);
    }
    if bytes.contains(&0) {
        return Err(Errno::Einval);
    }
    Ok(bytes)
}

/// Deterministic, fixed-capacity process hierarchy and credential table.
#[derive(Debug)]
pub struct ProcTable<const N: usize = MAX_PROCS> {
    procs: Arena<ProcMeta, N>,
}

impl<const N: usize> Default for ProcTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ProcTable<N> {
    /// Creates an empty [`ProcTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            procs: Arena::new(),
        }
    }

    /// Returns the number of active processes in the table.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.procs.len()
    }

    /// Returns `true` if no processes are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// Returns the maximum process capacity of this table.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.procs.capacity()
    }

    /// Looks up a process by [`Pid`].
    #[must_use]
    pub fn get(&self, pid: Pid) -> Option<&ProcMeta> {
        self.procs
            .iter()
            .find_map(|(_, meta)| if meta.pid == pid { Some(meta) } else { None })
    }

    fn find_id(&self, pid: Pid) -> Option<GenId<ProcMeta>> {
        self.procs
            .iter()
            .find_map(|(id, meta)| if meta.pid == pid { Some(id) } else { None })
    }

    /// Registers a root process (such as PID 1) with `ppid = Pid(0)`,
    /// `pgid = pid`, `sid = pid`, and `cwd = "/"`.
    pub fn register_root(
        &mut self,
        pid: Pid,
        uid: Uid,
        gid: Gid,
    ) -> Result<GenId<ProcMeta>, Errno> {
        if pid == ROOT_PPID {
            return Err(Errno::Einval);
        }
        if self.get(pid).is_some() {
            return Err(Errno::Eexist);
        }
        let meta = ProcMeta::new_root(pid, uid, gid);
        self.procs.insert(meta)
    }

    /// Spawns a child process inheriting the parent's `pgid`, `sid`,
    /// credentials (`uid`, `euid`, `gid`, `egid`), `umask`, and `cwd`.
    pub fn spawn_child(
        &mut self,
        parent_pid: Pid,
        child_pid: Pid,
    ) -> Result<GenId<ProcMeta>, Errno> {
        if child_pid == ROOT_PPID {
            return Err(Errno::Einval);
        }
        if self.get(child_pid).is_some() {
            return Err(Errno::Eexist);
        }
        let parent = *self.get(parent_pid).ok_or(Errno::Esrch)?;
        let child = ProcMeta {
            pid: child_pid,
            ppid: parent.pid,
            pgid: parent.pgid,
            sid: parent.sid,
            uid: parent.uid,
            euid: parent.euid,
            gid: parent.gid,
            egid: parent.egid,
            umask: parent.umask,
            cwd: parent.cwd,
            cwd_len: parent.cwd_len,
            has_execed: false,
        };
        self.procs.insert(child)
    }

    /// Marks `pid` as having executed `execve`, which bars its parent from
    /// subsequently changing its process group via [`Self::setpgid_checked`].
    pub fn mark_exec(&mut self, pid: Pid) -> Result<(), Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let meta = self.procs.get_mut(id).ok_or(Errno::Esrch)?;
        meta.has_execed = true;
        Ok(())
    }

    /// Creates a new session with `pid` as both session leader and process group leader
    /// (`setsid(2)`). Returns `Err(Errno::Eperm)` if any process already has `pgid == pid`.
    pub fn setsid(&mut self, pid: Pid) -> Result<Pid, Errno> {
        let target_id = self.find_id(pid).ok_or(Errno::Esrch)?;
        for (_, other) in self.procs.iter() {
            if other.pgid == pid {
                return Err(Errno::Eperm);
            }
        }
        let meta = self.procs.get_mut(target_id).ok_or(Errno::Esrch)?;
        meta.sid = pid;
        meta.pgid = pid;
        Ok(pid)
    }

    /// Removes `pid` from the process table and reparents any orphaned children to PID 1.
    ///
    /// - Returns `Err(Errno::Esrch)` if `pid` does not exist (or if children need reparenting
    ///   and PID 1 is not present).
    /// - Returns `Err(Errno::Eperm)` if attempting to remove PID 1 while it still has children.
    pub fn remove_process(&mut self, pid: Pid) -> Result<ProcMeta, Errno> {
        let target_id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let has_children = self.procs.iter().any(|(_, meta)| meta.ppid == pid);
        if has_children {
            if pid == Pid(1) {
                return Err(Errno::Eperm);
            }
            if self.get(Pid(1)).is_none() {
                return Err(Errno::Esrch);
            }
            for (_, meta) in self.procs.iter_mut() {
                if meta.ppid == pid {
                    meta.ppid = Pid(1);
                }
            }
        }
        self.procs.remove(target_id).ok_or(Errno::Esrch)
    }

    /// Sets the process group ID of `target_pid` on behalf of `caller_pid`, enforcing
    /// POSIX / Linux `setpgid(2)` (`kernel/sys.c`) authorization checks:
    ///
    /// - `target_pid == Pid(0)` targets `caller_pid`; `new_pgid == Pid(0)` sets `pgid = target`.
    /// - Caller may only modify itself or a direct child (`ESRCH` otherwise).
    /// - Modifying a child in a different session returns `EPERM`.
    /// - Modifying a child that has already called `execve` returns `EACCES`.
    /// - A session leader (`target.pid == target.sid`) cannot change group (`EPERM`).
    /// - Moving into an existing group requires that group to exist in the caller's session (`EPERM`).
    pub fn setpgid_checked(
        &mut self,
        caller_pid: Pid,
        target_pid: Pid,
        new_pgid: Pid,
    ) -> Result<(), Errno> {
        let caller = *self.get(caller_pid).ok_or(Errno::Esrch)?;
        let resolved_pid = if target_pid == ROOT_PPID {
            caller_pid
        } else {
            target_pid
        };
        let target_pgid = if new_pgid == ROOT_PPID {
            resolved_pid
        } else {
            new_pgid
        };
        let target_id = self.find_id(resolved_pid).ok_or(Errno::Esrch)?;
        let target = *self.procs.get(target_id).ok_or(Errno::Esrch)?;

        if target.ppid == caller.pid {
            if target.sid != caller.sid {
                return Err(Errno::Eperm);
            }
            if target.has_execed {
                return Err(Errno::Eacces);
            }
        } else if target.pid != caller.pid {
            return Err(Errno::Esrch);
        }

        if target.pid == target.sid {
            return Err(Errno::Eperm);
        }

        if target_pgid != resolved_pid {
            let mut found_in_session = false;
            for (_, other) in self.procs.iter() {
                if other.pgid == target_pgid {
                    if other.sid != caller.sid {
                        return Err(Errno::Eperm);
                    }
                    found_in_session = true;
                }
            }
            if !found_in_session {
                return Err(Errno::Eperm);
            }
        }

        let meta = self.procs.get_mut(target_id).ok_or(Errno::Esrch)?;
        meta.pgid = target_pgid;
        Ok(())
    }

    /// Sets the process group ID of `pid`.
    ///
    /// Following POSIX semantics, `new_pgid == Pid(0)` sets `pgid` to `pid`.
    /// A session leader cannot move into another process group.
    pub fn setpgid(&mut self, pid: Pid, new_pgid: Pid) -> Result<(), Errno> {
        let target_id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let target_pgid = if new_pgid == ROOT_PPID { pid } else { new_pgid };
        let proc_sid = {
            let meta = self.procs.get(target_id).ok_or(Errno::Esrch)?;
            if meta.pid == meta.sid && target_pgid != meta.pid {
                return Err(Errno::Eperm);
            }
            meta.sid
        };

        if target_pgid != pid {
            let mut found_in_session = false;
            for (_, other) in self.procs.iter() {
                if other.pgid == target_pgid {
                    if other.sid != proc_sid {
                        return Err(Errno::Eperm);
                    }
                    found_in_session = true;
                }
            }
            if !found_in_session {
                return Err(Errno::Eperm);
            }
        }

        let meta = self.procs.get_mut(target_id).ok_or(Errno::Esrch)?;
        meta.pgid = target_pgid;
        Ok(())
    }

    /// Returns the parent PID of `pid`.
    pub fn getppid(&self, pid: Pid) -> Result<Pid, Errno> {
        self.get(pid).map(|meta| meta.ppid).ok_or(Errno::Esrch)
    }

    /// Returns the process group ID of `pid`.
    pub fn getpgid(&self, pid: Pid) -> Result<Pid, Errno> {
        self.get(pid).map(|meta| meta.pgid).ok_or(Errno::Esrch)
    }

    /// Sets the current working directory of `pid` to an absolute UTF-8 path.
    pub fn set_cwd(&mut self, pid: Pid, path: &str) -> Result<(), Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let meta = self.procs.get_mut(id).ok_or(Errno::Esrch)?;
        meta.set_cwd_path(path)
    }

    /// Returns the current working directory of `pid`.
    pub fn get_cwd(&self, pid: Pid) -> Result<&str, Errno> {
        self.get(pid).ok_or(Errno::Esrch)?.cwd_str()
    }

    /// Verifies structural and POSIX hierarchy invariants across all entries:
    /// - no zero PIDs and no duplicate PIDs,
    /// - every `cwd` is non-empty, bounded, valid UTF-8, NUL-free, and starts with `/`,
    /// - every non-root `ppid` resolves to an existing process,
    /// - no parent cycles exist.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let count = self.len();
        for (id_a, meta_a) in self.procs.iter() {
            if meta_a.pid == ROOT_PPID {
                return Err(Errno::Einval);
            }
            if meta_a.cwd_len == 0 || meta_a.cwd_len > MAX_CWD_LEN {
                return Err(Errno::Einval);
            }
            let cwd = meta_a.cwd_str()?;
            let _ = validate_cwd_path(cwd)?;

            for (id_b, meta_b) in self.procs.iter() {
                if id_a != id_b && meta_a.pid == meta_b.pid {
                    return Err(Errno::Eexist);
                }
            }

            let mut cur_ppid = meta_a.ppid;
            let mut steps: usize = 0;
            while cur_ppid != ROOT_PPID {
                if steps >= count {
                    return Err(Errno::Einval);
                }
                let parent = self.get(cur_ppid).ok_or(Errno::Esrch)?;
                cur_ppid = parent.ppid;
                steps = steps.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the entire process table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.len() as u64);
        for (_, meta) in self.procs.iter() {
            hasher.write_u32(meta.pid.0);
            hasher.write_u32(meta.ppid.0);
            hasher.write_u32(meta.pgid.0);
            hasher.write_u32(meta.sid.0);
            hasher.write_u32(meta.uid.0);
            hasher.write_u32(meta.euid.0);
            hasher.write_u32(meta.gid.0);
            hasher.write_u32(meta.egid.0);
            hasher.write_u32(meta.umask);
            hasher.write_bytes(&[u8::from(meta.has_execed)]);
            hasher.write_u64(meta.cwd_len as u64);
            hasher.write_bytes(meta.cwd_bytes());
        }
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_child_inherit_credentials_and_cwd() -> Result<(), Errno> {
        let mut table: ProcTable = ProcTable::new();
        let _ = table.register_root(Pid(1), Uid(0), Gid(0))?;
        table.set_cwd(Pid(1), "/etc/ferrux")?;

        let _ = table.spawn_child(Pid(1), Pid(2))?;
        assert_eq!(table.getppid(Pid(1))?, Pid(0));
        assert_eq!(table.getppid(Pid(2))?, Pid(1));
        assert_eq!(table.getpgid(Pid(1))?, Pid(1));
        assert_eq!(table.getpgid(Pid(2))?, Pid(1));
        assert_eq!(table.get_cwd(Pid(2))?, "/etc/ferrux");

        let child = table.get(Pid(2)).ok_or(Errno::Esrch)?;
        assert_eq!(child.uid, Uid(0));
        assert_eq!(child.euid, Uid(0));
        assert_eq!(child.gid, Gid(0));
        assert_eq!(child.egid, Gid(0));
        assert_eq!(child.sid, Pid(1));
        assert_eq!(child.umask, DEFAULT_UMASK);

        table.set_cwd(Pid(2), "/tmp")?;
        assert_eq!(table.get_cwd(Pid(1))?, "/etc/ferrux");
        assert_eq!(table.get_cwd(Pid(2))?, "/tmp");

        table.verify_invariants()
    }

    #[test]
    fn setpgid_semantics_and_guards() -> Result<(), Errno> {
        let mut table: ProcTable = ProcTable::new();
        let _ = table.register_root(Pid(1), Uid(0), Gid(0))?;
        let _ = table.spawn_child(Pid(1), Pid(10))?;
        let _ = table.spawn_child(Pid(10), Pid(11))?;

        // Session leader cannot leave its own group.
        assert_eq!(table.setpgid(Pid(1), Pid(10)), Err(Errno::Eperm));
        // Child forms its own process group via pgid=0 shorthand.
        table.setpgid(Pid(10), Pid(0))?;
        assert_eq!(table.getpgid(Pid(10))?, Pid(10));
        // Sibling/grandchild can join existing group in the same session.
        table.setpgid(Pid(11), Pid(10))?;
        assert_eq!(table.getpgid(Pid(11))?, Pid(10));
        // Non-existent target process group is rejected.
        assert_eq!(table.setpgid(Pid(11), Pid(99)), Err(Errno::Eperm));

        table.verify_invariants()
    }

    #[test]
    fn cwd_validation_and_duplicate_pid_rejection() -> Result<(), Errno> {
        let mut table: ProcTable = ProcTable::new();
        assert_eq!(
            table.register_root(Pid(0), Uid(0), Gid(0)),
            Err(Errno::Einval)
        );
        let _ = table.register_root(Pid(1), Uid(1000), Gid(1000))?;
        assert_eq!(
            table.register_root(Pid(1), Uid(0), Gid(0)),
            Err(Errno::Eexist)
        );
        assert_eq!(table.spawn_child(Pid(1), Pid(1)), Err(Errno::Eexist));
        assert_eq!(table.spawn_child(Pid(42), Pid(2)), Err(Errno::Esrch));

        assert_eq!(table.set_cwd(Pid(1), ""), Err(Errno::Einval));
        assert_eq!(table.set_cwd(Pid(1), "relative/path"), Err(Errno::Einval));
        assert_eq!(table.set_cwd(Pid(1), "/bad\0path"), Err(Errno::Einval));
        assert_eq!(table.get_cwd(Pid(1))?, "/");

        table.verify_invariants()
    }

    #[test]
    fn hash_state_is_deterministic_and_sensitive() -> Result<(), Errno> {
        let mut a: ProcTable = ProcTable::new();
        let _ = a.register_root(Pid(1), Uid(0), Gid(0))?;
        let _ = a.spawn_child(Pid(1), Pid(2))?;

        let mut b: ProcTable = ProcTable::new();
        let _ = b.register_root(Pid(1), Uid(0), Gid(0))?;
        let _ = b.spawn_child(Pid(1), Pid(2))?;

        let ha = a.hash_state();
        let hb = b.hash_state();
        assert_eq!(ha, hb);

        b.set_cwd(Pid(2), "/var")?;
        assert_ne!(ha, b.hash_state());
        Ok(())
    }

    #[test]
    fn verify_invariants_detects_missing_parent() -> Result<(), Errno> {
        let mut table: ProcTable = ProcTable::new();
        let id = table.register_root(Pid(1), Uid(0), Gid(0))?;
        let _ = table.spawn_child(Pid(1), Pid(2))?;
        table.verify_invariants()?;

        if let Some(meta) = table.procs.get_mut(id) {
            meta.ppid = Pid(999);
        }
        assert_eq!(table.verify_invariants(), Err(Errno::Esrch));
        Ok(())
    }
}
