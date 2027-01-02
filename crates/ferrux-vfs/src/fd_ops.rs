use ferrux_abi::OpenFlags;
use ferrux_types::{Errno, Fd, GenId};

use crate::{
    ClosedPipeBatch, ClosedPipeEnd, FD_CLOEXEC, FcntlCmd, FdTable, MAX_FDS_PER_PROC, O_CLOEXEC,
    OpenFile, VfsState, encode_status_flags,
};

impl VfsState {
    /// Clones `src_table_id` into a new `FdTable` (for `fork`/`clone`), sharing open file
    /// descriptions (atomically incrementing `ref_count`) and copying per-FD `cloexec` flags.
    pub fn clone_fd_table(
        &mut self,
        src_table_id: GenId<FdTable>,
    ) -> Result<GenId<FdTable>, Errno> {
        let (src_slots, src_cloexec) = {
            let src = self.fd_tables.get(src_table_id).ok_or(Errno::Ebadf)?;
            (src.slots, src.cloexec)
        };
        if self.fd_tables.len() >= self.fd_tables.capacity() {
            return Err(Errno::Enomem);
        }

        let mut incremented: [Option<GenId<OpenFile>>; MAX_FDS_PER_PROC] = [None; MAX_FDS_PER_PROC];
        let mut inc_len: usize = 0;

        for file_id in src_slots.into_iter().flatten() {
            let res = if let Some(of) = self.open_files.get_mut(file_id) {
                if let Some(next_rc) = of.ref_count.checked_add(1) {
                    of.ref_count = next_rc;
                    Ok(())
                } else {
                    Err(Errno::Eoverflow)
                }
            } else {
                Err(Errno::Ebadf)
            };
            if let Err(err) = res {
                for prev in incremented.iter().take(inc_len).copied().flatten() {
                    if let Some(of) = self.open_files.get_mut(prev) {
                        of.ref_count = of.ref_count.saturating_sub(1);
                    }
                }
                return Err(err);
            }
            if let Some(slot) = incremented.get_mut(inc_len) {
                *slot = Some(file_id);
                inc_len = inc_len.saturating_add(1);
            }
        }

        match self.fd_tables.insert(FdTable {
            slots: src_slots,
            cloexec: src_cloexec,
        }) {
            Ok(tid) => Ok(tid),
            Err(err) => {
                for prev in incremented.iter().take(inc_len).copied().flatten() {
                    if let Some(of) = self.open_files.get_mut(prev) {
                        of.ref_count = of.ref_count.saturating_sub(1);
                    }
                }
                Err(err)
            }
        }
    }

    /// Destroys `table_id`, decrementing all open file references and returning any pipe ends
    /// whose final reference was released.
    pub fn destroy_fd_table(&mut self, table_id: GenId<FdTable>) -> Result<ClosedPipeBatch, Errno> {
        let table = self.fd_tables.remove(table_id).ok_or(Errno::Ebadf)?;
        let mut closed_pipes = ClosedPipeBatch::new();
        for file_id in table.slots.into_iter().flatten() {
            if let Some(closed) = self.decrement_open_file(file_id) {
                closed_pipes.push(closed);
            }
        }
        Ok(closed_pipes)
    }

    /// Closes every descriptor in `table_id` marked with per-FD `FD_CLOEXEC` (used by `execve`)
    /// and returns any closed pipe-end notifications.
    pub fn close_cloexec_fds(
        &mut self,
        table_id: GenId<FdTable>,
    ) -> Result<ClosedPipeBatch, Errno> {
        let mut to_close: [Option<GenId<OpenFile>>; MAX_FDS_PER_PROC] = [None; MAX_FDS_PER_PROC];
        let mut count: usize = 0;
        {
            let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
            for idx in 0..MAX_FDS_PER_PROC {
                let is_cloexec = table.cloexec.get(idx).copied().unwrap_or(false);
                if is_cloexec {
                    if let Some(c) = table.cloexec.get_mut(idx) {
                        *c = false;
                    }
                    if let Some(file_id) = table.slots.get_mut(idx).and_then(Option::take)
                        && let Some(dst) = to_close.get_mut(count)
                    {
                        *dst = Some(file_id);
                        count = count.saturating_add(1);
                    }
                }
            }
        }
        let mut closed_pipes = ClosedPipeBatch::new();
        for file_id in to_close.iter().take(count).copied().flatten() {
            if let Some(closed) = self.decrement_open_file(file_id) {
                closed_pipes.push(closed);
            }
        }
        Ok(closed_pipes)
    }

    /// Returns the per-FD `FD_CLOEXEC` flag for `fd` in `table_id`.
    pub fn get_cloexec(&self, table_id: GenId<FdTable>, fd: Fd) -> Result<bool, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let table = self.fd_tables.get(table_id).ok_or(Errno::Ebadf)?;
        if table.slots.get(idx).and_then(|s| *s).is_none() {
            return Err(Errno::Ebadf);
        }
        Ok(table.cloexec.get(idx).copied().unwrap_or(false))
    }

    /// Duplicates `oldfd` onto `newfd` (`dup3(2)`), tracking `O_CLOEXEC` strictly per-FD,
    /// rejecting `oldfd == newfd` with `EINVAL`, and returning any closed pipe-end notification
    /// if `newfd` held the final reference to a pipe end.
    pub fn dup3_fd(
        &mut self,
        table_id: GenId<FdTable>,
        oldfd: Fd,
        newfd: Fd,
        flags: u32,
    ) -> Result<(Fd, Option<ClosedPipeEnd>), Errno> {
        if (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        if oldfd == newfd {
            return Err(Errno::Einval);
        }
        let old_idx = usize::try_from(oldfd.0).map_err(|_| Errno::Ebadf)?;
        let new_idx = usize::try_from(newfd.0).map_err(|_| Errno::Ebadf)?;
        if new_idx >= MAX_FDS_PER_PROC {
            return Err(Errno::Ebadf);
        }

        let old_file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(old_idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        // Pre-validate ref_count increment so slot replacement cannot fail afterward.
        let new_ref_count = {
            let of = self.open_files.get(old_file_id).ok_or(Errno::Ebadf)?;
            of.ref_count.checked_add(1).ok_or(Errno::Eoverflow)?
        };

        let prev_file_id = {
            let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
            let slot = table.slots.get_mut(new_idx).ok_or(Errno::Ebadf)?;
            let prev = slot.replace(old_file_id);
            if let Some(c) = table.cloexec.get_mut(new_idx) {
                *c = (flags & O_CLOEXEC) != 0;
            }
            prev
        };

        if let Some(of) = self.open_files.get_mut(old_file_id) {
            of.ref_count = new_ref_count;
        }
        let closed_pipe = prev_file_id.and_then(|prev| self.decrement_open_file(prev));
        Ok((newfd, closed_pipe))
    }

    /// Duplicates `oldfd` onto `newfd` (`dup3(2)`), returning the new descriptor.
    pub fn sys_dup3(
        &mut self,
        table_id: GenId<FdTable>,
        oldfd: Fd,
        newfd: Fd,
        flags: u32,
    ) -> Result<Fd, Errno> {
        let (fd, _) = self.dup3_fd(table_id, oldfd, newfd, flags)?;
        Ok(fd)
    }

    /// Subset of POSIX `fcntl(2)` supporting `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`,
    /// `F_GETFL`, and `F_SETFL`.
    pub fn sys_fcntl(
        &mut self,
        table_id: GenId<FdTable>,
        fd: Fd,
        cmd: FcntlCmd,
    ) -> Result<u32, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        match cmd {
            FcntlCmd::GetFd => {
                let table = self.fd_tables.get(table_id).ok_or(Errno::Ebadf)?;
                let cloexec = table.cloexec.get(idx).copied().unwrap_or(false);
                Ok(if cloexec { FD_CLOEXEC } else { 0 })
            }
            FcntlCmd::SetFd(raw) => {
                let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
                if let Some(c) = table.cloexec.get_mut(idx) {
                    *c = (raw & FD_CLOEXEC) != 0;
                }
                Ok(0)
            }
            FcntlCmd::GetFl => {
                let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
                Ok(encode_status_flags(of.flags))
            }
            FcntlCmd::SetFl(raw) => {
                let of = self.open_files.get_mut(file_id).ok_or(Errno::Ebadf)?;
                // Per POSIX fcntl(2), F_SETFL updates only status flags (O_APPEND here);
                // access mode and creation flags are ignored.
                of.flags.append = (raw & OpenFlags::O_APPEND) != 0;
                Ok(0)
            }
            FcntlCmd::DupFd(min_fd) | FcntlCmd::DupFdCloexec(min_fd) => {
                let set_cloexec = matches!(cmd, FcntlCmd::DupFdCloexec(_));
                let min_idx = usize::try_from(min_fd.0).map_err(|_| Errno::Einval)?;
                if min_idx >= MAX_FDS_PER_PROC {
                    return Err(Errno::Einval);
                }
                let new_ref_count = {
                    let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
                    of.ref_count.checked_add(1).ok_or(Errno::Eoverflow)?
                };
                let target_idx = {
                    let table = self.fd_tables.get(table_id).ok_or(Errno::Ebadf)?;
                    table
                        .slots
                        .iter()
                        .enumerate()
                        .skip(min_idx)
                        .find_map(|(slot_idx, slot)| slot.is_none().then_some(slot_idx))
                        .ok_or(Errno::Emfile)?
                };
                let new_fd_u32 = u32::try_from(target_idx).map_err(|_| Errno::Emfile)?;
                {
                    let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
                    let slot = table.slots.get_mut(target_idx).ok_or(Errno::Emfile)?;
                    *slot = Some(file_id);
                    if let Some(c) = table.cloexec.get_mut(target_idx) {
                        *c = set_cloexec;
                    }
                }
                if let Some(of) = self.open_files.get_mut(file_id) {
                    of.ref_count = new_ref_count;
                }
                Ok(new_fd_u32)
            }
        }
    }
}
