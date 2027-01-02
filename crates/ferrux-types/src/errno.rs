// SPDX-License-Identifier: GPL-2.0-only
//! Linux UAPI error numbers matching `include/uapi/asm-generic/errno*.h`.

/// Linux UAPI error numbers matching `include/uapi/asm-generic/errno-base.h` and `errno.h`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Errno {
    Eperm = 1,
    Enoent = 2,
    Esrch = 3,
    Eintr = 4,
    Eio = 5,
    Enxio = 6,
    E2big = 7,
    Enoexec = 8,
    Ebadf = 9,
    Echild = 10,
    Eagain = 11,
    Enomem = 12,
    Eacces = 13,
    Efault = 14,
    Ebusy = 16,
    Eexist = 17,
    Exdev = 18,
    Enodev = 19,
    Enotdir = 20,
    Eisdir = 21,
    Einval = 22,
    Enfile = 23,
    Emfile = 24,
    Enotty = 25,
    Etxtbsy = 26,
    Efbig = 27,
    Enospc = 28,
    Espipe = 29,
    Erofs = 30,
    Emlink = 31,
    Epipe = 32,
    Edom = 33,
    Erange = 34,
    Edeadlk = 35,
    Enametoolong = 36,
    Enolck = 37,
    Enosys = 38,
    Enotempty = 39,
    Eloop = 40,
    Enomsg = 42,
    Eidrm = 43,
    Enodata = 61,
    Etime = 62,
    Eproto = 71,
    Ebadmsg = 74,
    Eoverflow = 75,
    Eilseq = 84,
    Eusers = 87,
    Enotsock = 88,
    Edestaddrreq = 89,
    Emsgsize = 90,
    Eprototype = 91,
    Enoprotoopt = 92,
    Eprotonosupport = 93,
    Eopnotsupp = 95,
    Eafnosupport = 97,
    Eaddrinuse = 98,
    Eaddrnotavail = 99,
    Enetdown = 100,
    Enetunreach = 101,
    Econnaborted = 103,
    Econnreset = 104,
    Enobufs = 105,
    Eisconn = 106,
    Enotconn = 107,
    Eshutdown = 108,
    Etimedout = 110,
    Econnrefused = 111,
    Ehostdown = 112,
    Ehostunreach = 113,
    Ealready = 114,
    Einprogress = 115,
    Estale = 116,
    Edquot = 122,
    Enomedium = 123,
    Ecanceled = 125,
    Enokey = 126,
    Ekeyexpired = 127,
    Ekeyrevoked = 128,
    Ekeyrejected = 129,
    Eownerdead = 130,
    Enotrecoverable = 131,
    Erfkill = 132,
    Ehwpoison = 133,
}

impl Errno {
    /// Linux alias `EWOULDBLOCK == EAGAIN`.
    pub const EWOULDBLOCK: Self = Self::Eagain;

    /// Raw positive Linux UAPI error number.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Encodes the `Errno` into a negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        (self as i32).wrapping_neg() as isize
    }
}
