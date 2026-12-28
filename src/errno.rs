// SPDX-License-Identifier: GPL-2.0-only
//! Linux errno values from `include/uapi/asm-generic/errno*.h` and
//! kernel-internal codes from `include/linux/errno.h`.

/// A Linux kernel error number.
///
/// Userspace-visible codes match the generic asm-generic tables. Codes `>= 512`
/// are kernel-internal and must not leak to userspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u32)]
pub enum Errno {
    Perm = 1,
    Noent = 2,
    Srch = 3,
    Intr = 4,
    Io = 5,
    Nxio = 6,
    TooBig = 7,
    Noexec = 8,
    Badf = 9,
    Child = 10,
    Again = 11,
    Nomem = 12,
    Acces = 13,
    Fault = 14,
    Notblk = 15,
    Busy = 16,
    Exist = 17,
    Xdev = 18,
    Nodev = 19,
    Notdir = 20,
    Isdir = 21,
    Inval = 22,
    Nfile = 23,
    Mfile = 24,
    Nottty = 25,
    Txtbsy = 26,
    Fbig = 27,
    Nospc = 28,
    Spipe = 29,
    Rofs = 30,
    Mlink = 31,
    Pipe = 32,
    Dom = 33,
    Range = 34,
    Deadlk = 35,
    Nametoolong = 36,
    Nolck = 37,
    Nosys = 38,
    Notempty = 39,
    Loop = 40,
    Nomsg = 42,
    Idrm = 43,
    Chrng = 44,
    L2nsync = 45,
    L3hlt = 46,
    L3rst = 47,
    Lnrng = 48,
    Unatch = 49,
    Nocsi = 50,
    L2hlt = 51,
    Bade = 52,
    Badr = 53,
    Xfull = 54,
    Noano = 55,
    Badrqc = 56,
    Badslt = 57,
    Bfont = 59,
    Nostr = 60,
    Nodata = 61,
    Time = 62,
    Nosr = 63,
    Nonet = 64,
    Nopkg = 65,
    Remote = 66,
    Nolink = 67,
    Adv = 68,
    Srmnt = 69,
    Comm = 70,
    Proto = 71,
    Multihop = 72,
    Dotdot = 73,
    Badmsg = 74,
    Overflow = 75,
    Notuniq = 76,
    Badfd = 77,
    Remchg = 78,
    Libacc = 79,
    Libbad = 80,
    Libscn = 81,
    Libmax = 82,
    Libexec = 83,
    Ilseq = 84,
    Restart = 85,
    Strpipe = 86,
    Users = 87,
    Notsock = 88,
    Destaddrreq = 89,
    Msgsize = 90,
    Prototype = 91,
    Noprotoopt = 92,
    Protonosupport = 93,
    Socktnosupport = 94,
    Opnotsupp = 95,
    Pfnosupport = 96,
    Afnosupport = 97,
    Addrinuse = 98,
    Addrnotavail = 99,
    Netdown = 100,
    Netunreach = 101,
    Netreset = 102,
    Connaborted = 103,
    Connreset = 104,
    Nobufs = 105,
    Isconn = 106,
    Notconn = 107,
    Shutdown = 108,
    Toomanyrefs = 109,
    Timedout = 110,
    Connrefused = 111,
    Hostdown = 112,
    Hostunreach = 113,
    Already = 114,
    Inprogress = 115,
    Stale = 116,
    Uclean = 117,
    Notnam = 118,
    Navail = 119,
    Isnam = 120,
    Remoteio = 121,
    Dquot = 122,
    Nomedium = 123,
    Mediumtype = 124,
    Canceled = 125,
    Nokey = 126,
    Keyexpired = 127,
    Keyrevoked = 128,
    Keyrejected = 129,
    Ownerdead = 130,
    Notrecoverable = 131,
    Rfkill = 132,
    Hwpoison = 133,
    Ftype = 134,
    Restartsys = 512,
    Restartnointr = 513,
    Restartnohand = 514,
    Noioctlcmd = 515,
    RestartRestartblock = 516,
    ProbeDefer = 517,
    Openstale = 518,
    Noparam = 519,
    Badhandle = 521,
    Notsync = 522,
    Badcookie = 523,
    Notsupp = 524,
    Toosmall = 525,
    Serverfault = 526,
    Badtype = 527,
    Jukebox = 528,
    Iocbqueued = 529,
    Recallconflict = 530,
    Nograce = 531,
}

/// Linux `EWOULDBLOCK` aliases `EAGAIN`.
pub const EWOULDBLOCK: Errno = Errno::Again;
/// Linux `EDEADLOCK` aliases `EDEADLK`.
pub const EDEADLOCK: Errno = Errno::Deadlk;
/// Linux `EFSBADCRC` aliases `EBADMSG`.
pub const EFSBADCRC: Errno = Errno::Badmsg;
/// Linux `EFSCORRUPTED` aliases `EUCLEAN`.
pub const EFSCORRUPTED: Errno = Errno::Uclean;

impl Errno {
    /// Positive Linux errno number (`EPERM == 1`).
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Kernel return convention: negated errno (`-EINVAL`).
    #[must_use]
    pub const fn kernel_code(self) -> i32 {
        -(self as i32)
    }

    /// True for kernel-internal codes that must not be returned to userspace.
    #[must_use]
    pub const fn is_kernel_internal(self) -> bool {
        self.code() >= 512
    }

    /// Linux `E*` name, without the leading minus.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Perm => "EPERM",
            Self::Noent => "ENOENT",
            Self::Srch => "ESRCH",
            Self::Intr => "EINTR",
            Self::Io => "EIO",
            Self::Nxio => "ENXIO",
            Self::TooBig => "E2BIG",
            Self::Noexec => "ENOEXEC",
            Self::Badf => "EBADF",
            Self::Child => "ECHILD",
            Self::Again => "EAGAIN",
            Self::Nomem => "ENOMEM",
            Self::Acces => "EACCES",
            Self::Fault => "EFAULT",
            Self::Notblk => "ENOTBLK",
            Self::Busy => "EBUSY",
            Self::Exist => "EEXIST",
            Self::Xdev => "EXDEV",
            Self::Nodev => "ENODEV",
            Self::Notdir => "ENOTDIR",
            Self::Isdir => "EISDIR",
            Self::Inval => "EINVAL",
            Self::Nfile => "ENFILE",
            Self::Mfile => "EMFILE",
            Self::Nottty => "ENOTTY",
            Self::Txtbsy => "ETXTBSY",
            Self::Fbig => "EFBIG",
            Self::Nospc => "ENOSPC",
            Self::Spipe => "ESPIPE",
            Self::Rofs => "EROFS",
            Self::Mlink => "EMLINK",
            Self::Pipe => "EPIPE",
            Self::Dom => "EDOM",
            Self::Range => "ERANGE",
            Self::Deadlk => "EDEADLK",
            Self::Nametoolong => "ENAMETOOLONG",
            Self::Nolck => "ENOLCK",
            Self::Nosys => "ENOSYS",
            Self::Notempty => "ENOTEMPTY",
            Self::Loop => "ELOOP",
            Self::Nomsg => "ENOMSG",
            Self::Idrm => "EIDRM",
            Self::Chrng => "ECHRNG",
            Self::L2nsync => "EL2NSYNC",
            Self::L3hlt => "EL3HLT",
            Self::L3rst => "EL3RST",
            Self::Lnrng => "ELNRNG",
            Self::Unatch => "EUNATCH",
            Self::Nocsi => "ENOCSI",
            Self::L2hlt => "EL2HLT",
            Self::Bade => "EBADE",
            Self::Badr => "EBADR",
            Self::Xfull => "EXFULL",
            Self::Noano => "ENOANO",
            Self::Badrqc => "EBADRQC",
            Self::Badslt => "EBADSLT",
            Self::Bfont => "EBFONT",
            Self::Nostr => "ENOSTR",
            Self::Nodata => "ENODATA",
            Self::Time => "ETIME",
            Self::Nosr => "ENOSR",
            Self::Nonet => "ENONET",
            Self::Nopkg => "ENOPKG",
            Self::Remote => "EREMOTE",
            Self::Nolink => "ENOLINK",
            Self::Adv => "EADV",
            Self::Srmnt => "ESRMNT",
            Self::Comm => "ECOMM",
            Self::Proto => "EPROTO",
            Self::Multihop => "EMULTIHOP",
            Self::Dotdot => "EDOTDOT",
            Self::Badmsg => "EBADMSG",
            Self::Overflow => "EOVERFLOW",
            Self::Notuniq => "ENOTUNIQ",
            Self::Badfd => "EBADFD",
            Self::Remchg => "EREMCHG",
            Self::Libacc => "ELIBACC",
            Self::Libbad => "ELIBBAD",
            Self::Libscn => "ELIBSCN",
            Self::Libmax => "ELIBMAX",
            Self::Libexec => "ELIBEXEC",
            Self::Ilseq => "EILSEQ",
            Self::Restart => "ERESTART",
            Self::Strpipe => "ESTRPIPE",
            Self::Users => "EUSERS",
            Self::Notsock => "ENOTSOCK",
            Self::Destaddrreq => "EDESTADDRREQ",
            Self::Msgsize => "EMSGSIZE",
            Self::Prototype => "EPROTOTYPE",
            Self::Noprotoopt => "ENOPROTOOPT",
            Self::Protonosupport => "EPROTONOSUPPORT",
            Self::Socktnosupport => "ESOCKTNOSUPPORT",
            Self::Opnotsupp => "EOPNOTSUPP",
            Self::Pfnosupport => "EPFNOSUPPORT",
            Self::Afnosupport => "EAFNOSUPPORT",
            Self::Addrinuse => "EADDRINUSE",
            Self::Addrnotavail => "EADDRNOTAVAIL",
            Self::Netdown => "ENETDOWN",
            Self::Netunreach => "ENETUNREACH",
            Self::Netreset => "ENETRESET",
            Self::Connaborted => "ECONNABORTED",
            Self::Connreset => "ECONNRESET",
            Self::Nobufs => "ENOBUFS",
            Self::Isconn => "EISCONN",
            Self::Notconn => "ENOTCONN",
            Self::Shutdown => "ESHUTDOWN",
            Self::Toomanyrefs => "ETOOMANYREFS",
            Self::Timedout => "ETIMEDOUT",
            Self::Connrefused => "ECONNREFUSED",
            Self::Hostdown => "EHOSTDOWN",
            Self::Hostunreach => "EHOSTUNREACH",
            Self::Already => "EALREADY",
            Self::Inprogress => "EINPROGRESS",
            Self::Stale => "ESTALE",
            Self::Uclean => "EUCLEAN",
            Self::Notnam => "ENOTNAM",
            Self::Navail => "ENAVAIL",
            Self::Isnam => "EISNAM",
            Self::Remoteio => "EREMOTEIO",
            Self::Dquot => "EDQUOT",
            Self::Nomedium => "ENOMEDIUM",
            Self::Mediumtype => "EMEDIUMTYPE",
            Self::Canceled => "ECANCELED",
            Self::Nokey => "ENOKEY",
            Self::Keyexpired => "EKEYEXPIRED",
            Self::Keyrevoked => "EKEYREVOKED",
            Self::Keyrejected => "EKEYREJECTED",
            Self::Ownerdead => "EOWNERDEAD",
            Self::Notrecoverable => "ENOTRECOVERABLE",
            Self::Rfkill => "ERFKILL",
            Self::Hwpoison => "EHWPOISON",
            Self::Ftype => "EFTYPE",
            Self::Restartsys => "ERESTARTSYS",
            Self::Restartnointr => "ERESTARTNOINTR",
            Self::Restartnohand => "ERESTARTNOHAND",
            Self::Noioctlcmd => "ENOIOCTLCMD",
            Self::RestartRestartblock => "ERESTART_RESTARTBLOCK",
            Self::ProbeDefer => "EPROBE_DEFER",
            Self::Openstale => "EOPENSTALE",
            Self::Noparam => "ENOPARAM",
            Self::Badhandle => "EBADHANDLE",
            Self::Notsync => "ENOTSYNC",
            Self::Badcookie => "EBADCOOKIE",
            Self::Notsupp => "ENOTSUPP",
            Self::Toosmall => "ETOOSMALL",
            Self::Serverfault => "ESERVERFAULT",
            Self::Badtype => "EBADTYPE",
            Self::Jukebox => "EJUKEBOX",
            Self::Iocbqueued => "EIOCBQUEUED",
            Self::Recallconflict => "ERECALLCONFLICT",
            Self::Nograce => "ENOGRACE",
        }
    }

    /// Parse a positive Linux errno number. Unknown and unused numbers return `None`.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Perm),
            2 => Some(Self::Noent),
            3 => Some(Self::Srch),
            4 => Some(Self::Intr),
            5 => Some(Self::Io),
            6 => Some(Self::Nxio),
            7 => Some(Self::TooBig),
            8 => Some(Self::Noexec),
            9 => Some(Self::Badf),
            10 => Some(Self::Child),
            11 => Some(Self::Again),
            12 => Some(Self::Nomem),
            13 => Some(Self::Acces),
            14 => Some(Self::Fault),
            15 => Some(Self::Notblk),
            16 => Some(Self::Busy),
            17 => Some(Self::Exist),
            18 => Some(Self::Xdev),
            19 => Some(Self::Nodev),
            20 => Some(Self::Notdir),
            21 => Some(Self::Isdir),
            22 => Some(Self::Inval),
            23 => Some(Self::Nfile),
            24 => Some(Self::Mfile),
            25 => Some(Self::Nottty),
            26 => Some(Self::Txtbsy),
            27 => Some(Self::Fbig),
            28 => Some(Self::Nospc),
            29 => Some(Self::Spipe),
            30 => Some(Self::Rofs),
            31 => Some(Self::Mlink),
            32 => Some(Self::Pipe),
            33 => Some(Self::Dom),
            34 => Some(Self::Range),
            35 => Some(Self::Deadlk),
            36 => Some(Self::Nametoolong),
            37 => Some(Self::Nolck),
            38 => Some(Self::Nosys),
            39 => Some(Self::Notempty),
            40 => Some(Self::Loop),
            42 => Some(Self::Nomsg),
            43 => Some(Self::Idrm),
            44 => Some(Self::Chrng),
            45 => Some(Self::L2nsync),
            46 => Some(Self::L3hlt),
            47 => Some(Self::L3rst),
            48 => Some(Self::Lnrng),
            49 => Some(Self::Unatch),
            50 => Some(Self::Nocsi),
            51 => Some(Self::L2hlt),
            52 => Some(Self::Bade),
            53 => Some(Self::Badr),
            54 => Some(Self::Xfull),
            55 => Some(Self::Noano),
            56 => Some(Self::Badrqc),
            57 => Some(Self::Badslt),
            59 => Some(Self::Bfont),
            60 => Some(Self::Nostr),
            61 => Some(Self::Nodata),
            62 => Some(Self::Time),
            63 => Some(Self::Nosr),
            64 => Some(Self::Nonet),
            65 => Some(Self::Nopkg),
            66 => Some(Self::Remote),
            67 => Some(Self::Nolink),
            68 => Some(Self::Adv),
            69 => Some(Self::Srmnt),
            70 => Some(Self::Comm),
            71 => Some(Self::Proto),
            72 => Some(Self::Multihop),
            73 => Some(Self::Dotdot),
            74 => Some(Self::Badmsg),
            75 => Some(Self::Overflow),
            76 => Some(Self::Notuniq),
            77 => Some(Self::Badfd),
            78 => Some(Self::Remchg),
            79 => Some(Self::Libacc),
            80 => Some(Self::Libbad),
            81 => Some(Self::Libscn),
            82 => Some(Self::Libmax),
            83 => Some(Self::Libexec),
            84 => Some(Self::Ilseq),
            85 => Some(Self::Restart),
            86 => Some(Self::Strpipe),
            87 => Some(Self::Users),
            88 => Some(Self::Notsock),
            89 => Some(Self::Destaddrreq),
            90 => Some(Self::Msgsize),
            91 => Some(Self::Prototype),
            92 => Some(Self::Noprotoopt),
            93 => Some(Self::Protonosupport),
            94 => Some(Self::Socktnosupport),
            95 => Some(Self::Opnotsupp),
            96 => Some(Self::Pfnosupport),
            97 => Some(Self::Afnosupport),
            98 => Some(Self::Addrinuse),
            99 => Some(Self::Addrnotavail),
            100 => Some(Self::Netdown),
            101 => Some(Self::Netunreach),
            102 => Some(Self::Netreset),
            103 => Some(Self::Connaborted),
            104 => Some(Self::Connreset),
            105 => Some(Self::Nobufs),
            106 => Some(Self::Isconn),
            107 => Some(Self::Notconn),
            108 => Some(Self::Shutdown),
            109 => Some(Self::Toomanyrefs),
            110 => Some(Self::Timedout),
            111 => Some(Self::Connrefused),
            112 => Some(Self::Hostdown),
            113 => Some(Self::Hostunreach),
            114 => Some(Self::Already),
            115 => Some(Self::Inprogress),
            116 => Some(Self::Stale),
            117 => Some(Self::Uclean),
            118 => Some(Self::Notnam),
            119 => Some(Self::Navail),
            120 => Some(Self::Isnam),
            121 => Some(Self::Remoteio),
            122 => Some(Self::Dquot),
            123 => Some(Self::Nomedium),
            124 => Some(Self::Mediumtype),
            125 => Some(Self::Canceled),
            126 => Some(Self::Nokey),
            127 => Some(Self::Keyexpired),
            128 => Some(Self::Keyrevoked),
            129 => Some(Self::Keyrejected),
            130 => Some(Self::Ownerdead),
            131 => Some(Self::Notrecoverable),
            132 => Some(Self::Rfkill),
            133 => Some(Self::Hwpoison),
            134 => Some(Self::Ftype),
            512 => Some(Self::Restartsys),
            513 => Some(Self::Restartnointr),
            514 => Some(Self::Restartnohand),
            515 => Some(Self::Noioctlcmd),
            516 => Some(Self::RestartRestartblock),
            517 => Some(Self::ProbeDefer),
            518 => Some(Self::Openstale),
            519 => Some(Self::Noparam),
            521 => Some(Self::Badhandle),
            522 => Some(Self::Notsync),
            523 => Some(Self::Badcookie),
            524 => Some(Self::Notsupp),
            525 => Some(Self::Toosmall),
            526 => Some(Self::Serverfault),
            527 => Some(Self::Badtype),
            528 => Some(Self::Jukebox),
            529 => Some(Self::Iocbqueued),
            530 => Some(Self::Recallconflict),
            531 => Some(Self::Nograce),
            _ => None,
        }
    }

    /// Parse a kernel-style negative return (`-EINVAL` -> `Errno::Inval`).
    #[must_use]
    pub const fn from_kernel_code(code: i32) -> Option<Self> {
        if code >= 0 {
            None
        } else {
            Self::from_code(code.unsigned_abs())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_codes_match_linux_headers() {
        assert_eq!(Errno::Perm.code(), 1);
        assert_eq!(Errno::Inval.code(), 22);
        assert_eq!(Errno::Nosys.code(), 38);
        assert_eq!(Errno::Ftype.code(), 134);
        assert_eq!(Errno::Inval.kernel_code(), -22);
        assert_eq!(Errno::from_kernel_code(-22), Some(Errno::Inval));
        assert_eq!(Errno::from_kernel_code(22), None);
    }

    #[test]
    fn aliases_share_canonical_codes() {
        assert_eq!(EWOULDBLOCK, Errno::Again);
        assert_eq!(EDEADLOCK, Errno::Deadlk);
        assert_eq!(EFSBADCRC, Errno::Badmsg);
        assert_eq!(EFSCORRUPTED, Errno::Uclean);
        assert_eq!(Errno::from_code(11), Some(Errno::Again));
    }

    #[test]
    fn unused_and_unknown_codes_are_rejected() {
        assert_eq!(Errno::from_code(0), None);
        assert_eq!(Errno::from_code(41), None);
        assert_eq!(Errno::from_code(58), None);
        assert_eq!(Errno::from_code(520), None);
        assert_eq!(Errno::from_code(999), None);
    }

    #[test]
    fn kernel_internal_codes_are_flagged() {
        assert!(!Errno::Inval.is_kernel_internal());
        assert!(Errno::Restartsys.is_kernel_internal());
        assert_eq!(Errno::ProbeDefer.code(), 517);
        assert_eq!(Errno::from_code(517), Some(Errno::ProbeDefer));
        assert_eq!(Errno::Nograce.name(), "ENOGRACE");
    }

    #[test]
    fn every_known_code_round_trips() {
        for code in 1..=134 {
            if let Some(err) = Errno::from_code(code) {
                assert_eq!(err.code(), code);
                assert_eq!(Errno::from_kernel_code(err.kernel_code()), Some(err));
            }
        }
        for code in 512..=531 {
            if let Some(err) = Errno::from_code(code) {
                assert_eq!(err.code(), code);
            }
        }
    }
}
