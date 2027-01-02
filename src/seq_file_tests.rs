use super::*;
use crate::errno::Errno;
use crate::vsprintf::PrintfArg;

#[test]
fn seq_write_keeps_a_spare_byte() {
    let mut buf = [0u8; 8];
    let mut seq = SeqFile::new(&mut buf);

    assert_eq!(seq.write(b"hello"), 0);
    assert_eq!(seq.count(), 5);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.written(), b"hello");

    assert_eq!(seq.write(b"xy"), 0);
    assert_eq!(seq.written(), b"helloxy");
    assert!(!seq.has_overflowed());

    assert_eq!(seq.write(b"z"), -1);
    assert!(seq.has_overflowed());
    assert_eq!(seq.count(), 8);
    assert_eq!(&seq.written()[..7], b"helloxy");
}

#[test]
fn seq_putc_fills_the_last_byte() {
    let mut buf = [0u8; 4];
    let mut seq = SeqFile::new(&mut buf);

    seq.putc(b'a');
    seq.putc(b'b');
    seq.putc(b'c');
    assert_eq!(seq.written(), b"abc");
    assert!(!seq.has_overflowed());

    seq.putc(b'd');
    assert_eq!(seq.written(), b"abcd");
    assert!(seq.has_overflowed());

    seq.putc(b'e');
    assert_eq!(seq.written(), b"abcd");
    assert_eq!(seq.count(), 4);
}

#[test]
fn seq_puts_writes_the_string_without_nul() {
    let mut buf = [0u8; 8];
    let mut seq = SeqFile::new(&mut buf);

    seq.puts(b"hi\0ignored");
    assert_eq!(seq.written(), b"hi");
    seq.puts(b"!");
    assert_eq!(seq.written(), b"hi!");
    assert!(!seq.has_overflowed());

    seq.puts(b"toolong");
    assert!(seq.has_overflowed());
}

#[test]
fn seq_printf_formats_and_overflows() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);

    seq.printf(b"%s %d\0", &[PrintfArg::Str(b"n\0"), PrintfArg::Int(7)]);
    assert_eq!(seq.written(), b"n 7");
    assert!(!seq.has_overflowed());

    seq.printf(b"%s\0", &[PrintfArg::Str(b"0123456789abcdef\0")]);
    assert!(seq.has_overflowed());
    assert_eq!(seq.count(), 16);
}

#[test]
fn seq_pad_fills_to_setwidth() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);

    seq.setwidth(8);
    seq.puts(b"hi");
    seq.pad(b'|');
    assert_eq!(seq.written(), b"hi      |");
    assert!(!seq.has_overflowed());

    seq.setwidth(4);
    seq.puts(b"abcd");
    seq.pad(0);
    assert_eq!(seq.written(), b"hi      |abcd");
}

#[test]
fn seq_escape_octal_escapes_listed_bytes() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);

    seq.escape(b"a b\0", b" ");
    assert_eq!(seq.written(), b"a\\040b");
    assert!(!seq.has_overflowed());

    seq.escape(b"\n\0", b"\n");
    assert_eq!(seq.written(), b"a\\040b\\012");
}

#[test]
fn seq_put_decimal_and_hex_match_seq_file() {
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);

    seq.put_decimal_ull(b" ", 42);
    assert_eq!(seq.written(), b" 42");

    seq.put_decimal_ull_width(b"", 7, 3);
    assert_eq!(seq.written(), b" 42  7");

    seq.put_decimal_ll(b",", -15);
    assert_eq!(seq.written(), b" 42  7,-15");

    seq.put_hex_ll(b" ", 0x2a, 8);
    assert_eq!(seq.written(), b" 42  7,-15 0000002a");
    assert!(!seq.has_overflowed());
}

#[test]
fn seq_bprintf_matches_printf() {
    let mut bin = [0u32; 8];
    let words = crate::bprintf::vbin_printf(
        &mut bin,
        b"%s %d\0",
        &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
    );
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);
    seq.bprintf(b"%s %d\0", &bin[..words]);
    assert_eq!(seq.written(), b"hello 7");
    assert!(!seq.has_overflowed());
}

#[test]
fn seq_path_writes_caller_path() {
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);
    assert_eq!(seq.path(b"/tmp/file\0", b"\n"), 9);
    assert_eq!(seq.written(), b"/tmp/file");

    let mut tiny = [0u8; 8];
    let mut seq = SeqFile::new(&mut tiny);
    assert_eq!(seq.path(b"/seq_file_path_name\0", b"\n"), -1);
    assert!(seq.has_overflowed());
}

#[test]
fn seq_dentry_writes_caller_path() {
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);
    assert_eq!(seq.dentry(b"/fs/file\0", b"\n"), 8);
    assert_eq!(seq.written(), b"/fs/file");

    let mut escaped = [0u8; 32];
    let mut seq = SeqFile::new(&mut escaped);
    assert_eq!(seq.dentry(b"/a b\0", b" "), 7);
    assert_eq!(seq.written(), b"/a\\040b");

    let mut tiny = [0u8; 8];
    let mut seq = SeqFile::new(&mut tiny);
    assert_eq!(seq.dentry(b"/seq_file_dentry_name\0", b"\n"), -1);
    assert!(seq.has_overflowed());
}

#[test]
fn single_start_and_next_cover_one_record() {
    assert_eq!(single_start(0), Some(SeqStartToken));
    assert_eq!(single_start(1), None);

    let mut pos = 0i64;
    assert_eq!(single_next(&mut pos), None);
    assert_eq!(pos, 1);
    assert_eq!(single_start(pos), None);
}

#[test]
fn seq_read_copies_already_buffered_bytes() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);
    seq.puts(b"hello");
    assert_eq!(seq.unread(), b"hello");

    let mut out = [0u8; 8];
    let mut pos = 0i64;
    assert_eq!(seq.read(&mut out, &mut pos).unwrap(), 5);
    assert_eq!(&out[..5], b"hello");
    assert_eq!(pos, 5);
    assert_eq!(seq.count(), 0);

    let mut empty = [0u8; 4];
    assert_eq!(seq.read(&mut empty, &mut pos).unwrap(), 0);
    assert_eq!(seq.read(&mut [], &mut pos).unwrap(), 0);
}

#[test]
fn seq_read_partial_then_remainder() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);
    seq.puts(b"hello");

    let mut first = [0u8; 2];
    let mut pos = 0i64;
    assert_eq!(seq.read(&mut first, &mut pos).unwrap(), 2);
    assert_eq!(&first, b"he");
    assert_eq!(seq.unread(), b"llo");
    assert_eq!(pos, 2);

    let mut rest = [0u8; 8];
    assert_eq!(seq.read(&mut rest, &mut pos).unwrap(), 3);
    assert_eq!(&rest[..3], b"llo");
    assert_eq!(pos, 5);
    assert_eq!(seq.count(), 0);
}

#[test]
fn seq_lseek_repositions_buffered_bytes() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);
    seq.puts(b"hello");

    let mut f_pos = 0i64;
    assert_eq!(seq.lseek(2, SEEK_SET, &mut f_pos).unwrap(), 2);
    assert_eq!(f_pos, 2);
    assert_eq!(seq.unread(), b"llo");

    let mut out = [0u8; 8];
    let mut pos = f_pos;
    assert_eq!(seq.read(&mut out, &mut pos).unwrap(), 3);
    assert_eq!(&out[..3], b"llo");

    assert_eq!(seq.lseek(0, SEEK_SET, &mut f_pos).unwrap(), 0);
    assert_eq!(seq.unread(), b"hello");

    f_pos = 2;
    assert_eq!(seq.lseek(-1, SEEK_CUR, &mut f_pos).unwrap(), 1);
    assert_eq!(seq.unread(), b"ello");

    assert_eq!(
        seq.lseek(-1, SEEK_SET, &mut f_pos).unwrap_err(),
        Errno::Inval
    );
    assert_eq!(seq.lseek(0, 2, &mut f_pos).unwrap_err(), Errno::Inval);

    assert_eq!(seq.lseek(9, SEEK_SET, &mut f_pos).unwrap(), 9);
    assert_eq!(seq.unread(), b"");
    let mut empty = [0u8; 4];
    let mut past = 9i64;
    assert_eq!(seq.read(&mut empty, &mut past).unwrap(), 0);

    assert_eq!(seq.lseek(0, SEEK_SET, &mut f_pos).unwrap(), 0);
    assert_eq!(seq.unread(), b"hello");
}

struct RecordShow {
    records: [&'static [u8]; 3],
}

impl SeqShow for RecordShow {
    type Item = usize;

    fn start(&mut self, index: &mut i64) -> Option<Self::Item> {
        if *index < 0 || (*index as usize) >= self.records.len() {
            None
        } else {
            Some(*index as usize)
        }
    }

    fn next(&mut self, item: Self::Item, index: &mut i64) -> Option<Self::Item> {
        *index += 1;
        let next = item + 1;
        if next < self.records.len() {
            Some(next)
        } else {
            None
        }
    }

    fn show(&mut self, m: &mut SeqFile<'_>, item: &Self::Item) -> i32 {
        m.puts(self.records[*item]);
        0
    }
}

#[test]
fn seq_read_fills_from_show_callback() {
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);
    let mut ops = RecordShow {
        records: [b"a\n", b"b\n", b"c\n"],
    };
    let mut out = [0u8; 16];
    let mut pos = 0i64;
    assert_eq!(seq.read_with(&mut out, &mut pos, &mut ops).unwrap(), 6);
    assert_eq!(&out[..6], b"a\nb\nc\n");
    assert_eq!(pos, 6);

    let mut empty = [0u8; 4];
    assert_eq!(seq.read_with(&mut empty, &mut pos, &mut ops).unwrap(), 0);
}

#[test]
fn seq_read_show_partial_then_remainder() {
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);
    let mut ops = RecordShow {
        records: [b"a\n", b"b\n", b"c\n"],
    };
    let mut first = [0u8; 3];
    let mut pos = 0i64;
    assert_eq!(seq.read_with(&mut first, &mut pos, &mut ops).unwrap(), 3);
    assert_eq!(&first, b"a\nb");
    assert_eq!(pos, 3);

    let mut rest = [0u8; 8];
    assert_eq!(seq.read_with(&mut rest, &mut pos, &mut ops).unwrap(), 3);
    assert_eq!(&rest[..3], b"\nc\n");
    assert_eq!(pos, 6);
}

#[test]
fn seq_lseek_walks_records_through_show() {
    let mut buf = [0u8; 32];
    let mut seq = SeqFile::new(&mut buf);
    let mut ops = RecordShow {
        records: [b"a\n", b"b\n", b"c\n"],
    };
    let mut out = [0u8; 16];
    let mut pos = 0i64;
    assert_eq!(seq.read_with(&mut out, &mut pos, &mut ops).unwrap(), 6);
    assert_eq!(&out[..6], b"a\nb\nc\n");

    let mut f_pos = pos;
    assert_eq!(
        seq.lseek_with(3, SEEK_SET, &mut f_pos, &mut ops).unwrap(),
        3
    );
    assert_eq!(f_pos, 3);
    assert_eq!(seq.unread(), b"\n");

    let mut mid = [0u8; 8];
    let mut read_pos = f_pos;
    assert_eq!(seq.read_with(&mut mid, &mut read_pos, &mut ops).unwrap(), 3);
    assert_eq!(&mid[..3], b"\nc\n");
    assert_eq!(read_pos, 6);

    f_pos = 6;
    assert_eq!(
        seq.lseek_with(-3, SEEK_CUR, &mut f_pos, &mut ops).unwrap(),
        3
    );
    assert_eq!(seq.unread(), b"\n");

    assert_eq!(
        seq.lseek_with(0, SEEK_SET, &mut f_pos, &mut ops).unwrap(),
        0
    );
    let mut start = [0u8; 16];
    let mut start_pos = 0i64;
    assert_eq!(
        seq.read_with(&mut start, &mut start_pos, &mut ops).unwrap(),
        6
    );
    assert_eq!(&start[..6], b"a\nb\nc\n");

    assert_eq!(
        seq.lseek_with(-1, SEEK_SET, &mut f_pos, &mut ops)
            .unwrap_err(),
        Errno::Inval
    );
    assert_eq!(
        seq.lseek_with(0, 2, &mut f_pos, &mut ops).unwrap_err(),
        Errno::Inval
    );

    assert_eq!(
        seq.lseek_with(9, SEEK_SET, &mut f_pos, &mut ops).unwrap(),
        9
    );
    assert_eq!(seq.unread(), b"");
    let mut empty = [0u8; 4];
    let mut past = 9i64;
    assert_eq!(seq.read_with(&mut empty, &mut past, &mut ops).unwrap(), 0);
}

#[test]
fn seq_hex_dump_writes_offset_rows() {
    let data = [
        0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f,
    ];
    let mut buf = [0u8; 96];
    let mut seq = SeqFile::new(&mut buf);
    seq.hex_dump(
        b"\0",
        crate::hex::DUMP_PREFIX_OFFSET,
        16,
        1,
        &data,
        16,
        true,
        0,
    );
    assert_eq!(
        seq.written(),
        b"00000000: 40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f  @ABCDEFGHIJKLMNO\n"
    );
    assert!(!seq.has_overflowed());

    let mut tiny = [0u8; 8];
    let mut seq = SeqFile::new(&mut tiny);
    seq.hex_dump(
        b"\0",
        crate::hex::DUMP_PREFIX_NONE,
        16,
        1,
        &data,
        4,
        false,
        0,
    );
    assert!(seq.has_overflowed());
}

#[test]
fn seq_list_start_and_next_walk_positions() {
    let mut nodes = [
        crate::list::ListNode::new(10u32),
        crate::list::ListNode::new(20),
        crate::list::ListNode::new(30),
    ];
    let mut head = crate::list::ListHead::new();
    crate::list::list_add_tail(&mut nodes, &mut head, 0).unwrap();
    crate::list::list_add_tail(&mut nodes, &mut head, 1).unwrap();
    crate::list::list_add_tail(&mut nodes, &mut head, 2).unwrap();

    assert_eq!(seq_list_start(&nodes, head, 0).unwrap(), Some(0));
    assert_eq!(seq_list_start(&nodes, head, 1).unwrap(), Some(1));
    assert_eq!(seq_list_start(&nodes, head, 2).unwrap(), Some(2));
    assert_eq!(seq_list_start(&nodes, head, 3).unwrap(), None);

    let mut pos = 0i64;
    let first = seq_list_start(&nodes, head, pos).unwrap().unwrap();
    assert_eq!(
        seq_list_next(&nodes, head, SeqListIter::Node(first), &mut pos).unwrap(),
        Some(1)
    );
    assert_eq!(pos, 1);
    assert_eq!(
        seq_list_next(&nodes, head, SeqListIter::Node(1), &mut pos).unwrap(),
        Some(2)
    );
    assert_eq!(
        seq_list_next(&nodes, head, SeqListIter::Node(2), &mut pos).unwrap(),
        None
    );
    assert_eq!(pos, 3);

    assert_eq!(
        seq_list_start_head(&nodes, head, 0).unwrap(),
        Some(SeqListIter::Head)
    );
    let mut head_pos = 0i64;
    assert_eq!(
        seq_list_next(&nodes, head, SeqListIter::Head, &mut head_pos).unwrap(),
        Some(0)
    );
    assert_eq!(
        seq_list_start_head(&nodes, head, 1).unwrap(),
        Some(SeqListIter::Node(0))
    );
}

#[test]
fn seq_hlist_start_and_next_walk_positions() {
    let mut nodes = [
        crate::hlist::HlistNode::new(10u32),
        crate::hlist::HlistNode::new(20),
        crate::hlist::HlistNode::new(30),
    ];
    let mut head = crate::hlist::HlistHead::new();
    crate::hlist::hlist_add_head(&mut nodes, &mut head, 0).unwrap();
    crate::hlist::hlist_add_head(&mut nodes, &mut head, 1).unwrap();
    crate::hlist::hlist_add_head(&mut nodes, &mut head, 2).unwrap();

    assert_eq!(seq_hlist_start(&nodes, head, 0).unwrap(), Some(2));
    assert_eq!(seq_hlist_start(&nodes, head, 1).unwrap(), Some(1));
    assert_eq!(seq_hlist_start(&nodes, head, 2).unwrap(), Some(0));
    assert_eq!(seq_hlist_start(&nodes, head, 3).unwrap(), None);

    let mut pos = 0i64;
    assert_eq!(
        seq_hlist_start_head(&nodes, head, 0).unwrap(),
        Some(SeqHlistIter::StartToken)
    );
    assert_eq!(
        seq_hlist_next(&nodes, head, SeqHlistIter::StartToken, &mut pos).unwrap(),
        Some(2)
    );
    assert_eq!(pos, 1);
    assert_eq!(
        seq_hlist_next(&nodes, head, SeqHlistIter::Node(2), &mut pos).unwrap(),
        Some(1)
    );
    assert_eq!(
        seq_hlist_next(&nodes, head, SeqHlistIter::Node(1), &mut pos).unwrap(),
        Some(0)
    );
    assert_eq!(
        seq_hlist_next(&nodes, head, SeqHlistIter::Node(0), &mut pos).unwrap(),
        None
    );
}

#[test]
fn seq_list_and_hlist_rcu_walks_match_single_threaded() {
    let mut nodes = [
        crate::list::ListNode::new(10u32),
        crate::list::ListNode::new(20),
        crate::list::ListNode::new(30),
    ];
    let mut head = crate::list::ListHead::new();
    crate::list::list_add_tail(&mut nodes, &mut head, 0).unwrap();
    crate::list::list_add_tail(&mut nodes, &mut head, 1).unwrap();
    crate::list::list_add_tail(&mut nodes, &mut head, 2).unwrap();

    assert_eq!(
        seq_list_start_rcu(&nodes, head, 1).unwrap(),
        seq_list_start(&nodes, head, 1).unwrap()
    );
    assert_eq!(
        seq_list_start_head_rcu(&nodes, head, 0).unwrap(),
        Some(SeqListIter::Head)
    );
    let mut pos = 0i64;
    assert_eq!(
        seq_list_next_rcu(&nodes, head, SeqListIter::Head, &mut pos).unwrap(),
        Some(0)
    );
    assert_eq!(pos, 1);
    assert_eq!(
        seq_list_next_rcu(&nodes, head, SeqListIter::Node(0), &mut pos).unwrap(),
        Some(1)
    );

    let mut hnodes = [
        crate::hlist::HlistNode::new(10u32),
        crate::hlist::HlistNode::new(20),
        crate::hlist::HlistNode::new(30),
    ];
    let mut hhead = crate::hlist::HlistHead::new();
    crate::hlist::hlist_add_head(&mut hnodes, &mut hhead, 0).unwrap();
    crate::hlist::hlist_add_head(&mut hnodes, &mut hhead, 1).unwrap();
    crate::hlist::hlist_add_head(&mut hnodes, &mut hhead, 2).unwrap();

    assert_eq!(
        seq_hlist_start_rcu(&hnodes, hhead, 0).unwrap(),
        seq_hlist_start(&hnodes, hhead, 0).unwrap()
    );
    assert_eq!(
        seq_hlist_start_head_rcu(&hnodes, hhead, 0).unwrap(),
        Some(SeqHlistIter::StartToken)
    );
    let mut hpos = 0i64;
    assert_eq!(
        seq_hlist_next_rcu(&hnodes, hhead, SeqHlistIter::StartToken, &mut hpos).unwrap(),
        Some(2)
    );
    assert_eq!(
        seq_hlist_next_rcu(&hnodes, hhead, SeqHlistIter::Node(2), &mut hpos).unwrap(),
        Some(1)
    );
}

#[test]
fn seq_hlist_percpu_walks_across_cpus() {
    let mut nodes = [
        crate::hlist::HlistNode::new(10u32),
        crate::hlist::HlistNode::new(20),
        crate::hlist::HlistNode::new(30),
    ];
    let mut heads = [
        crate::hlist::HlistHead::new(),
        crate::hlist::HlistHead::new(),
        crate::hlist::HlistHead::new(),
    ];
    crate::hlist::hlist_add_head(&mut nodes, &mut heads[0], 0).unwrap();
    crate::hlist::hlist_add_head(&mut nodes, &mut heads[0], 1).unwrap();
    crate::hlist::hlist_add_head(&mut nodes, &mut heads[2], 2).unwrap();

    let mut cpu = 0usize;
    assert_eq!(
        seq_hlist_start_percpu(&nodes, &heads, &mut cpu, 0).unwrap(),
        Some(1)
    );
    assert_eq!(cpu, 0);
    assert_eq!(
        seq_hlist_start_percpu(&nodes, &heads, &mut cpu, 1).unwrap(),
        Some(0)
    );
    assert_eq!(
        seq_hlist_start_percpu(&nodes, &heads, &mut cpu, 2).unwrap(),
        Some(2)
    );
    assert_eq!(cpu, 2);
    assert_eq!(
        seq_hlist_start_percpu(&nodes, &heads, &mut cpu, 3).unwrap(),
        None
    );
    assert_eq!(cpu, 3);

    cpu = 0;
    let mut pos = 0i64;
    assert_eq!(
        seq_hlist_next_percpu(&nodes, &heads, 1, &mut cpu, &mut pos).unwrap(),
        Some(0)
    );
    assert_eq!(pos, 1);
    assert_eq!(
        seq_hlist_next_percpu(&nodes, &heads, 0, &mut cpu, &mut pos).unwrap(),
        Some(2)
    );
    assert_eq!(cpu, 2);
    assert_eq!(
        seq_hlist_next_percpu(&nodes, &heads, 2, &mut cpu, &mut pos).unwrap(),
        None
    );
    assert_eq!(cpu, 3);
}

#[test]
fn seq_file_rejects_negative_ppos_and_guards_read_write_and_hex_edges() {
    let mut buf = [0u8; 8];
    let mut seq = SeqFile::new(&mut buf);
    let mut ops = RecordShow {
        records: [b"a\n", b"b\n", b"c\n"],
    };
    let mut out = [0u8; 8];
    let mut neg = -5i64;
    assert_eq!(
        seq.read_with(&mut out, &mut neg, &mut ops).unwrap_err(),
        Errno::Inval
    );
    assert_eq!(seq.read(&mut out, &mut neg).unwrap_err(), Errno::Inval);

    // Partial read followed by write must never cause OOB slice on subsequent read.
    let mut buf2 = [0u8; 8];
    let mut seq2 = SeqFile::new(&mut buf2);
    seq2.puts(b"hello");
    let mut pos = 0i64;
    let mut chunk = [0u8; 3];
    assert_eq!(seq2.read(&mut chunk, &mut pos).unwrap(), 3);
    assert_eq!(&chunk, b"hel");
    assert_eq!(seq2.write(b"12345"), 0);
    let mut rest = [0u8; 8];
    let n = seq2.read(&mut rest, &mut pos).unwrap();
    assert!(n <= 5);

    // put_hex_ll edge cases: width = u32::MAX, empty buffer, exact fit, width > 16.
    let mut hex_buf = [0u8; 24];
    let mut seq3 = SeqFile::new(&mut hex_buf);
    seq3.put_hex_ll(b"", 0x2a, 20);
    assert_eq!(seq3.written(), b"0000000000000000002a");
    assert!(!seq3.has_overflowed());
    seq3.put_hex_ll(b" ", 0x1, u32::MAX);
    assert!(seq3.has_overflowed());

    let mut zero_buf = [0u8; 0];
    let mut seq0 = SeqFile::new(&mut zero_buf);
    seq0.put_hex_ll(b",", 0, 0);
    assert!(seq0.has_overflowed());
}
