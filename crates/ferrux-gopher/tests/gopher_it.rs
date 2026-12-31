use ferrux_gopher::{GOPHER_PORT, GopherItem, encode_menu_line, parse_menu_line, parse_selector};
use ferrux_types::Errno;

#[test]
fn gopher_menu_and_selector_round_trips() {
    assert_eq!(GOPHER_PORT, 70);

    let items = [
        GopherItem {
            item_type: b'1',
            display: b"Docs",
            selector: b"/docs",
            host: b"gopher.example.com",
            port: 70,
        },
        GopherItem {
            item_type: b'0',
            display: b"README",
            selector: b"/README.txt",
            host: b"gopher.example.com",
            port: 70,
        },
        GopherItem {
            item_type: b'7',
            display: b"Search",
            selector: b"/search",
            host: b"gopher.example.com",
            port: 7070,
        },
        GopherItem {
            item_type: b'i',
            display: b"Welcome to Gopher",
            selector: b"",
            host: b"error.host",
            port: 1,
        },
    ];

    let mut buf = [0u8; 128];
    for item in items {
        let n = match encode_menu_line(&item, &mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode menu line"),
        };
        assert_eq!(parse_menu_line(buf.get(..n).unwrap_or(&[])), Ok(item));
    }

    assert_eq!(parse_selector(b"/docs\r\n"), Ok((b"/docs".as_slice(), None)));
    assert_eq!(
        parse_selector(b"/search\trust\r\n"),
        Ok((b"/search".as_slice(), Some(b"rust".as_slice())))
    );
    assert_eq!(parse_selector(b""), Ok((b"".as_slice(), None)));
}

#[test]
fn gopher_rejections_and_enomem() {
    // Missing tabs / extra tab / bad port / empty
    assert_eq!(parse_menu_line(b""), Err(Errno::Einval));
    assert_eq!(parse_menu_line(b"\tdisplay\t/s\th\t70\r\n"), Err(Errno::Einval));
    assert_eq!(parse_menu_line(b"0disp\t/sel\thost\r\n"), Err(Errno::Einval));
    assert_eq!(parse_menu_line(b"0disp\t/sel\thost\t70\textra\r\n"), Err(Errno::Einval));
    assert_eq!(parse_menu_line(b"0disp\t/sel\thost\tnotport\r\n"), Err(Errno::Einval));
    assert_eq!(parse_menu_line(b"0disp\t/sel\thost\t70000\r\n"), Err(Errno::Einval));

    // Selector rejections
    assert_eq!(parse_selector(b"/a\r/b\r\n"), Err(Errno::Einval));
    assert_eq!(parse_selector(b"/a\n/b\r\n"), Err(Errno::Einval));
    assert_eq!(parse_selector(b"/a\0/b\r\n"), Err(Errno::Einval));

    // Encode rejections & Enomem
    let mut buf = [0u8; 64];
    let bad = GopherItem {
        item_type: b'0',
        display: b"a\tb",
        selector: b"/s",
        host: b"h",
        port: 70,
    };
    assert_eq!(encode_menu_line(&bad, &mut buf), Err(Errno::Einval));

    let good = GopherItem {
        item_type: b'0',
        display: b"a",
        selector: b"/s",
        host: b"h",
        port: 70,
    };
    let mut tiny = [0u8; 4];
    assert_eq!(encode_menu_line(&good, &mut tiny), Err(Errno::Enomem));
}
