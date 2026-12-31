use ferrux_range::{
    ByteRangeSpec, ContentRange, ResolvedRange, format_content_range, parse_range_header,
    resolve_range,
};
use ferrux_types::Errno;

#[test]
fn range_parse_and_resolve() {
    let mut specs = [ByteRangeSpec::FromStart { start: 0 }; 4];
    let n = parse_range_header(b"bytes=0-499, 500-999, 1000-, -500", &mut specs)
        .expect("parse multi-range");
    assert_eq!(n, 4);
    assert_eq!(
        specs.get(..n).unwrap_or_default(),
        &[
            ByteRangeSpec::FromTo { start: 0, end: 499 },
            ByteRangeSpec::FromTo {
                start: 500,
                end: 999
            },
            ByteRangeSpec::FromStart { start: 1000 },
            ByteRangeSpec::Suffix { length: 500 },
        ]
    );

    // Clamping and normal resolution.
    assert_eq!(
        resolve_range(ByteRangeSpec::FromTo { start: 5, end: 999 }, 100),
        Some(ResolvedRange { start: 5, end: 99 })
    );
    assert_eq!(
        resolve_range(ByteRangeSpec::FromStart { start: 90 }, 100),
        Some(ResolvedRange { start: 90, end: 99 })
    );
    assert_eq!(
        resolve_range(ByteRangeSpec::Suffix { length: 20 }, 100),
        Some(ResolvedRange { start: 80, end: 99 })
    );
    assert_eq!(
        resolve_range(ByteRangeSpec::Suffix { length: 500 }, 100),
        Some(ResolvedRange { start: 0, end: 99 })
    );

    // Unsatisfiable cases.
    assert_eq!(resolve_range(ByteRangeSpec::FromStart { start: 0 }, 0), None);
    assert_eq!(resolve_range(ByteRangeSpec::Suffix { length: 10 }, 0), None);
    assert_eq!(
        resolve_range(ByteRangeSpec::FromTo { start: 100, end: 120 }, 100),
        None
    );
    assert_eq!(resolve_range(ByteRangeSpec::FromStart { start: 100 }, 100), None);
    assert_eq!(
        resolve_range(ByteRangeSpec::FromTo { start: 50, end: 10 }, 100),
        None
    );
    assert_eq!(resolve_range(ByteRangeSpec::Suffix { length: 0 }, 100), None);
}

#[test]
fn range_format_and_rejections() {
    let mut buf = [0u8; 64];

    let n = format_content_range(
        ContentRange::Bytes {
            start: 0,
            end: 499,
            complete_length: Some(1234),
        },
        &mut buf,
    )
    .expect("format known total");
    assert_eq!(buf.get(..n).unwrap_or_default(), b"bytes 0-499/1234");

    let n = format_content_range(
        ContentRange::Bytes {
            start: 500,
            end: 999,
            complete_length: None,
        },
        &mut buf,
    )
    .expect("format unknown total");
    assert_eq!(buf.get(..n).unwrap_or_default(), b"bytes 500-999/*");

    let n = format_content_range(ContentRange::Unsatisfied { complete_length: 42 }, &mut buf)
        .expect("format unsatisfied");
    assert_eq!(buf.get(..n).unwrap_or_default(), b"bytes */42");

    // Invalid Content-Range bounds.
    assert_eq!(
        format_content_range(
            ContentRange::Bytes {
                start: 10,
                end: 5,
                complete_length: Some(100),
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        format_content_range(
            ContentRange::Bytes {
                start: 0,
                end: 100,
                complete_length: Some(100),
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );

    // Short buffer.
    let mut tiny = [0u8; 8];
    assert_eq!(
        format_content_range(ContentRange::Unsatisfied { complete_length: 123 }, &mut tiny),
        Err(Errno::Enomem)
    );

    // parse_range_header rejections.
    let mut one = [ByteRangeSpec::FromStart { start: 0 }; 1];
    assert_eq!(parse_range_header(b"items=0-1", &mut one), Err(Errno::Einval));
    assert_eq!(parse_range_header(b"bytes=", &mut one), Err(Errno::Einval));
    assert_eq!(parse_range_header(b"bytes=-", &mut one), Err(Errno::Einval));
    assert_eq!(parse_range_header(b"bytes=-0", &mut one), Err(Errno::Einval));
    assert_eq!(parse_range_header(b"bytes=10-5", &mut one), Err(Errno::Einval));
    assert_eq!(parse_range_header(b"bytes=0-a", &mut one), Err(Errno::Einval));
    assert_eq!(
        parse_range_header(b"bytes=0-99999999999999999999999", &mut one),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1, 2-3", &mut one),
        Err(Errno::Enomem)
    );
}
