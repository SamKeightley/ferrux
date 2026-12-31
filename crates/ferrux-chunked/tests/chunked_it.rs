use ferrux_chunked::{Chunk, encode_chunk, next_chunk};
use ferrux_types::Errno;

#[test]
fn decodes_multi_chunk_stream_with_extensions_and_trailers() -> Result<(), Errno> {
    let stream = b"5;ext=1\r\nhello\r\na\r\n0123456789\r\n0\r\nX-Checksum: abc\r\n\r\n";

    let (c1, rest) = next_chunk(stream)?.ok_or(Errno::Einval)?;
    assert_eq!(
        c1,
        Chunk::Data {
            data: b"hello",
            ext: b"ext=1",
        }
    );

    let (c2, rest) = next_chunk(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        c2,
        Chunk::Data {
            data: b"0123456789",
            ext: b"",
        }
    );

    let (c3, rest) = next_chunk(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        c3,
        Chunk::End {
            trailers: b"X-Checksum: abc",
        }
    );
    assert!(rest.is_empty());
    assert_eq!(next_chunk(rest)?, None);
    Ok(())
}

#[test]
fn encode_chunk_round_trip_nonempty_and_empty() -> Result<(), Errno> {
    let mut buf = [0u8; 64];

    let n1 = encode_chunk(b"hello world!", &mut buf)?;
    let enc1 = buf.get(..n1).ok_or(Errno::Einval)?;
    assert_eq!(enc1, b"C\r\nhello world!\r\n");
    let (c1, rest) = next_chunk(enc1)?.ok_or(Errno::Einval)?;
    assert_eq!(
        c1,
        Chunk::Data {
            data: b"hello world!",
            ext: b"",
        }
    );
    assert!(rest.is_empty());

    let n0 = encode_chunk(b"", &mut buf)?;
    let enc0 = buf.get(..n0).ok_or(Errno::Einval)?;
    assert_eq!(enc0, b"0\r\n\r\n");
    let (c0, rest) = next_chunk(enc0)?.ok_or(Errno::Einval)?;
    assert_eq!(c0, Chunk::End { trailers: b"" });
    assert!(rest.is_empty());

    let mut short = [0u8; 4];
    assert_eq!(encode_chunk(b"", &mut short), Err(Errno::Enomem));
    assert_eq!(encode_chunk(b"hi", &mut short), Err(Errno::Enomem));
    Ok(())
}

#[test]
fn rejects_malformed_chunks() {
    let bad: [&[u8]; 6] = [
        b"G\r\na\r\n",
        b"\r\na\r\n",
        b"FFFFFFFFFFFFFFFFF\r\n",
        b"5\r\nhelloXX",
        b"5\r\nhel",
        b"0\r\nX-Trailer: 1\r\n",
    ];
    for case in bad {
        assert_eq!(next_chunk(case), Err(Errno::Einval));
    }
}
