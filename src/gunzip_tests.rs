use super::*;

const PLAIN: &[u8] =
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x0a\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x19\x6a\xd2\xdf\x0a\x00\x00\x00";
const NAMED: &[u8] = b"\x1f\x8b\x08\x08\x00\x00\x00\x00\x02\xff\x68\x69\x2e\x74\x78\x74\x00\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x19\x6a\xd2\xdf\x0a\x00\x00\x00";

fn decode(input: &[u8]) {
    let mut out = [0u8; 32];
    let n = match gunzip(input, &mut out) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(&out[..n], b"hello gzip");
}

#[test]
fn gunzip_matches_python_gzip_streams() {
    decode(PLAIN);
    decode(NAMED);
}

#[test]
fn gunzip_rejects_bad_headers_and_short_output() {
    let mut out = [0u8; 32];
    assert_eq!(gunzip(b"short", &mut out), Err(-1));
    assert_eq!(
        gunzip(b"\x1f\x9e\x08\x00\x00\x00\x00\x00\x00\x00", &mut out),
        Err(-1)
    );
    let mut bad = [0u8; 30];
    bad.copy_from_slice(PLAIN);
    bad[2] = 0x09;
    assert_eq!(gunzip(&bad, &mut out), Err(-1));
    let mut tiny = [0u8; 2];
    assert_eq!(gunzip(PLAIN, &mut tiny), Err(-1));
}
