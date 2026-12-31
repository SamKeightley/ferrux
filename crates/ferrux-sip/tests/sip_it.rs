use ferrux_sip::{HeaderIter, SipHeader, SipMessage, SipStartLine, find_header};
use ferrux_types::Errno;

#[test]
fn invite_request_and_headers_parse() {
    let raw = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n\
From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
Call-ID:\t a84b4c76e66710@pc33.atlanta.com \t\r\n\
Content-Length: 4\r\n\r\ntest";

    let msg = match SipMessage::parse_message(raw) {
        Ok(m) => m,
        Err(_) => unreachable!("valid INVITE must parse"),
    };
    assert_eq!(
        msg.start_line,
        SipStartLine::Request {
            method: b"INVITE",
            uri: b"sip:bob@biloxi.com",
        }
    );
    assert_eq!(msg.body, b"test");

    let mut iter = HeaderIter::new(msg.headers_raw);
    assert_eq!(
        iter.next(),
        Some(Ok(SipHeader {
            name: b"Via",
            value: b"SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds",
        }))
    );
    assert_eq!(
        find_header(msg.headers_raw, b"call-id"),
        Ok(Some(b"a84b4c76e66710@pc33.atlanta.com".as_slice()))
    );
    assert_eq!(
        find_header(msg.headers_raw, b"CONTENT-LENGTH"),
        Ok(Some(b"4".as_slice()))
    );
    assert_eq!(find_header(msg.headers_raw, b"X-Missing"), Ok(None));
}

#[test]
fn ok_response_with_body_parses() {
    let raw = b"SIP/2.0 200 OK\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n";
    let msg = match SipMessage::parse_message(raw) {
        Ok(m) => m,
        Err(_) => unreachable!("valid 200 OK must parse"),
    };
    assert_eq!(
        msg.start_line,
        SipStartLine::Response {
            status_code: 200,
            reason: b"OK",
        }
    );
    assert_eq!(msg.body, b"v=0\r\n");
    assert_eq!(
        find_header(msg.headers_raw, b"content-type"),
        Ok(Some(b"application/sdp".as_slice()))
    );
}

#[test]
fn malformed_messages_rejected() {
    // Missing CRLFCRLF terminator
    assert_eq!(
        SipMessage::parse_message(b"INVITE sip:bob@example.com SIP/2.0\r\n"),
        Err(Errno::Einval)
    );
    // Invalid status codes
    assert_eq!(
        SipMessage::parse_message(b"SIP/2.0 099 Low\r\n\r\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SipMessage::parse_message(b"SIP/2.0 700 High\r\n\r\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SipMessage::parse_message(b"SIP/2.0 20A Bad\r\n\r\n"),
        Err(Errno::Einval)
    );
    // Malformed request line
    assert_eq!(
        SipMessage::parse_message(b" sip:bob@example.com SIP/2.0\r\n\r\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SipMessage::parse_message(b"INVITE  SIP/2.0\r\n\r\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SipMessage::parse_message(b"INVITE sip:bob@example.com SIP/1.0\r\n\r\n"),
        Err(Errno::Einval)
    );
    // Malformed header (missing colon)
    assert_eq!(
        find_header(b"InvalidHeaderWithoutColon", b"x"),
        Err(Errno::Einval)
    );
}
