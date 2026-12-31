use ferrux_types::Errno;
use ferrux_yaml::{YamlEvent, next_event};

#[test]
fn yaml_scan_full_stream_and_crlf() {
    let doc = concat!(
        "# leading comment\r\n",
        "\r\n",
        "---\r\n",
        "name: ferrux # inline comment\r\n",
        "url: \"https://example.com/#frag\"\r\n",
        "items:\r\n",
        "  - alpha\r\n",
        "  - 'beta: #2'\r\n",
        "nested:\r\n",
        "  enabled: true\r\n",
        "...\r\n",
    )
    .as_bytes();

    let expected = [
        YamlEvent::DocStart,
        YamlEvent::Mapping {
            indent: 0,
            key: b"name",
            value: b"ferrux",
        },
        YamlEvent::Mapping {
            indent: 0,
            key: b"url",
            value: b"\"https://example.com/#frag\"",
        },
        YamlEvent::Mapping {
            indent: 0,
            key: b"items",
            value: b"",
        },
        YamlEvent::SeqItem {
            indent: 2,
            value: b"alpha",
        },
        YamlEvent::SeqItem {
            indent: 2,
            value: b"'beta: #2'",
        },
        YamlEvent::Mapping {
            indent: 0,
            key: b"nested",
            value: b"",
        },
        YamlEvent::Mapping {
            indent: 2,
            key: b"enabled",
            value: b"true",
        },
        YamlEvent::DocEnd,
    ];

    let mut rem = doc;
    for exp in expected {
        let (ev, next) = match next_event(rem) {
            Ok(Some(v)) => v,
            other => panic!("unexpected event: {other:?}"),
        };
        assert_eq!(ev, exp);
        rem = next;
    }
    assert_eq!(next_event(rem), Ok(None));
}

#[test]
fn yaml_rejections() {
    assert_eq!(next_event(b""), Ok(None));
    assert_eq!(next_event(b"   \n# comment\n"), Ok(None));
    assert_eq!(next_event(b"\tkey: val\n"), Err(Errno::Einval)); // tab indent
    assert_eq!(next_event(b"no colon here\n"), Err(Errno::Einval)); // missing colon
    assert_eq!(next_event(b": value\n"), Err(Errno::Einval)); // empty key
}
