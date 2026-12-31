use ferrux_ini::{IniItem, IniIter, hash_state};
use ferrux_types::Errno;

#[test]
fn parses_sections_comments_and_trimmed_kv() {
    let doc = "\
# leading hash comment
   ; indented semicolon comment

  [ Unit ]  
Description = Ferrux demo service
EmptyVal =
Url = https://example.test/a=1&b=2

[Service]
  ExecStart   =   /bin/true  
";
    let items: Result<Vec<IniItem<'_>>, Errno> = IniIter::new(doc).collect();
    assert_eq!(
        items,
        Ok(vec![
            IniItem::Section("Unit"),
            IniItem::KeyValue {
                key: "Description",
                value: "Ferrux demo service",
            },
            IniItem::KeyValue {
                key: "EmptyVal",
                value: "",
            },
            IniItem::KeyValue {
                key: "Url",
                value: "https://example.test/a=1&b=2",
            },
            IniItem::Section("Service"),
            IniItem::KeyValue {
                key: "ExecStart",
                value: "/bin/true",
            },
        ])
    );
}

#[test]
fn rejects_malformed_lines_empty_section_and_empty_key() {
    let bad_cases = [
        "[]",
        "[   ]",
        "[unclosed",
        "[nested[bad]]",
        "no_equals_sign",
        "= value_without_key",
        "   =   ",
    ];
    for case in bad_cases {
        let mut it = IniIter::new(case);
        assert_eq!(it.next(), Some(Err(Errno::Einval)), "case: {case}");
    }
}

#[test]
fn hash_state_is_deterministic_and_ignores_comments() {
    let a = "# comment\n[Unit]\nName = alpha\n";
    let b = "\n; another comment\n  [ Unit ]  \n  Name=alpha  \n\n";
    let c = "[Unit]\nName = beta\n";

    assert_eq!(hash_state(a), hash_state(b));
    assert_ne!(hash_state(a), Ok(0));
    assert_ne!(hash_state(a), hash_state(c));
    assert_eq!(hash_state("[bad"), Err(Errno::Einval));

    let s = IniItem::Section("Unit");
    let kv = IniItem::KeyValue {
        key: "Unit",
        value: "",
    };
    assert_ne!(s.hash_state(), kv.hash_state());
}
