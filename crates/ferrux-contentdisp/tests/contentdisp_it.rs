use ferrux_contentdisp::{
    ContentDisposition, DispositionType, parse_content_disposition, sanitize_filename,
};
use ferrux_types::Errno;

#[test]
fn contentdisp_parse_variants_and_sanitize() {
    assert_eq!(
        parse_content_disposition(b"  Inline  "),
        Ok(ContentDisposition {
            ty: DispositionType::Inline,
            name: None,
            filename: None,
            filename_ext: None,
        })
    );

    assert_eq!(
        parse_content_disposition(b"ATTACHMENT; filename=\"report.pdf\""),
        Ok(ContentDisposition {
            ty: DispositionType::Attachment,
            name: None,
            filename: Some(b"report.pdf"),
            filename_ext: None,
        })
    );

    assert_eq!(
        parse_content_disposition(
            b"form-data; name=\"file\"; filename=\"a.txt\"; filename*=UTF-8''a.txt"
        ),
        Ok(ContentDisposition {
            ty: DispositionType::FormData,
            name: Some(b"file"),
            filename: Some(b"a.txt"),
            filename_ext: Some(b"UTF-8''a.txt"),
        })
    );

    assert_eq!(
        parse_content_disposition(b"custom-disp; other=1; NAME=upload"),
        Ok(ContentDisposition {
            ty: DispositionType::Extension(b"custom-disp"),
            name: Some(b"upload"),
            filename: None,
            filename_ext: None,
        })
    );

    // sanitize_filename path traversal stripping.
    assert_eq!(sanitize_filename(b"report.pdf"), b"report.pdf");
    assert_eq!(sanitize_filename(b"../../etc/passwd"), b"passwd");
    assert_eq!(sanitize_filename(b"C:\\foo\\bar.txt"), b"bar.txt");
    assert_eq!(sanitize_filename(b"/mix\\path/final.bin"), b"final.bin");
    assert_eq!(sanitize_filename(b"trailing/"), b"");
}

#[test]
fn contentdisp_rejections() {
    assert_eq!(parse_content_disposition(b""), Err(Errno::Einval));
    assert_eq!(parse_content_disposition(b"   \t  "), Err(Errno::Einval));
    assert_eq!(
        parse_content_disposition(b"attachment\r\nX-Inject: 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_content_disposition(b"attachment; filename=\"a.txt\n\""),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_content_disposition(b"attachment; filename"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_content_disposition(b"attachment; =value"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_content_disposition(b"attachment; filename="),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_content_disposition(b"attachment; filename=\"unclosed"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_content_disposition(b"attachment; filename=\"ok\"extra"),
        Err(Errno::Einval)
    );
}