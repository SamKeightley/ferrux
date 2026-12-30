use ferrux_auxdisplay::CharLcd;
use ferrux_types::Errno;

#[test]
fn cursor_movement_and_bounds() {
    let mut lcd: CharLcd<2, 16> = CharLcd::new();
    assert_eq!(lcd.cursor(), (0, 0));
    assert_eq!(lcd.row_bytes(0), Ok(&b"                "[..]));
    assert_eq!(lcd.row_bytes(1), Ok(&b"                "[..]));

    lcd.set_cursor(1, 5).unwrap();
    assert_eq!(lcd.cursor(), (1, 5));
    lcd.write_byte(b'X');
    assert_eq!(lcd.cell(1, 5), Ok(b'X'));
    assert_eq!(lcd.cursor(), (1, 6));

    assert_eq!(lcd.set_cursor(2, 0), Err(Errno::Erange));
    assert_eq!(lcd.set_cursor(0, 16), Err(Errno::Erange));
    assert_eq!(lcd.cell(2, 0), Err(Errno::Erange));
    assert_eq!(lcd.cell(0, 16), Err(Errno::Erange));
    assert_eq!(lcd.row_bytes(2), Err(Errno::Erange));
}

#[test]
fn newline_cr_and_wraparound() {
    let mut lcd: CharLcd<2, 4> = CharLcd::new();
    lcd.write_str("AB\nCD\rE");
    assert_eq!(lcd.row_bytes(0), Ok(&b"AB  "[..]));
    assert_eq!(lcd.row_bytes(1), Ok(&b"ED  "[..]));
    assert_eq!(lcd.cursor(), (1, 1));

    // Writing past end of row 1 wraps to row 0 col 0.
    lcd.set_cursor(1, 2).unwrap();
    lcd.write_str("XYZ");
    assert_eq!(lcd.row_bytes(1), Ok(&b"EDXY"[..]));
    assert_eq!(lcd.row_bytes(0), Ok(&b"ZB  "[..]));
    assert_eq!(lcd.cursor(), (0, 1));
}

#[test]
fn clear_and_home() {
    let mut lcd: CharLcd<2, 6> = CharLcd::new();
    lcd.write_str("HELLO!");
    assert_eq!(lcd.row_bytes(0), Ok(&b"HELLO!"[..]));
    assert_eq!(lcd.cursor(), (1, 0));

    // home moves cursor to (0, 0) without clearing contents.
    lcd.home();
    assert_eq!(lcd.cursor(), (0, 0));
    assert_eq!(lcd.row_bytes(0), Ok(&b"HELLO!"[..]));

    // clear fills spaces and resets cursor to (0, 0).
    lcd.set_cursor(1, 3).unwrap();
    lcd.clear();
    assert_eq!(lcd.cursor(), (0, 0));
    assert_eq!(lcd.row_bytes(0), Ok(&b"      "[..]));
    assert_eq!(lcd.row_bytes(1), Ok(&b"      "[..]));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let mut a: CharLcd<2, 8> = CharLcd::new();
    let mut b: CharLcd<2, 8> = CharLcd::new();
    assert_eq!(a.hash_state(), b.hash_state());

    a.write_str("Ferrux");
    b.write_str("Ferrux");
    assert_eq!(a.hash_state(), b.hash_state());

    // Moving cursor alone changes hash.
    b.home();
    assert_ne!(a.hash_state(), b.hash_state());

    // Changing content changes hash.
    let mut c: CharLcd<2, 8> = CharLcd::new();
    c.write_str("ferrux");
    assert_ne!(a.hash_state(), c.hash_state());
}
