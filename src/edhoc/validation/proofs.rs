use super::*;

/// EDH-14: PSK credential heads follow RFC 8949 §3.1 in preferred (shortest) form:
/// lengths 0–23 in the initial byte, 24–255 in one following byte. Longer lengths are
/// refused; a credential is at most 192 bytes.
#[kani::proof]
#[kani::unwind(3)]
fn psk_credential_head_is_preferred_rfc8949_encoding() {
    let major: u8 = kani::any_where(|&m: &u8| m & 0x1f == 0);
    let length: usize = kani::any();
    let mut out = heapless::Vec::<u8, 2>::new();
    let result = put_head(
        &mut |bytes| out.extend_from_slice(bytes).map_err(|_| Error::Capacity),
        major,
        length,
    );
    if result.is_err() {
        assert!(length > 255);
        kani::cover!(length == 256, "first refused length");
        return;
    }
    assert_eq!(out[0] & 0xe0, major);
    let info = out[0] & 0x1f;
    let decoded = if info < 24 {
        assert_eq!(out.len(), 1);
        usize::from(info)
    } else {
        assert_eq!((info, out.len()), (24, 2));
        assert!(out[1] >= 24);
        usize::from(out[1])
    };
    assert_eq!(decoded, length);
    kani::cover!(length == 23, "longest one-byte head");
    kani::cover!(length == 24, "shortest two-byte head");
    kani::cover!(length == 255, "longest two-byte head");
}

// EDH-4: credential maps must not repeat a key (RFC 8949 §5.6). Keys are duplicates when
// they are equal data-model values, whatever their encoding: an argument may sit in the
// initial byte or, also when small, in a following byte (RFC 8949 §3), and only the
// first is preferred. Each harness fixes the key shapes and leaves their values
// symbolic, so read offsets stay concrete; symbolic heads exhaust CBMC's memory in the
// recursive item reader. Values are the integer 0; claim 8 (`cnf`) needs a map value.

/// Claim 2 in preferred form, and a claim with its argument in a following byte.
#[kani::proof]
#[kani::unwind(3)]
fn credential_refuses_one_claim_in_two_integer_encodings() {
    let claim: u8 = kani::any();
    let result = credential(&[0xa2, 0x02, 0x00, 0x18, claim, 0x00]);
    if claim == 2 {
        assert!(result.is_err());
    } else if claim != 8 {
        assert!(result.is_ok());
    }
    kani::cover!(claim == 2, "same claim, two encodings");
    kani::cover!(claim == 24, "argument that needs the following byte");
}

/// Two negative-integer claims with one-byte arguments.
#[kani::proof]
#[kani::unwind(3)]
fn credential_refuses_equal_negative_claims() {
    let first: u8 = kani::any();
    let second: u8 = kani::any();
    let result = credential(&[0xa2, 0x38, first, 0x00, 0x38, second, 0x00]);
    assert_eq!(result.is_err(), first == second);
    kani::cover!(first == second, "duplicate");
    kani::cover!(first != second, "distinct");
}

/// A one-byte text claim with its length in the initial byte and in a following byte.
#[kani::proof]
#[kani::unwind(3)]
fn credential_refuses_one_text_claim_in_two_encodings() {
    let first: u8 = kani::any();
    let second: u8 = kani::any();
    let result = credential(&[0xa2, 0x61, first, 0x00, 0x78, 0x01, second, 0x00]);
    assert_eq!(result.is_err(), first == second);
    kani::cover!(first == second, "same claim, two encodings");
    kani::cover!(first != second, "distinct");
}

/// Two-byte text claims compare by their whole content.
#[kani::proof]
#[kani::unwind(3)]
fn credential_refuses_equal_text_claims() {
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let result = credential(&[
        0xa2, 0x62, first[0], first[1], 0x00, 0x62, second[0], second[1], 0x00,
    ]);
    assert_eq!(result.is_err(), first == second);
    kani::cover!(first == second, "duplicate");
    kani::cover!(
        first[0] == second[0] && first[1] != second[1],
        "same first byte"
    );
}

/// An integer and a text claim with the same argument are distinct keys.
#[kani::proof]
#[kani::unwind(3)]
fn credential_accepts_integer_and_text_claims_with_one_argument() {
    let claim: u8 = kani::any_where(|&c: &u8| c != 8);
    let text: u8 = kani::any();
    let result = credential(&[0xa2, 0x18, claim, 0x00, 0x78, 0x01, text, 0x00]);
    assert!(result.is_ok());
    kani::cover!(claim == 1, "same argument, different major types");
}
