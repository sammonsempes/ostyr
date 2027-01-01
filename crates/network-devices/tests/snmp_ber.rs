mod common;


use common::types::TestResult;
use network_devices::snmp_ber::{arc_octets, integer, integer_octets, length_octets, null, octet_string, oid, sequence, tlv};
use network_devices::snmp_error::CodecError;


const LENGTHS: [(&str, &str); 6] = [
    ("0", "00"),
    ("127", "7f"),
    ("128", "8180"),
    ("255", "81ff"),
    ("256", "820100"),
    ("65535", "82ffff"),
];


const TOO_LONG: &str = "65536";


const INTEGERS: [(&str, &str); 9] = [
    ("0", "00"),
    ("127", "7f"),
    ("128", "0080"),
    ("255", "00ff"),
    ("256", "0100"),
    ("-1", "ff"),
    ("-128", "80"),
    ("-129", "ff7f"),
    ("4294967295", "00ffffffff"),
];


const ARCS: [(&str, &str); 5] = [
    ("0", "00"),
    ("127", "7f"),
    ("128", "8100"),
    ("16384", "818000"),
    ("18446744073709551615", "81ffffffffffffffff7f"),
];


const OIDS: [(&str, &str); 5] = [
    ("1.3.6.1.2.1.1.3.0", "2b06010201010300"),
    ("2.999.3", "883703"),
    ("1.3.128", "2b8100"),
    ("0.39", "27"),
    ("2.0", "50"),
];


const INVALID_OIDS: [&str; 6] = ["", "1", "3.1", "1.40", "0.40", "2.18446744073709551615"];


const EMPTY_NULL: &str = "0500";


const SEQUENCE_OF_TWO_NULLS: &str = "30040500 0500";


fn arcs_of(text: &str) -> Result<Vec<u64>, std::num::ParseIntError> {
    text.split('.').filter(|part| !part.is_empty()).map(str::parse).collect()
}


fn raw(text: &str) -> Result<Vec<u8>, hex::FromHexError> {
    hex::decode(text.replace(' ', ""))
}


#[test]
fn lengths_use_the_short_and_long_forms() -> TestResult {
    LENGTHS.iter().try_for_each(|(length, expected)| -> TestResult {
        assert_eq!(length_octets(length.parse()?)?, raw(expected)?, "{length}");
        Ok(())
    })?;
    assert_eq!(length_octets(TOO_LONG.parse()?), Err(CodecError::Length));
    Ok(())
}


#[test]
fn integers_are_minimal_twos_complement() -> TestResult {
    INTEGERS.iter().try_for_each(|(value, expected)| -> TestResult {
        assert_eq!(integer_octets(value.parse()?), raw(expected)?, "{value}");
        Ok(())
    })?;
    assert_eq!(integer(1)?, raw("020101")?);
    assert_eq!(integer_octets(i64::MIN).len(), std::mem::size_of::<i64>());
    assert_eq!(integer_octets(i64::MAX).len(), std::mem::size_of::<i64>());
    Ok(())
}


#[test]
fn simple_types() -> TestResult {
    assert_eq!(null()?, raw(EMPTY_NULL)?);
    assert_eq!(octet_string(b"ab")?, raw("04026162")?);
    assert_eq!(sequence(&[null()?, null()?])?, raw(SEQUENCE_OF_TWO_NULLS)?);
    let too_long = vec![0; usize::from(u16::MAX) + 1];
    assert_eq!(tlv(b'a', &too_long).err(), Some(CodecError::Length));
    Ok(())
}


#[test]
fn arcs_use_base_128() -> TestResult {
    ARCS.iter().try_for_each(|(arc, expected)| -> TestResult {
        assert_eq!(arc_octets(arc.parse()?), raw(expected)?, "{arc}");
        Ok(())
    })
}


#[test]
fn oids() -> TestResult {
    OIDS.iter().try_for_each(|(dotted, expected)| -> TestResult {
        let content = raw(expected)?;
        assert_eq!(
            oid(&arcs_of(dotted)?)?,
            [vec![b'\x06', u8::try_from(content.len())?], content].concat(),
            "{dotted}"
        );
        Ok(())
    })?;
    INVALID_OIDS.iter().try_for_each(|dotted| -> TestResult {
        assert_eq!(oid(&arcs_of(dotted)?), Err(CodecError::Oid), "{dotted}");
        Ok(())
    })
}
