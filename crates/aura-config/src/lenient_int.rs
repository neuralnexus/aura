/// Serde helpers for accepting whole-number floats (e.g. `8000.0`) as integers.
///
/// Helm's YAML parser represents all numbers as Go float64, so `toToml`
/// renders `max_tokens = 8000.0` instead of `8000`. Rather than fixing this
/// in Helm templates, we accept both forms on the Rust side.
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(untagged)]
enum UnsignedOrFloat {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
}

pub fn deserialize_u64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    number_to_int(UnsignedOrFloat::deserialize(deserializer)?, "u64")
}

pub fn deserialize_usize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    number_to_int(UnsignedOrFloat::deserialize(deserializer)?, "usize")
}

/// Deserialize a value that may be either an integer or a whole-number float.
pub fn deserialize_option_u32<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    Option::<UnsignedOrFloat>::deserialize(deserializer)?
        .map(|value| number_to_int(value, "u32"))
        .transpose()
}

pub fn deserialize_option_u64<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    Option::<UnsignedOrFloat>::deserialize(deserializer)?
        .map(|value| number_to_int(value, "u64"))
        .transpose()
}

pub fn deserialize_option_usize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<usize>, D::Error> {
    Option::<UnsignedOrFloat>::deserialize(deserializer)?
        .map(|value| number_to_int(value, "usize"))
        .transpose()
}

fn number_to_int<T, E>(value: UnsignedOrFloat, type_name: &str) -> Result<T, E>
where
    T: TryFrom<u64>,
    E: serde::de::Error,
{
    let n = match value {
        UnsignedOrFloat::Unsigned(n) => n,
        UnsignedOrFloat::Signed(n) => u64::try_from(n).map_err(|_| {
            E::custom(format!(
                "expected non-negative number for {type_name}, got {n}"
            ))
        })?,
        UnsignedOrFloat::Float(f) => float_to_u64(f, type_name)?,
    };
    T::try_from(n).map_err(|_| E::custom(format!("{n} out of range for {type_name}")))
}

fn float_to_u64<E: serde::de::Error>(f: f64, type_name: &str) -> Result<u64, E> {
    if !f.is_finite() {
        return Err(E::custom(format!(
            "expected finite number for {type_name}, got {f}"
        )));
    }
    if f < 0.0 {
        return Err(E::custom(format!(
            "expected non-negative number for {type_name}, got {f}"
        )));
    }
    if f.fract() != 0.0 {
        return Err(E::custom(format!(
            "expected whole number for {type_name}, got {f}"
        )));
    }
    // `u64::MAX as f64` rounds up to 2^64, so comparing against that cast
    // would admit a value that Rust's float-to-int cast saturates.
    const U64_UPPER_BOUND: f64 = 18_446_744_073_709_551_616.0;
    if f >= U64_UPPER_BOUND {
        return Err(E::custom(format!("{f} out of range for {type_name}")));
    }
    let n = f as u64;
    if n as f64 != f {
        return Err(E::custom(format!(
            "{f} cannot be represented exactly as {type_name}"
        )));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq)]
    struct TestU32 {
        #[serde(default, deserialize_with = "deserialize_option_u32")]
        val: Option<u32>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct TestU64 {
        #[serde(default, deserialize_with = "deserialize_option_u64")]
        val: Option<u64>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct TestUsize {
        #[serde(default, deserialize_with = "deserialize_option_usize")]
        val: Option<usize>,
    }

    fn from_json<T: for<'de> Deserialize<'de>>(json: &str) -> Result<T, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn accepts_integer() {
        let t: TestU32 = from_json(r#"{"val": 8000}"#).unwrap();
        assert_eq!(t.val, Some(8000));
    }

    #[test]
    fn accepts_whole_float() {
        let t: TestU32 = from_json(r#"{"val": 8000.0}"#).unwrap();
        assert_eq!(t.val, Some(8000));
    }

    #[test]
    fn accepts_helm_rendered_toml_float() {
        let t: TestU32 = toml::from_str("val = 8000.0").unwrap();
        assert_eq!(t.val, Some(8000));
    }

    #[test]
    fn accepts_zero_float() {
        let t: TestU32 = from_json(r#"{"val": 0.0}"#).unwrap();
        assert_eq!(t.val, Some(0));
    }

    #[test]
    fn rejects_fractional_float() {
        let result = from_json::<TestU32>(r#"{"val": 3.14}"#);
        assert!(result.is_err());
    }

    #[test]
    fn accepts_none() {
        let t: TestU32 = from_json(r#"{}"#).unwrap();
        assert_eq!(t.val, None);
    }

    #[test]
    fn u64_whole_float() {
        let t: TestU64 = from_json(r#"{"val": 100000.0}"#).unwrap();
        assert_eq!(t.val, Some(100000));
    }

    #[test]
    fn usize_whole_float() {
        let t: TestUsize = from_json(r#"{"val": 5.0}"#).unwrap();
        assert_eq!(t.val, Some(5));
    }

    #[test]
    fn rejects_negative() {
        let result = from_json::<TestU32>(r#"{"val": -1.0}"#);
        assert!(result.is_err());
    }

    #[test]
    fn accepts_full_u64_range_with_integer_syntax() {
        let t: TestU64 = from_json(r#"{"val": 18446744073709551615}"#).unwrap();
        assert_eq!(t.val, Some(u64::MAX));
    }

    #[test]
    fn accepts_large_exact_whole_float() {
        let t: TestU64 = from_json(r#"{"val": 9007199254740992.0}"#).unwrap();
        assert_eq!(t.val, Some(9_007_199_254_740_992));
    }

    #[test]
    fn rejects_u64_float_upper_bound_instead_of_saturating() {
        let result = from_json::<TestU64>(r#"{"val": 18446744073709551616.0}"#);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_huge_finite_float_instead_of_saturating() {
        let result = from_json::<TestU64>(r#"{"val": 1e300}"#);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_target_out_of_range_float() {
        let result = from_json::<TestU32>(r#"{"val": 4294967296.0}"#);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_non_finite_floats() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let result = float_to_u64::<serde::de::value::Error>(value, "u64");
            assert!(result.is_err());
        }
    }
}
