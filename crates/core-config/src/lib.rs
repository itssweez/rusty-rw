pub mod asn1_x509;
pub mod fptn;
pub mod netip_parse;
pub mod srs;
pub mod validate;
pub mod vless_enc;

use serde_json::Value;

/// Named session alphabets used by Xray/sing-box X XHTTP configurations.
pub fn xhttp_session_table(table: &str) -> &str {
    match table {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        _ => table,
    }
}

/// Full `sing-box check` equivalent plus the reference's warning lines
/// (deprecated `route.lx_idle_*` aliases and friends), which do not fail the
/// check. FPTN token outbounds are validated as written, then expanded into
/// per-server outbounds + urltest group and validated again.
///
/// The config is read as a `Value` and every section is taken apart by the
/// module that needs it: a struct with one `Option<Value>` per section was only
/// ever a second copy of the schema.
pub fn check_str_warnings(raw: &str) -> Result<Vec<String>, String> {
    let value: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    // as written first (an fptn `token` field is not part of the schema)
    validate::validate(&value)?;
    match fptn::expand(&value) {
        Ok(Some(expanded)) => validate::validate_with_warnings(&expanded),
        Ok(None) => Ok(validate::take_warnings()),
        Err(e) => Err(e),
    }
}

/// Full `sing-box check` equivalent: schema parse + semantic validation.
pub fn check_str(raw: &str) -> Result<(), String> {
    check_str_warnings(raw).map(|_| ())
}
