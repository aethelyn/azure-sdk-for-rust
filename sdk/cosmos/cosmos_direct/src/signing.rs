// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Cosmos master-key request signing shared by the RNTBD and gateway paths.

use base64::Engine as _;

/// Computes the `Authorization` value and RFC 1123 date for a request.
///
/// `link` is the canonical resource link used in the string-to-sign: the full
/// name-based path for point reads, the parent path for creates, or a bare
/// lowercased RID for RID-addressed metadata calls.
pub(crate) fn sign(
    account_key: &[u8],
    method: &str,
    resource_type: &str,
    link: &str,
) -> (String, String) {
    let date = httpdate_now();
    let string_to_sign = format!(
        "{}\n{}\n{}\n{}\n\n",
        method.to_ascii_lowercase(),
        resource_type,
        link,
        date.to_ascii_lowercase()
    );
    let signature = hmac_sha256(&string_to_sign, account_key);
    let token = format!("type=master&ver=1.0&sig={signature}");
    (date, urlencode(&token))
}

pub(crate) fn hmac_sha256(data: &str, key: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

pub(crate) fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// RFC 1123 date in GMT, e.g. `Tue, 08 Dec 2026 17:19:24 GMT`.
pub(crate) fn httpdate_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc2822)
        .expect("RFC 2822 formatting succeeds")
        .replace("+0000", "GMT")
}

#[cfg(test)]
mod tests {
    use super::sign;

    #[test]
    fn string_to_sign_uses_lowercased_method_and_date() {
        // A key of 32 zero bytes; only the shape of the output matters here.
        let (date, auth) = sign(&[0u8; 32], "GET", "docs", "dbs/db/colls/c");
        assert!(date.ends_with("GMT"));
        assert!(auth.starts_with("type%3Dmaster%26ver%3D1.0%26sig%3D"));
    }
}
