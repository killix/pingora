// Copyright 2025 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::common::{
    bytes_to_ip_addr, log_san_truncation, log_skipped_san_type, normalize_time_to_rfc3339,
    AltNamesResult, MAX_ALT_NAMES,
};
use crate::tls::{nid::Nid, pkey::PKey, pkey::Private, x509::X509};
use crate::Result;
use pingora_error::{ErrorType::*, OrErr};
use std::hash::{Hash, Hasher};

fn get_subject_name_entry(cert: &X509, name_type: Nid) -> Option<String> {
    cert.subject_name()
        .entries_by_nid(name_type)
        .next()
        .map(|name| {
            name.data()
                .as_utf8()
                .map(|s| s.to_string())
                .unwrap_or_default()
        })
}

/// Return the organization associated with the X509 certificate.
pub fn get_organization(cert: &X509) -> Option<String> {
    get_subject_name_entry(cert, Nid::ORGANIZATIONNAME)
}

/// Return the common name associated with the X509 certificate.
pub fn get_common_name(cert: &X509) -> Option<String> {
    get_subject_name_entry(cert, Nid::COMMONNAME)
}

/// Return the organization unit associated with the X509 certificate.
pub fn get_organization_unit(cert: &X509) -> Option<String> {
    get_subject_name_entry(cert, Nid::ORGANIZATIONALUNITNAME)
}

/// Return the serial number associated with the X509 certificate as a hexadecimal value.
pub fn get_serial(cert: &X509) -> Result<String> {
    let bn = cert
        .serial_number()
        .to_bn()
        .or_err(InvalidCert, "Invalid serial")?;
    let hex = bn.to_hex_str().or_err(InvalidCert, "Invalid serial")?;

    let hex_str: &str = hex.as_ref();
    Ok(hex_str.to_owned())
}

/// Return the certificate's notBefore validity time as an RFC 3339 string.
///
/// Format: `"2024-01-15T00:00:00Z"` (UTC)
///
/// Returns `None` if the time cannot be parsed or converted.
pub fn get_not_before(cert: &X509) -> Option<String> {
    // OpenSSL's to_string() returns format like "Jan 15 00:00:00 2024 GMT"
    // Use common normalization for cross-backend consistency
    normalize_time_to_rfc3339(&cert.not_before().to_string())
}

/// Return the certificate's notAfter validity time as an RFC 3339 string.
///
/// Format: `"2024-01-15T00:00:00Z"` (UTC)
///
/// Returns `None` if the time cannot be parsed or converted.
pub fn get_not_after(cert: &X509) -> Option<String> {
    // OpenSSL's to_string() returns format like "Jan 15 00:00:00 2024 GMT"
    // Use common normalization for cross-backend consistency
    normalize_time_to_rfc3339(&cert.not_after().to_string())
}

/// Return the full subject Distinguished Name (DN) as an RFC 2253 string.
///
/// The format follows RFC 2253:
/// - Attributes are comma-separated without spaces
/// - Order is reversed (most specific first): `"CN=example.com,O=Example,C=US"`
/// - Special characters are escaped with backslash
///
/// Note: This format matches the output of `x509_parser` used by rustls/s2n backends.
pub fn get_subject_name(cert: &X509) -> Option<String> {
    format_x509_name(cert.subject_name())
}

/// Return the full issuer Distinguished Name (DN) as an RFC 2253 string.
///
/// The format follows RFC 2253:
/// - Attributes are comma-separated without spaces
/// - Order is reversed (most specific first): `"CN=Example CA,O=Example,C=US"`
/// - Special characters are escaped with backslash
///
/// Note: This format matches the output of `x509_parser` used by rustls/s2n backends.
pub fn get_issuer_name(cert: &X509) -> Option<String> {
    format_x509_name(cert.issuer_name())
}

/// Format an X509Name as an RFC 2253 Distinguished Name string.
///
/// RFC 2253 format:
/// - Attributes are separated by commas (no spaces)
/// - Order is reversed (most specific first: CN, then O, then C)
/// - Certain characters are escaped: , + " \ < > ; = and leading/trailing spaces, #
fn format_x509_name(name: &crate::tls::x509::X509NameRef) -> Option<String> {
    let entries: Vec<String> = name
        .entries()
        .filter_map(|entry| {
            let obj = entry.object();
            let data = entry.data().as_utf8().ok()?;
            // Try to get the short name (like "CN", "O", "C"), fall back to OID
            let key = obj
                .nid()
                .short_name()
                .map(|s| s.to_string())
                .unwrap_or_else(|_| obj.to_string());
            // Escape special characters per RFC 2253
            let escaped_value = escape_dn_value(&data);
            Some(format!("{}={}", key, escaped_value))
        })
        .collect();

    if entries.is_empty() {
        None
    } else {
        // RFC 2253 specifies reverse order (most specific first)
        let reversed: Vec<_> = entries.into_iter().rev().collect();
        Some(reversed.join(","))
    }
}

/// Escape a DN attribute value per RFC 2253 Section 2.4.
///
/// Escaping rules:
/// - Special characters (, + " \ < > ; =) are escaped with backslash
/// - Leading/trailing spaces are escaped with backslash
/// - # at the start is escaped with backslash
/// - Control characters (0x00-0x1F, 0x7F) are hex-encoded as \XX
/// - NUL bytes are hex-encoded as \00
fn escape_dn_value(value: &str) -> String {
    let mut result = String::with_capacity(value.len() * 2);
    let len = value.chars().count();

    for (i, ch) in value.chars().enumerate() {
        let is_first = i == 0;
        let is_last = i == len - 1;

        // Control characters and DEL must be hex-encoded per RFC 2253 §2.4
        if ch < '\x20' || ch == '\x7F' {
            // Hex-encode as \XX
            let byte = ch as u8;
            result.push('\\');
            result.push(char::from_digit((byte >> 4) as u32, 16).unwrap().to_ascii_uppercase());
            result.push(char::from_digit((byte & 0x0F) as u32, 16).unwrap().to_ascii_uppercase());
            continue;
        }

        // Check if character needs backslash escaping
        let needs_escape = match ch {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => true,
            '#' if is_first => true,
            ' ' if is_first || is_last => true,
            _ => false,
        };

        if needs_escape {
            result.push('\\');
        }
        result.push(ch);
    }

    result
}

/// Return the Subject Alternative Names (SANs) as a vector of strings.
///
/// This includes DNS names, email addresses, URIs, and IP addresses.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
///
/// Use [`get_subject_alt_names_with_truncation`] if you need to know whether
/// the list was truncated.
pub fn get_subject_alt_names(cert: &X509) -> Vec<String> {
    get_subject_alt_names_with_truncation(cert).names
}

/// Return the Subject Alternative Names (SANs) with truncation information.
///
/// This includes DNS names, email addresses, URIs, and IP addresses.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
///
/// # Returns
/// An [`AltNamesResult`] containing the names and a flag indicating whether
/// the list was truncated. The `was_truncated` flag is `true` only if
/// actual truncation occurred (i.e., there were more than MAX_ALT_NAMES valid entries).
pub fn get_subject_alt_names_with_truncation(cert: &X509) -> AltNamesResult {
    cert.subject_alt_names()
        .map(|sans| {
            // First, filter to get only valid/supported SAN types
            let valid_names: Vec<String> = sans
                .into_iter()
                .filter_map(|san| san_to_string(&san))
                .collect();

            // Check if we need to truncate based on valid entries count
            let was_truncated = valid_names.len() > MAX_ALT_NAMES;
            if was_truncated {
                log_san_truncation("SANs");
            }

            // Truncate if necessary
            let names = if was_truncated {
                valid_names.into_iter().take(MAX_ALT_NAMES).collect()
            } else {
                valid_names
            };

            if was_truncated {
                AltNamesResult::truncated(names)
            } else {
                AltNamesResult::new(names)
            }
        })
        .unwrap_or_default()
}

/// Return the Issuer Alternative Names as a vector of strings.
///
/// This includes DNS names, email addresses, URIs, and IP addresses.
/// Note: Issuer Alternative Names are rarely used in practice.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
///
/// Use [`get_issuer_alt_names_with_truncation`] if you need to know whether
/// the list was truncated.
pub fn get_issuer_alt_names(cert: &X509) -> Vec<String> {
    get_issuer_alt_names_with_truncation(cert).names
}

/// Return the Issuer Alternative Names with truncation information.
///
/// This includes DNS names, email addresses, URIs, and IP addresses.
/// Note: Issuer Alternative Names are rarely used in practice.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
///
/// # Returns
/// An [`AltNamesResult`] containing the names and a flag indicating whether
/// the list was truncated.
pub fn get_issuer_alt_names_with_truncation(cert: &X509) -> AltNamesResult {
    cert.issuer_alt_names()
        .map(|ians| {
            // First, filter to get only valid/supported IAN types
            let valid_names: Vec<String> = ians
                .into_iter()
                .filter_map(|ian| san_to_string(&ian))
                .collect();

            // Check if we need to truncate based on valid entries count
            let was_truncated = valid_names.len() > MAX_ALT_NAMES;
            if was_truncated {
                log_san_truncation("IANs");
            }

            // Truncate if necessary
            let names = if was_truncated {
                valid_names.into_iter().take(MAX_ALT_NAMES).collect()
            } else {
                valid_names
            };

            if was_truncated {
                AltNamesResult::truncated(names)
            } else {
                AltNamesResult::new(names)
            }
        })
        .unwrap_or_default()
}

/// Convert a GeneralName to a String representation.
///
/// Supports DNS names, email addresses, URIs, and IP addresses.
/// Other SAN types (RegisteredID, OtherName, X400Address, EDIPartyName, DirectoryName)
/// are logged and skipped.
///
/// # DirectoryName Note
/// DirectoryName is not accessible via OpenSSL/BoringSSL's GeneralName API due to
/// library limitations. This is logged at warn level since DirectoryName SANs may
/// be authentication-relevant. Use `cert_der` and parse with x509_parser if
/// DirectoryName access is needed.
fn san_to_string(san: &crate::tls::x509::GeneralName) -> Option<String> {
    if let Some(dnsname) = san.dnsname() {
        return Some(dnsname.to_owned());
    }
    if let Some(uri) = san.uri() {
        return Some(uri.to_owned());
    }
    if let Some(email) = san.email() {
        return Some(email.to_owned());
    }
    if let Some(ip) = san.ipaddress() {
        return bytes_to_ip_addr(ip).map(|addr| addr.to_string());
    }

    // OpenSSL/BoringSSL's GeneralName API doesn't expose all SAN types directly.
    // We can't distinguish which unsupported type this is, but DirectoryName
    // is the most common authentication-relevant type that's missing.
    //
    // IMPORTANT: This is a known limitation of the OpenSSL backend. If you're using
    // mTLS and your certificates use DirectoryName SANs for identity, you MUST:
    // 1. Use the Rustls or S2N backend instead (they support DirectoryName), OR
    // 2. Parse the cert_der field directly with x509_parser crate
    //
    // Log at warn level with is_auth_relevant=true since this could be DirectoryName.
    log_skipped_san_type("OpenSSL-unsupported-SAN (possibly DirectoryName)", true);
    None
}


/// This type contains a list of one or more certificates and an associated private key. The leaf
/// certificate should always be first.
#[derive(Clone)]
pub struct CertKey {
    certificates: Vec<X509>,
    key: PKey<Private>,
}

impl CertKey {
    /// Create a new `CertKey` given a list of certificates and a private key.
    pub fn new(certificates: Vec<X509>, key: PKey<Private>) -> CertKey {
        assert!(
            !certificates.is_empty(),
            "expected a non-empty vector of certificates in CertKey::new"
        );

        CertKey { certificates, key }
    }

    /// Peek at the leaf certificate.
    pub fn leaf(&self) -> &X509 {
        // This is safe due to the assertion above.
        &self.certificates[0]
    }

    /// Return the key.
    pub fn key(&self) -> &PKey<Private> {
        &self.key
    }

    /// Return a slice of intermediate certificates. An empty slice means there are none.
    pub fn intermediates(&self) -> &[X509] {
        if self.certificates.len() <= 1 {
            return &[];
        }
        &self.certificates[1..]
    }

    /// Return the organization from the leaf certificate.
    pub fn organization(&self) -> Option<String> {
        get_organization(self.leaf())
    }

    /// Return the serial from the leaf certificate.
    pub fn serial(&self) -> Result<String> {
        get_serial(self.leaf())
    }
}

impl Hash for CertKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for certificate in &self.certificates {
            if let Ok(serial) = get_serial(certificate) {
                serial.hash(state)
            }
        }
    }
}

// hide private key
impl std::fmt::Debug for CertKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertKey")
            .field("X509", &self.leaf())
            .finish()
    }
}

impl std::fmt::Display for CertKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let leaf = self.leaf();
        if let Some(cn) = get_common_name(leaf) {
            // Write CN if it exists
            write!(f, "CN: {cn},")?;
        } else if let Some(org_unit) = get_organization_unit(leaf) {
            // CA cert might not have CN, so print its unit name instead
            write!(f, "Org Unit: {org_unit},")?;
        }
        write!(f, ", expire: {}", leaf.not_after())
        // ignore the details of the private key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests for RFC 2253 DN value escaping
    mod escape_dn_value_tests {
        use super::*;

        #[test]
        fn test_simple_value() {
            assert_eq!(escape_dn_value("example.com"), "example.com");
        }

        #[test]
        fn test_special_chars_escaped() {
            // All special characters: , + " \ < > ; =
            assert_eq!(escape_dn_value("a,b"), r"a\,b");
            assert_eq!(escape_dn_value("a+b"), r"a\+b");
            assert_eq!(escape_dn_value("a\"b"), r#"a\"b"#);
            assert_eq!(escape_dn_value(r"a\b"), r"a\\b");
            assert_eq!(escape_dn_value("a<b"), r"a\<b");
            assert_eq!(escape_dn_value("a>b"), r"a\>b");
            assert_eq!(escape_dn_value("a;b"), r"a\;b");
            assert_eq!(escape_dn_value("a=b"), r"a\=b");
        }

        #[test]
        fn test_leading_hash_escaped() {
            assert_eq!(escape_dn_value("#value"), r"\#value");
            // Hash in middle should not be escaped
            assert_eq!(escape_dn_value("a#b"), "a#b");
        }

        #[test]
        fn test_leading_trailing_spaces_escaped() {
            assert_eq!(escape_dn_value(" value"), r"\ value");
            assert_eq!(escape_dn_value("value "), r"value\ ");
            assert_eq!(escape_dn_value(" value "), r"\ value\ ");
            // Spaces in middle should not be escaped
            assert_eq!(escape_dn_value("a b"), "a b");
        }

        #[test]
        fn test_control_chars_hex_encoded() {
            // NUL byte
            assert_eq!(escape_dn_value("\x00"), r"\00");
            // Tab
            assert_eq!(escape_dn_value("\t"), r"\09");
            // Newline
            assert_eq!(escape_dn_value("\n"), r"\0A");
            // Carriage return
            assert_eq!(escape_dn_value("\r"), r"\0D");
            // DEL
            assert_eq!(escape_dn_value("\x7F"), r"\7F");
        }

        #[test]
        fn test_mixed_escaping() {
            // Multiple special chars
            assert_eq!(escape_dn_value("CN=test,O=org"), r"CN\=test\,O\=org");
            // Control char with special char
            assert_eq!(escape_dn_value("a\x00,b"), r"a\00\,b");
        }

        #[test]
        fn test_empty_string() {
            assert_eq!(escape_dn_value(""), "");
        }

        #[test]
        fn test_unicode_passthrough() {
            // Unicode should pass through unchanged (not hex-encoded)
            assert_eq!(escape_dn_value("日本語"), "日本語");
            assert_eq!(escape_dn_value("émoji 🎉"), "émoji 🎉");
        }
    }
}
