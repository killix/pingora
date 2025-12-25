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
    bytes_to_ip_string, log_san_truncation, log_skipped_san_type, normalize_time_to_rfc3339,
    AltNamesResult, CertificateFields, MAX_ALT_NAMES, MAX_CERT_DER_SIZE,
};
use ouroboros::self_referencing;
use pingora_error::Result;
use pingora_rustls::CertificateDer;
use std::hash::{Hash, Hasher};
use x509_parser::prelude::{FromDer, X509Certificate};

/// Get the organization and serial number associated with the given certificate
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_organization_serial(x509cert: &WrappedX509) -> Result<(Option<String>, String)> {
    let serial = get_serial(x509cert)?;
    Ok((get_organization(x509cert), serial))
}

fn get_organization_serial_x509(
    x509cert: &X509Certificate<'_>,
) -> Result<(Option<String>, String)> {
    let serial = x509cert.raw_serial_as_string();
    Ok((get_organization_x509(x509cert), serial))
}

/// Get the serial number associated with the given certificate
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_serial(x509cert: &WrappedX509) -> Result<String> {
    Ok(x509cert.borrow_cert().raw_serial_as_string())
}

/// Return the organization associated with the X509 certificate.
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_organization(x509cert: &WrappedX509) -> Option<String> {
    get_organization_x509(x509cert.borrow_cert())
}

/// Return the organization associated with the X509 certificate.
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_organization_x509(x509cert: &X509Certificate<'_>) -> Option<String> {
    x509cert
        .subject
        .iter_organization()
        .filter_map(|a| a.as_str().ok())
        .map(|a| a.to_string())
        .reduce(|cur, next| cur + &next)
}

/// Return the organization associated with the X509 certificate (as bytes).
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
///
/// # Errors
/// Returns an error if the certificate cannot be parsed as valid DER-encoded X.509.
pub fn get_organization_serial_bytes(cert: &[u8]) -> Result<(Option<String>, String)> {
    use pingora_error::{Error, ErrorType::InvalidCert};

    let (_, x509cert) = x509_parser::certificate::X509Certificate::from_der(cert)
        .map_err(|e| {
            Error::because(
                InvalidCert,
                "Failed to parse certificate from DER format",
                e,
            )
        })?;

    get_organization_serial_x509(&x509cert)
}

/// Return the organization unit associated with the X509 certificate.
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_organization_unit(x509cert: &WrappedX509) -> Option<String> {
    x509cert
        .borrow_cert()
        .subject
        .iter_organizational_unit()
        .filter_map(|a| a.as_str().ok())
        .map(|a| a.to_string())
        .reduce(|cur, next| cur + &next)
}

/// Get a combination of the common names for the given certificate
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_common_name(x509cert: &WrappedX509) -> Option<String> {
    x509cert
        .borrow_cert()
        .subject
        .iter_common_name()
        .filter_map(|a| a.as_str().ok())
        .map(|a| a.to_string())
        .reduce(|cur, next| cur + &next)
}

/// Get the `not_after` field for the valid time period for the given cert
/// see https://en.wikipedia.org/wiki/X.509#Structure_of_a_certificate
pub fn get_not_after(x509cert: &WrappedX509) -> String {
    x509cert.borrow_cert().validity.not_after.to_string()
}

/// Return the full subject Distinguished Name (DN) as a string from raw DER bytes.
pub fn get_subject_name_bytes(cert: &[u8]) -> Option<String> {
    let (_, x509cert) = x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
    let subject = x509cert.subject.to_string();
    if subject.is_empty() {
        None
    } else {
        Some(subject)
    }
}

/// Return the full issuer Distinguished Name (DN) as a string from raw DER bytes.
pub fn get_issuer_name_bytes(cert: &[u8]) -> Option<String> {
    let (_, x509cert) = x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
    let issuer = x509cert.issuer.to_string();
    if issuer.is_empty() {
        None
    } else {
        Some(issuer)
    }
}

/// Return the Subject Alternative Names (SANs) as a vector of strings from raw DER bytes.
pub fn get_subject_alt_names_bytes(cert: &[u8]) -> Vec<String> {
    let Ok((_, x509cert)) = x509_parser::certificate::X509Certificate::from_der(cert) else {
        return Vec::new();
    };
    get_subject_alt_names_x509(&x509cert)
}

/// Return the Issuer Alternative Names as a vector of strings from raw DER bytes.
pub fn get_issuer_alt_names_bytes(cert: &[u8]) -> Vec<String> {
    let Ok((_, x509cert)) = x509_parser::certificate::X509Certificate::from_der(cert) else {
        return Vec::new();
    };
    get_issuer_alt_names_x509(&x509cert)
}

/// Extract SANs from an X509Certificate.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
fn get_subject_alt_names_x509(x509cert: &X509Certificate<'_>) -> Vec<String> {
    get_subject_alt_names_x509_with_truncation(x509cert).names
}

/// Extract SANs from an X509Certificate with truncation tracking.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
fn get_subject_alt_names_x509_with_truncation(x509cert: &X509Certificate<'_>) -> AltNamesResult {
    x509cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san_ext| {
            // First, filter to get only valid/supported SAN types
            let valid_names: Vec<String> = san_ext
                .value
                .general_names
                .iter()
                .filter_map(|name| general_name_to_string(name))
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

/// Extract Issuer Alternative Names from an X509Certificate.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
fn get_issuer_alt_names_x509(x509cert: &X509Certificate<'_>) -> Vec<String> {
    get_issuer_alt_names_x509_with_truncation(x509cert).names
}

/// Extract Issuer Alternative Names from an X509Certificate with truncation tracking.
/// Limited to [`MAX_ALT_NAMES`] entries to prevent memory exhaustion.
fn get_issuer_alt_names_x509_with_truncation(x509cert: &X509Certificate<'_>) -> AltNamesResult {
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::oid_registry::OID_X509_EXT_ISSUER_ALT_NAME;

    // Access the issuer alternative name extension via get_extension_unique
    x509cert
        .get_extension_unique(&OID_X509_EXT_ISSUER_ALT_NAME)
        .ok()
        .flatten()
        .and_then(|ext| match ext.parsed_extension() {
            ParsedExtension::IssuerAlternativeName(ian) => {
                // First, filter to get only valid/supported IAN types
                let valid_names: Vec<String> = ian
                    .general_names
                    .iter()
                    .filter_map(|name| general_name_to_string(name))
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

                Some(if was_truncated {
                    AltNamesResult::truncated(names)
                } else {
                    AltNamesResult::new(names)
                })
            }
            _ => None,
        })
        .unwrap_or_default()
}

/// Convert a GeneralName to a string representation.
/// Supports DNS names, email addresses, URIs, IP addresses, and Directory names.
fn general_name_to_string(name: &x509_parser::extensions::GeneralName<'_>) -> Option<String> {
    use x509_parser::extensions::GeneralName;

    match name {
        GeneralName::DNSName(dns) => Some(dns.to_string()),
        GeneralName::RFC822Name(email) => Some(email.to_string()),
        GeneralName::URI(uri) => Some(uri.to_string()),
        GeneralName::IPAddress(ip_bytes) => bytes_to_ip_string(ip_bytes),
        GeneralName::DirectoryName(dn) => Some(dn.to_string()),
        name => {
            // Log the type discriminant only, not the value which may contain sensitive data
            let (type_name, is_auth_relevant) = match name {
                // OtherName can contain authentication data (e.g., UPN in AD)
                GeneralName::OtherName(_, _) => ("OtherName", true),
                GeneralName::X400Address(_) => ("X400Address", false),
                GeneralName::EDIPartyName(_) => ("EDIPartyName", false),
                GeneralName::RegisteredID(_) => ("RegisteredID", false),
                _ => ("Unknown", false),
            };
            log_skipped_san_type(type_name, is_auth_relevant);
            None
        }
    }
}


/// Return the common name from raw DER bytes.
pub fn get_common_name_bytes(cert: &[u8]) -> Option<String> {
    let (_, x509cert) = x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
    let cn = x509cert
        .subject
        .iter_common_name()
        .filter_map(|a| a.as_str().ok())
        .map(|a| a.to_string())
        .next();
    cn
}

/// Extract all certificate fields from raw DER bytes in a single parse operation.
///
/// This is more efficient than calling individual `get_*_bytes` functions when
/// multiple fields are needed, as it only parses the DER certificate once.
///
/// Returns `CertificateFields::default()` if DER parsing fails, with a warning log
/// indicating the failure reason.
///
/// # Time Format
/// The `not_before` and `not_after` fields are normalized to RFC 3339 format
/// for cross-backend consistency.
pub fn extract_certificate_fields(cert: &[u8]) -> CertificateFields {
    let x509cert = match x509_parser::certificate::X509Certificate::from_der(cert) {
        Ok((_, cert)) => cert,
        Err(e) => {
            // Security: Log at warn level so operators can detect malformed certificates.
            // Only log the error kind, not the full debug representation which may
            // contain partial certificate data that could be sensitive.
            let error_kind = match &e {
                x509_parser::nom::Err::Incomplete(_) => "incomplete data".to_string(),
                x509_parser::nom::Err::Error(inner) | x509_parser::nom::Err::Failure(inner) => {
                    // BerError Display is safe and doesn't include raw data
                    format!("{}", inner)
                }
            };
            log::warn!(
                "Failed to parse DER certificate ({} bytes): {}",
                cert.len(),
                error_kind
            );
            return CertificateFields::default();
        }
    };

    let organization = get_organization_x509(&x509cert);
    let serial_number = Some(x509cert.raw_serial_as_string());

    let subject = x509cert.subject.to_string();
    let subject_name = if subject.is_empty() {
        None
    } else {
        Some(subject)
    };

    let issuer = x509cert.issuer.to_string();
    let issuer_name = if issuer.is_empty() {
        None
    } else {
        Some(issuer)
    };

    let common_name = x509cert
        .subject
        .iter_common_name()
        .filter_map(|a| a.as_str().ok())
        .map(|a| a.to_string())
        .next();

    // Use with_truncation variants for accurate truncation tracking
    let san_result = get_subject_alt_names_x509_with_truncation(&x509cert);
    let ian_result = get_issuer_alt_names_x509_with_truncation(&x509cert);
    let alt_names_truncated = san_result.was_truncated || ian_result.was_truncated;

    // Extract validity period and normalize to RFC 3339 for cross-backend consistency
    let not_before = normalize_time_to_rfc3339(&x509cert.validity.not_before.to_string());
    let not_after = normalize_time_to_rfc3339(&x509cert.validity.not_after.to_string());

    // Store the raw DER bytes for direct certificate access, with size limit
    let cert_der = if cert.len() <= MAX_CERT_DER_SIZE {
        cert.to_vec()
    } else {
        log::warn!(
            "Certificate DER size ({} bytes) exceeds MAX_CERT_DER_SIZE ({}), not storing",
            cert.len(),
            MAX_CERT_DER_SIZE
        );
        Vec::new()
    };

    CertificateFields {
        organization,
        serial_number,
        subject_name,
        subject_alt_names: san_result.names,
        issuer_name,
        issuer_alt_names: ian_result.names,
        alt_names_truncated,
        common_name,
        not_before,
        not_after,
        cert_der,
    }
}

/// This type contains a list of one or more certificates and an associated private key. The leaf
/// certificate should always be first.
pub struct CertKey {
    key: Vec<u8>,
    certificates: Vec<WrappedX509>,
}

#[self_referencing]
#[derive(Debug)]
pub struct WrappedX509 {
    raw_cert: Vec<u8>,

    #[borrows(raw_cert)]
    #[covariant]
    cert: X509Certificate<'this>,
}

fn parse_x509<C>(raw_cert: &C) -> Result<X509Certificate<'_>>
where
    C: AsRef<[u8]>,
{
    use pingora_error::{Error, ErrorType::InvalidCert};
    X509Certificate::from_der(raw_cert.as_ref())
        .map(|(_, cert)| cert)
        .map_err(|e| {
            Error::because(
                InvalidCert,
                "Failed to parse certificate from DER format",
                e,
            )
        })
}

impl Clone for CertKey {
    fn clone(&self) -> Self {
        CertKey {
            key: self.key.clone(),
            certificates: self
                .certificates
                .iter()
                .filter_map(|wrapper| {
                    WrappedX509::try_new(wrapper.borrow_raw_cert().clone(), |raw| {
                        parse_x509(raw)
                    })
                    .ok()
                })
                .collect::<Vec<_>>(),
        }
    }
}

impl CertKey {
    /// Create a new `CertKey` given a list of certificates and a private key.
    ///
    /// # Errors
    /// Returns an error if any certificate fails to parse as valid X.509 DER.
    pub fn new(certificates: Vec<Vec<u8>>, key: Vec<u8>) -> Result<CertKey> {
        use pingora_error::{Error, ErrorType::InvalidCert};

        if certificates.is_empty() || certificates.first().map(|c| c.is_empty()).unwrap_or(true) {
            return Err(Error::explain(
                InvalidCert,
                "expected a non-empty vector of certificates in CertKey::new",
            ));
        }

        let parsed_certs: Result<Vec<WrappedX509>> = certificates
            .into_iter()
            .map(|raw_cert| {
                WrappedX509::try_new(raw_cert, |raw| parse_x509(raw)).map_err(|e| {
                    Error::because(InvalidCert, "Failed to parse certificate in CertKey", e)
                })
            })
            .collect();

        Ok(CertKey {
            key,
            certificates: parsed_certs?,
        })
    }

    /// Peek at the leaf certificate.
    pub fn leaf(&self) -> &WrappedX509 {
        // This is safe due to the assertion in creation of a `CertKey`
        &self.certificates[0]
    }

    /// Return the key.
    pub fn key(&self) -> &Vec<u8> {
        &self.key
    }

    /// Return a slice of intermediate certificates. An empty slice means there are none.
    pub fn intermediates(&self) -> Vec<&WrappedX509> {
        self.certificates.iter().skip(1).collect()
    }

    /// Return the organization from the leaf certificate.
    pub fn organization(&self) -> Option<String> {
        get_organization(self.leaf())
    }

    /// Return the serial from the leaf certificate.
    pub fn serial(&self) -> String {
        get_serial(self.leaf()).unwrap()
    }
}

impl WrappedX509 {
    pub fn not_after(&self) -> String {
        self.borrow_cert().validity.not_after.to_string()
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
        write!(f, ", expire: {}", get_not_after(leaf))
        // ignore the details of the private key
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

impl<'a> From<&'a WrappedX509> for CertificateDer<'static> {
    fn from(value: &'a WrappedX509) -> Self {
        CertificateDer::from(value.borrow_raw_cert().as_slice().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod bytes_to_ip_tests {
        use super::*;

        #[test]
        fn test_ipv4_conversion() {
            let result = bytes_to_ip_string(&[192, 168, 1, 1]);
            assert_eq!(result, Some("192.168.1.1".to_string()));
        }

        #[test]
        fn test_ipv6_conversion() {
            let ipv6_bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let result = bytes_to_ip_string(&ipv6_bytes);
            assert_eq!(result, Some("::1".to_string()));
        }

        #[test]
        fn test_invalid_length() {
            assert_eq!(bytes_to_ip_string(&[1, 2, 3]), None);
            assert_eq!(bytes_to_ip_string(&[1, 2, 3, 4, 5]), None);
            assert_eq!(bytes_to_ip_string(&[]), None);
        }
    }

    mod certificate_fields_tests {
        use super::*;

        #[test]
        fn test_default_fields() {
            let fields = CertificateFields::default();
            assert!(fields.organization.is_none());
            assert!(fields.serial_number.is_none());
            assert!(fields.subject_name.is_none());
            assert!(fields.subject_alt_names.is_empty());
            assert!(fields.issuer_name.is_none());
            assert!(fields.issuer_alt_names.is_empty());
            assert!(fields.common_name.is_none());
        }

        #[test]
        fn test_extract_invalid_der() {
            let invalid_der = b"not a valid certificate";
            let fields = extract_certificate_fields(invalid_der);
            // Should return defaults for invalid input
            assert!(fields.organization.is_none());
            assert!(fields.subject_name.is_none());
        }

        #[test]
        fn test_extract_empty_input() {
            let fields = extract_certificate_fields(&[]);
            assert!(fields.organization.is_none());
        }
    }
}
