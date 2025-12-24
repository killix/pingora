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

//! TLS information from the TLS connection
//!
//! # Cross-Backend Compatibility
//!
//! Pingora supports multiple TLS backends (OpenSSL/BoringSSL, Rustls, S2N). While this
//! module provides a unified interface, there are subtle differences in how each backend
//! formats certificate data:
//!
//! ## Time Format (Cross-Backend Consistent)
//! All backends normalize certificate validity times to RFC 3339 format:
//! `"2024-01-15T00:00:00Z"` (always UTC). This ensures consistent behavior
//! regardless of which TLS backend is used.
//!
//! ## Distinguished Name (DN) Format
//! All backends aim to produce RFC 2253 formatted strings for `subject_name` and
//! `issuer_name`, but minor differences may occur:
//!
//! | Aspect | OpenSSL/BoringSSL | Rustls/S2N |
//! |--------|-------------------|------------|
//! | Implementation | Custom RFC 2253 | x509_parser native |
//! | Attribute order | Reversed (RFC 2253 compliant) | May vary |
//! | Unknown OIDs | Dotted notation (e.g., "1.2.3.4") | May differ |
//! | Whitespace | No spaces after commas | May have minor variations |
//!
//! **Recommendation**: For reliable certificate identity comparison, prefer using
//! `cert_digest` (SHA-256 hash) over string fields. For programmatic DN parsing,
//! use the raw certificate bytes from `cert_der` and a dedicated X.509 library.
//!
//! ## Subject Alternative Name (SAN) Support
//!
//! All backends extract these SAN types:
//! - DNS names (e.g., `"example.com"`)
//! - Email addresses (RFC822Name)
//! - URIs (e.g., `"https://example.com"`)
//! - IP addresses (v4 and v6, as strings like `"192.168.1.1"` or `"::1"`)
//!
//! **DirectoryName SANs** are only supported by Rustls and S2N backends.
//! OpenSSL/BoringSSL cannot extract DirectoryName SANs due to API limitations.
//! If you need DirectoryName access with OpenSSL, parse `cert_der` directly
//! using a library like `x509_parser`.
//!
//! Other SAN types (RegisteredID, OtherName, X400Address, EDIPartyName) are logged
//! at debug level and skipped.
//!
//! ## SAN Limits
//! To prevent memory exhaustion from maliciously crafted certificates, SAN and IAN
//! extraction is limited to 100 entries per certificate. Excess entries are logged and
//! truncated. The `alt_names_truncated` field indicates whether truncation occurred.

use std::any::Any;
use std::borrow::Cow;
use std::sync::Arc;

/// The TLS connection information
///
/// This struct contains certificate details extracted from the peer's certificate
/// during TLS handshake. All DN (Distinguished Name) fields use RFC 2253 format
/// (e.g., `"CN=example.com,O=Example,C=US"`).
///
/// # SAN Types Supported
/// The `subject_alt_names` and `issuer_alt_names` fields include:
/// - DNS names
/// - Email addresses (RFC822Name)
/// - URIs
/// - IP addresses (v4 and v6)
/// - Directory names (as RFC 2253 strings)
///
/// Other SAN types (RegisteredID, OtherName) are logged and skipped.
///
/// # Cross-Backend Notes
/// See the [module-level documentation](self) for details on format differences
/// between TLS backends. For reliable certificate identity comparison, prefer
/// using `cert_digest` over string fields.
#[derive(Clone, Debug)]
pub struct SslDigest {
    /// The cipher used
    pub cipher: Cow<'static, str>,
    /// The TLS version of this connection
    pub version: Cow<'static, str>,
    /// The organization of the peer's certificate
    pub organization: Option<String>,
    /// The serial number of the peer's certificate
    pub serial_number: Option<String>,
    /// The digest of the peer's certificate (SHA-256)
    pub cert_digest: Vec<u8>,
    /// The full subject Distinguished Name (DN) in RFC 2253 format
    /// Example: `"CN=example.com,O=Example Inc,C=US"`
    pub subject_name: Option<String>,
    /// The Subject Alternative Names (SANs) of the peer's certificate.
    ///
    /// Includes DNS names, emails, URIs, IPs, and directory names.
    ///
    /// # Important
    /// This list may be **incomplete** if the certificate contains more than 100 SANs.
    /// Excess SANs are truncated for DoS protection. Check [`crate::utils::tls::san_truncation_count()`]
    /// to monitor truncation events. If you need to access all SANs, use [`cert_der`](Self::cert_der)
    /// and parse the certificate directly.
    pub subject_alt_names: Vec<String>,
    /// The full issuer Distinguished Name (DN) in RFC 2253 format
    /// Example: `"CN=Example CA,O=Example Inc,C=US"`
    pub issuer_name: Option<String>,
    /// The Issuer Alternative Names of the peer's certificate (rare).
    ///
    /// Same types as [`subject_alt_names`](Self::subject_alt_names).
    ///
    /// # Important
    /// This list may be **incomplete** if the certificate contains more than 100 IANs.
    /// See [`subject_alt_names`](Self::subject_alt_names) for details on truncation handling.
    pub issuer_alt_names: Vec<String>,
    /// Indicates whether SANs or IANs were truncated due to exceeding the limit.
    ///
    /// If `true`, the `subject_alt_names` and/or `issuer_alt_names` fields are incomplete.
    /// Applications requiring complete SAN access should parse [`cert_der`](Self::cert_der) directly.
    ///
    /// This flag is set when the certificate contains more than 100 SANs or IANs
    /// (see [`crate::utils::tls::MAX_ALT_NAMES`]).
    pub alt_names_truncated: bool,
    /// The Common Name (CN) from the peer's certificate subject
    pub common_name: Option<String>,
    /// Certificate validity start time (notBefore) as an RFC 3339 / ISO 8601 string.
    ///
    /// Format: `"2024-01-15T00:00:00Z"` (UTC)
    ///
    /// This field is `None` if the peer did not present a certificate or if
    /// the validity period could not be extracted.
    pub not_before: Option<String>,
    /// Certificate validity end time (notAfter) as an RFC 3339 / ISO 8601 string.
    ///
    /// Format: `"2025-01-15T23:59:59Z"` (UTC)
    ///
    /// This field is `None` if the peer did not present a certificate or if
    /// the validity period could not be extracted.
    ///
    /// # Security Note
    /// Applications implementing mTLS should check this field to reject expired
    /// certificates if additional application-level validation is required beyond
    /// the TLS library's built-in checks.
    pub not_after: Option<String>,
    /// The raw DER-encoded peer certificate bytes.
    ///
    /// This field provides direct access to the peer's certificate for applications
    /// that need to:
    /// - Access certificate extensions not exposed via other fields
    /// - Perform custom validation or parsing
    /// - Forward the certificate to other services
    ///
    /// This is an empty `Vec` if the peer did not present a certificate.
    ///
    /// # Performance Note
    /// This field contains a copy of the certificate bytes. For memory-sensitive
    /// applications that don't need this field, consider using [`SslDigest::builder()`]
    /// and not setting `cert_der`.
    pub cert_der: Vec<u8>,
    /// The user-defined TLS data
    pub extension: SslDigestExtension,
}

impl SslDigest {
    /// Create a new SslDigest with basic fields.
    ///
    /// This is the legacy constructor maintained for backward compatibility.
    /// For new code, prefer using [`SslDigest::builder()`] which provides access
    /// to all certificate fields.
    ///
    /// # Arguments
    /// * `cipher` - The cipher suite name
    /// * `version` - The TLS version string
    /// * `organization` - Organization from the certificate subject
    /// * `serial_number` - Certificate serial number as hex string
    /// * `cert_digest` - SHA-256 hash of the DER-encoded certificate
    ///
    /// # Example
    /// ```ignore
    /// let digest = SslDigest::new(
    ///     "TLS_AES_256_GCM_SHA384",
    ///     "TLSv1.3",
    ///     Some("Example Corp".to_string()),
    ///     Some("01AB".to_string()),
    ///     vec![0xab, 0xcd, ...],
    /// );
    /// ```
    pub fn new<S>(
        cipher: S,
        version: S,
        organization: Option<String>,
        serial_number: Option<String>,
        cert_digest: Vec<u8>,
    ) -> Self
    where
        S: Into<Cow<'static, str>>,
    {
        SslDigest {
            cipher: cipher.into(),
            version: version.into(),
            organization,
            serial_number,
            cert_digest,
            subject_name: None,
            subject_alt_names: Vec::new(),
            issuer_name: None,
            issuer_alt_names: Vec::new(),
            alt_names_truncated: false,
            common_name: None,
            not_before: None,
            not_after: None,
            cert_der: Vec::new(),
            extension: SslDigestExtension::default(),
        }
    }

    /// Create a builder for constructing an SslDigest incrementally.
    ///
    /// This is the preferred way to construct an SslDigest when working with
    /// certificate fields, as it allows setting only the fields that are available.
    ///
    /// # Example
    /// ```ignore
    /// let digest = SslDigest::builder()
    ///     .cipher("TLS_AES_256_GCM_SHA384")
    ///     .version("TLSv1.3")
    ///     .common_name(Some("example.com".to_string()))
    ///     .build();
    /// ```
    pub fn builder() -> SslDigestBuilder {
        SslDigestBuilder::default()
    }

    /// Returns the certificate fingerprint as a lowercase hex string.
    ///
    /// The fingerprint is the SHA-256 hash of the DER-encoded certificate,
    /// formatted as a lowercase hex string without separators.
    ///
    /// # Returns
    /// * `Some(String)` - The 64-character hex fingerprint (e.g., "a1b2c3...")
    /// * `None` - If no peer certificate was presented
    ///
    /// # Example
    /// ```ignore
    /// if let Some(fp) = digest.cert_fingerprint_hex() {
    ///     println!("Certificate fingerprint: {}", fp);
    /// }
    /// ```
    pub fn cert_fingerprint_hex(&self) -> Option<String> {
        if self.cert_digest.is_empty() {
            return None;
        }
        Some(
            self.cert_digest
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect(),
        )
    }

    /// Returns the certificate fingerprint formatted with colons.
    ///
    /// This matches the common display format used by browsers and OpenSSL:
    /// `"A1:B2:C3:D4:..."`
    ///
    /// # Returns
    /// * `Some(String)` - The fingerprint with colon separators
    /// * `None` - If no peer certificate was presented
    ///
    /// # Example
    /// ```ignore
    /// if let Some(fp) = digest.cert_fingerprint_display() {
    ///     println!("SHA-256: {}", fp);  // "SHA-256: A1:B2:C3:..."
    /// }
    /// ```
    pub fn cert_fingerprint_display(&self) -> Option<String> {
        if self.cert_digest.is_empty() {
            return None;
        }
        Some(
            self.cert_digest
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>()
                .join(":"),
        )
    }

    /// Verify the certificate fingerprint matches an expected value.
    ///
    /// This provides constant-time comparison to prevent timing attacks when
    /// validating certificate pinning.
    ///
    /// # Arguments
    /// * `expected` - The expected fingerprint as raw bytes (32 bytes for SHA-256)
    ///
    /// # Returns
    /// * `true` - The fingerprint matches exactly (same length and content)
    /// * `false` - No certificate, length mismatch, or content doesn't match
    ///
    /// # Security Note
    /// This comparison is performed in constant time to prevent timing-based
    /// side-channel attacks. The function:
    /// - Always iterates over all bytes of both inputs
    /// - Uses bitwise operations that don't short-circuit
    /// - Returns the result only after all comparisons complete
    ///
    /// # Example
    /// ```ignore
    /// let pinned_fp = hex::decode("a1b2c3...").unwrap();
    /// if !digest.verify_fingerprint(&pinned_fp) {
    ///     return Err("Certificate pinning validation failed");
    /// }
    /// ```
    pub fn verify_fingerprint(&self, expected: &[u8]) -> bool {
        // Constant-time comparison that doesn't leak length or presence information
        //
        // We accumulate differences in `result` and track length match separately.
        // The final check combines both conditions in constant time.

        let digest = &self.cert_digest;
        let digest_len = digest.len();
        let expected_len = expected.len();

        // Use XOR to accumulate differences - any bit difference sets bits in result
        let mut result = 0u8;

        // Always iterate over the longer of the two to avoid timing leaks
        let max_len = digest_len.max(expected_len);

        for i in 0..max_len {
            // Use 0xFF as a sentinel for out-of-bounds access
            // This ensures we always do the same work regardless of lengths
            let a = digest.get(i).copied().unwrap_or(0xFF);
            let b = expected.get(i).copied().unwrap_or(0x00);
            result |= a ^ b;
        }

        // Both conditions must be true:
        // 1. No byte differences found (result == 0)
        // 2. Lengths match exactly
        // 3. Neither input is empty (prevents matching two empty slices)
        //
        // Combine checks in a way that doesn't short-circuit
        let length_match = (digest_len == expected_len) as u8;
        let not_empty = (!digest.is_empty()) as u8;
        let no_diff = (result == 0) as u8;

        // All three conditions must be 1 (true)
        (length_match & not_empty & no_diff) == 1
    }

    /// Check if a peer certificate was presented.
    ///
    /// # Returns
    /// * `true` - A peer certificate was presented during TLS handshake
    /// * `false` - No peer certificate (anonymous or server-only TLS)
    pub fn has_peer_certificate(&self) -> bool {
        !self.cert_digest.is_empty()
    }
}

/// Builder for constructing [`SslDigest`] instances.
///
/// Use [`SslDigest::builder()`] to create a new builder, then chain method
/// calls to set fields, and finally call [`build()`](Self::build) to create
/// the `SslDigest`.
///
/// # Memory Optimization
///
/// For high-connection-count servers, you can skip storing the raw certificate
/// bytes to save memory:
///
/// ```ignore
/// let digest = SslDigest::builder()
///     .cipher(cipher)
///     .version(version)
///     .skip_cert_der(true)  // Don't store raw DER bytes
///     .build();
/// ```
///
/// When `skip_cert_der` is set, any value passed to `cert_der()` will be ignored.
#[derive(Default)]
pub struct SslDigestBuilder {
    cipher: Cow<'static, str>,
    version: Cow<'static, str>,
    organization: Option<String>,
    serial_number: Option<String>,
    cert_digest: Vec<u8>,
    subject_name: Option<String>,
    subject_alt_names: Vec<String>,
    issuer_name: Option<String>,
    issuer_alt_names: Vec<String>,
    alt_names_truncated: bool,
    common_name: Option<String>,
    not_before: Option<String>,
    not_after: Option<String>,
    cert_der: Vec<u8>,
    skip_cert_der: bool,
}

impl SslDigestBuilder {
    /// Set the cipher suite.
    pub fn cipher<S: Into<Cow<'static, str>>>(mut self, cipher: S) -> Self {
        self.cipher = cipher.into();
        self
    }

    /// Set the TLS version.
    pub fn version<S: Into<Cow<'static, str>>>(mut self, version: S) -> Self {
        self.version = version.into();
        self
    }

    /// Set the organization from the certificate subject.
    pub fn organization(mut self, organization: Option<String>) -> Self {
        self.organization = organization;
        self
    }

    /// Set the certificate serial number.
    pub fn serial_number(mut self, serial_number: Option<String>) -> Self {
        self.serial_number = serial_number;
        self
    }

    /// Set the certificate digest (SHA-256 hash).
    pub fn cert_digest(mut self, cert_digest: Vec<u8>) -> Self {
        self.cert_digest = cert_digest;
        self
    }

    /// Set the subject Distinguished Name.
    pub fn subject_name(mut self, subject_name: Option<String>) -> Self {
        self.subject_name = subject_name;
        self
    }

    /// Set the Subject Alternative Names.
    pub fn subject_alt_names(mut self, subject_alt_names: Vec<String>) -> Self {
        self.subject_alt_names = subject_alt_names;
        self
    }

    /// Set the issuer Distinguished Name.
    pub fn issuer_name(mut self, issuer_name: Option<String>) -> Self {
        self.issuer_name = issuer_name;
        self
    }

    /// Set the Issuer Alternative Names.
    pub fn issuer_alt_names(mut self, issuer_alt_names: Vec<String>) -> Self {
        self.issuer_alt_names = issuer_alt_names;
        self
    }

    /// Set whether alternative names were truncated.
    ///
    /// This should be set to `true` if SANs or IANs were truncated due to
    /// exceeding [`crate::utils::tls::MAX_ALT_NAMES`].
    pub fn alt_names_truncated(mut self, truncated: bool) -> Self {
        self.alt_names_truncated = truncated;
        self
    }

    /// Set the Common Name from the certificate subject.
    pub fn common_name(mut self, common_name: Option<String>) -> Self {
        self.common_name = common_name;
        self
    }

    /// Set the certificate validity start time (notBefore).
    ///
    /// Expected format: RFC 3339 / ISO 8601 (e.g., `"2024-01-15T00:00:00Z"`)
    pub fn not_before(mut self, not_before: Option<String>) -> Self {
        self.not_before = not_before;
        self
    }

    /// Set the certificate validity end time (notAfter).
    ///
    /// Expected format: RFC 3339 / ISO 8601 (e.g., `"2025-01-15T23:59:59Z"`)
    pub fn not_after(mut self, not_after: Option<String>) -> Self {
        self.not_after = not_after;
        self
    }

    /// Set the raw DER-encoded certificate bytes.
    ///
    /// This is optional and only needed if direct certificate access is required.
    /// If [`skip_cert_der(true)`](Self::skip_cert_der) was called, this value will
    /// be ignored during [`build()`](Self::build).
    pub fn cert_der(mut self, cert_der: Vec<u8>) -> Self {
        self.cert_der = cert_der;
        self
    }

    /// Skip storing the raw DER-encoded certificate bytes.
    ///
    /// When set to `true`, the `cert_der` field will be empty in the built
    /// [`SslDigest`], regardless of any value passed to [`cert_der()`](Self::cert_der).
    ///
    /// # Use Cases
    ///
    /// - **Memory optimization**: For servers handling many concurrent connections,
    ///   skipping `cert_der` storage can significantly reduce memory usage
    ///   (up to 64KB per connection).
    /// - **When raw cert access is not needed**: If you only need parsed fields
    ///   like `subject_name`, `common_name`, etc.
    ///
    /// # Trade-offs
    ///
    /// When `skip_cert_der` is `true`:
    /// - You cannot access DirectoryName SANs with OpenSSL (they require DER parsing)
    /// - You cannot perform additional custom certificate parsing
    /// - You cannot forward the raw certificate to other services
    ///
    /// Default is `false` (store cert_der).
    pub fn skip_cert_der(mut self, skip: bool) -> Self {
        self.skip_cert_der = skip;
        self
    }

    /// Build the [`SslDigest`].
    ///
    /// This method applies size limits to all string fields to prevent DoS attacks
    /// from maliciously crafted certificates with excessively long fields.
    ///
    /// # Field Size Limits
    /// - DN fields (`subject_name`, `issuer_name`): [`crate::utils::tls::MAX_STRING_FIELD_SIZE`] (8KB)
    /// - Other string fields (`organization`, `common_name`, etc.): [`crate::utils::tls::MAX_STRING_FIELD_SIZE`] (8KB)
    /// - Individual SAN/IAN entries: [`crate::utils::tls::MAX_SAN_ENTRY_SIZE`] (2KB)
    ///
    /// # Debug Assertions
    /// In debug builds, this will log a warning if `cipher` or `version` are empty,
    /// as this may indicate an incomplete TLS handshake or misconfiguration.
    pub fn build(self) -> SslDigest {
        use crate::utils::tls::{
            truncate_optional_string_field, truncate_san_entry, truncate_string_field,
        };

        // Warn in debug builds if essential fields are missing
        #[cfg(debug_assertions)]
        {
            if self.cipher.is_empty() {
                log::debug!("SslDigest built with empty cipher - was the TLS handshake completed?");
            }
            if self.version.is_empty() {
                log::debug!(
                    "SslDigest built with empty version - was the TLS handshake completed?"
                );
            }
        }

        // Apply size limits to all string fields
        let organization = truncate_optional_string_field(self.organization, "organization");
        let serial_number = truncate_optional_string_field(self.serial_number, "serial_number");
        let subject_name = truncate_optional_string_field(self.subject_name, "subject_name");
        let issuer_name = truncate_optional_string_field(self.issuer_name, "issuer_name");
        let common_name = truncate_optional_string_field(self.common_name, "common_name");

        // Apply size limits to SAN/IAN entries
        let subject_alt_names: Vec<String> = self
            .subject_alt_names
            .into_iter()
            .map(truncate_san_entry)
            .collect();

        let issuer_alt_names: Vec<String> = self
            .issuer_alt_names
            .into_iter()
            .map(truncate_san_entry)
            .collect();

        // Cipher and version are typically short static strings, but apply limits just in case
        let cipher = if self.cipher.len() > 256 {
            log::warn!("Cipher string unusually long ({}), truncating", self.cipher.len());
            Cow::Owned(truncate_string_field(self.cipher.into_owned(), "cipher"))
        } else {
            self.cipher
        };

        let version = if self.version.len() > 64 {
            log::warn!("Version string unusually long ({}), truncating", self.version.len());
            Cow::Owned(truncate_string_field(self.version.into_owned(), "version"))
        } else {
            self.version
        };

        SslDigest {
            cipher,
            version,
            organization,
            serial_number,
            cert_digest: self.cert_digest,
            subject_name,
            subject_alt_names,
            issuer_name,
            issuer_alt_names,
            alt_names_truncated: self.alt_names_truncated,
            common_name,
            not_before: self.not_before,
            not_after: self.not_after,
            // Respect skip_cert_der flag
            cert_der: if self.skip_cert_der {
                Vec::new()
            } else {
                self.cert_der
            },
            extension: SslDigestExtension::default(),
        }
    }
}

/// The user-defined TLS data
#[derive(Clone, Debug, Default)]
pub struct SslDigestExtension {
    value: Option<Arc<dyn Any + Send + Sync>>,
}

impl SslDigestExtension {
    /// Retrieves a reference to the user-defined TLS data if it matches the specified type.
    ///
    /// Returns `None` if no data has been set or if the data is not of type `T`.
    pub fn get<T>(&self) -> Option<&T>
    where
        T: Send + Sync + 'static,
    {
        self.value.as_ref().and_then(|v| v.downcast_ref::<T>())
    }

    #[allow(dead_code)]
    pub(crate) fn set(&mut self, value: Arc<dyn Any + Send + Sync>) {
        self.value = Some(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_digest(cert_digest: Vec<u8>) -> SslDigest {
        SslDigest::builder()
            .cipher("TLS_AES_256_GCM_SHA384")
            .version("TLSv1.3")
            .cert_digest(cert_digest)
            .build()
    }

    mod fingerprint_tests {
        use super::*;

        #[test]
        fn test_fingerprint_hex() {
            let digest = create_test_digest(vec![0xab, 0xcd, 0xef, 0x12]);
            let hex = digest.cert_fingerprint_hex();
            assert_eq!(hex, Some("abcdef12".to_string()));
        }

        #[test]
        fn test_fingerprint_hex_empty() {
            let digest = create_test_digest(vec![]);
            assert_eq!(digest.cert_fingerprint_hex(), None);
        }

        #[test]
        fn test_fingerprint_display() {
            let digest = create_test_digest(vec![0xab, 0xcd, 0xef]);
            let display = digest.cert_fingerprint_display();
            assert_eq!(display, Some("AB:CD:EF".to_string()));
        }

        #[test]
        fn test_fingerprint_display_empty() {
            let digest = create_test_digest(vec![]);
            assert_eq!(digest.cert_fingerprint_display(), None);
        }

        #[test]
        fn test_verify_fingerprint_match() {
            let fp = vec![0x01, 0x02, 0x03, 0x04];
            let digest = create_test_digest(fp.clone());
            assert!(digest.verify_fingerprint(&fp));
        }

        #[test]
        fn test_verify_fingerprint_mismatch() {
            let digest = create_test_digest(vec![0x01, 0x02, 0x03, 0x04]);
            assert!(!digest.verify_fingerprint(&[0x01, 0x02, 0x03, 0x05]));
        }

        #[test]
        fn test_verify_fingerprint_wrong_length() {
            let digest = create_test_digest(vec![0x01, 0x02, 0x03, 0x04]);
            assert!(!digest.verify_fingerprint(&[0x01, 0x02, 0x03]));
        }

        #[test]
        fn test_verify_fingerprint_empty_digest() {
            let digest = create_test_digest(vec![]);
            assert!(!digest.verify_fingerprint(&[0x01, 0x02]));
        }

        #[test]
        fn test_has_peer_certificate() {
            let digest = create_test_digest(vec![0x01]);
            assert!(digest.has_peer_certificate());

            let empty_digest = create_test_digest(vec![]);
            assert!(!empty_digest.has_peer_certificate());
        }

        // Constant-time verify_fingerprint tests
        #[test]
        fn test_verify_fingerprint_empty_expected() {
            let digest = create_test_digest(vec![0x01, 0x02, 0x03, 0x04]);
            assert!(!digest.verify_fingerprint(&[]));
        }

        #[test]
        fn test_verify_fingerprint_both_empty() {
            let digest = create_test_digest(vec![]);
            assert!(!digest.verify_fingerprint(&[]));
        }

        #[test]
        fn test_verify_fingerprint_longer_expected() {
            let digest = create_test_digest(vec![0x01, 0x02]);
            assert!(!digest.verify_fingerprint(&[0x01, 0x02, 0x03, 0x04]));
        }

        #[test]
        fn test_verify_fingerprint_all_zeros() {
            let digest = create_test_digest(vec![0x00, 0x00, 0x00, 0x00]);
            assert!(digest.verify_fingerprint(&[0x00, 0x00, 0x00, 0x00]));
        }

        #[test]
        fn test_verify_fingerprint_all_ones() {
            let digest = create_test_digest(vec![0xFF, 0xFF, 0xFF, 0xFF]);
            assert!(digest.verify_fingerprint(&[0xFF, 0xFF, 0xFF, 0xFF]));
        }

        #[test]
        fn test_verify_fingerprint_single_bit_difference() {
            let digest = create_test_digest(vec![0x01, 0x02, 0x03, 0x04]);
            // Last bit is different
            assert!(!digest.verify_fingerprint(&[0x01, 0x02, 0x03, 0x05]));
            // First bit is different
            assert!(!digest.verify_fingerprint(&[0x00, 0x02, 0x03, 0x04]));
        }

        #[test]
        fn test_verify_fingerprint_sha256_length() {
            // SHA-256 produces 32-byte digests
            let sha256_digest: Vec<u8> = (0..32).collect();
            let digest = create_test_digest(sha256_digest.clone());
            assert!(digest.verify_fingerprint(&sha256_digest));

            // Wrong length should fail
            let sha256_minus_one: Vec<u8> = (0..31).collect();
            assert!(!digest.verify_fingerprint(&sha256_minus_one));
        }
    }

    mod builder_tests {
        use super::*;

        #[test]
        fn test_builder_default_values() {
            let digest = SslDigest::builder().build();
            assert!(digest.cipher.is_empty());
            assert!(digest.version.is_empty());
            assert!(digest.cert_digest.is_empty());
            assert!(digest.subject_alt_names.is_empty());
            assert!(digest.issuer_alt_names.is_empty());
        }

        #[test]
        fn test_builder_all_fields() {
            let digest = SslDigest::builder()
                .cipher("TLS_AES_256_GCM_SHA384")
                .version("TLSv1.3")
                .organization(Some("Acme Corp".to_string()))
                .serial_number(Some("12345".to_string()))
                .cert_digest(vec![0xab, 0xcd])
                .subject_name(Some("CN=example.com".to_string()))
                .subject_alt_names(vec!["example.com".to_string()])
                .issuer_name(Some("CN=CA".to_string()))
                .issuer_alt_names(vec!["ca.example.com".to_string()])
                .common_name(Some("example.com".to_string()))
                .not_before(Some("2024-01-01T00:00:00Z".to_string()))
                .not_after(Some("2025-01-01T00:00:00Z".to_string()))
                .cert_der(vec![0x30, 0x82])
                .build();

            assert_eq!(digest.cipher, "TLS_AES_256_GCM_SHA384");
            assert_eq!(digest.version, "TLSv1.3");
            assert_eq!(digest.organization, Some("Acme Corp".to_string()));
            assert_eq!(digest.serial_number, Some("12345".to_string()));
            assert_eq!(digest.cert_digest, vec![0xab, 0xcd]);
            assert_eq!(digest.subject_name, Some("CN=example.com".to_string()));
            assert_eq!(digest.subject_alt_names, vec!["example.com".to_string()]);
            assert_eq!(digest.issuer_name, Some("CN=CA".to_string()));
            assert_eq!(
                digest.issuer_alt_names,
                vec!["ca.example.com".to_string()]
            );
            assert_eq!(digest.common_name, Some("example.com".to_string()));
            assert_eq!(digest.not_before, Some("2024-01-01T00:00:00Z".to_string()));
            assert_eq!(digest.not_after, Some("2025-01-01T00:00:00Z".to_string()));
            assert_eq!(digest.cert_der, vec![0x30, 0x82]);
        }

        #[test]
        fn test_skip_cert_der() {
            let digest = SslDigest::builder()
                .cipher("TLS_AES_256_GCM_SHA384")
                .version("TLSv1.3")
                .cert_der(vec![0x30, 0x82, 0x01, 0x02]) // This should be ignored
                .skip_cert_der(true)
                .build();

            assert!(digest.cert_der.is_empty());
        }

        #[test]
        fn test_skip_cert_der_false() {
            let digest = SslDigest::builder()
                .cipher("TLS_AES_256_GCM_SHA384")
                .version("TLSv1.3")
                .cert_der(vec![0x30, 0x82, 0x01, 0x02])
                .skip_cert_der(false)
                .build();

            assert_eq!(digest.cert_der, vec![0x30, 0x82, 0x01, 0x02]);
        }

        #[test]
        fn test_alt_names_truncated_flag() {
            let digest = SslDigest::builder()
                .cipher("TLS_AES_256_GCM_SHA384")
                .version("TLSv1.3")
                .alt_names_truncated(true)
                .build();

            assert!(digest.alt_names_truncated);
        }
    }
}
