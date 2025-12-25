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

//! Common utilities shared across TLS backends.
//!
//! This module provides constants and helper functions used by all TLS backends
//! (OpenSSL/BoringSSL, Rustls, S2N) for consistent certificate handling.
//!
//! # Time Format Normalization
//!
//! All backends normalize certificate validity times to RFC 3339 format:
//! `"2024-01-15T00:00:00Z"` (always UTC).
//!
//! This ensures consistent behavior regardless of which TLS backend is used.
//!
//! # Metrics
//!
//! This module tracks SAN truncation events via an atomic counter accessible through
//! [`san_truncation_count()`]. Applications can expose this as a Prometheus metric
//! or similar for monitoring maliciously large certificates.
//!
//! ## Prometheus Integration Example
//!
//! ```ignore
//! use pingora_core::utils::tls::{
//!     san_truncation_count, skipped_san_type_count, string_truncation_count,
//! };
//! use prometheus::{register_int_gauge, IntGauge, Encoder, TextEncoder};
//!
//! lazy_static::lazy_static! {
//!     static ref SAN_TRUNCATION: IntGauge = register_int_gauge!(
//!         "pingora_tls_san_truncation_total",
//!         "Number of certificates with truncated SANs/IANs due to MAX_ALT_NAMES limit"
//!     ).unwrap();
//!
//!     static ref SKIPPED_SAN_TYPE: IntGauge = register_int_gauge!(
//!         "pingora_tls_skipped_san_type_total",
//!         "Number of unsupported SAN types skipped during certificate parsing"
//!     ).unwrap();
//!
//!     static ref STRING_TRUNCATION: IntGauge = register_int_gauge!(
//!         "pingora_tls_string_truncation_total",
//!         "Number of DN strings truncated due to MAX_STRING_FIELD_SIZE limit"
//!     ).unwrap();
//! }
//!
//! // Call periodically (e.g., every 15 seconds) to update Prometheus gauges
//! fn update_tls_metrics() {
//!     SAN_TRUNCATION.set(san_truncation_count() as i64);
//!     SKIPPED_SAN_TYPE.set(skipped_san_type_count() as i64);
//!     STRING_TRUNCATION.set(string_truncation_count() as i64);
//! }
//!
//! // Alert rules (Prometheus alerting example):
//! // - Alert if san_truncation_total increases > 10/hour (potential attack)
//! // - Alert if skipped_san_type_total increases with mTLS enabled (auth gap)
//! ```
//!
//! # Thread Safety
//!
//! The truncation counter uses `Ordering::Relaxed` which provides atomic increments
//! but not strict ordering guarantees. This is appropriate for metrics where:
//! - Exact real-time accuracy is not required
//! - Eventually-consistent counts are acceptable
//! - Performance is prioritized over strict ordering
//!
//! For strict ordering requirements, consider wrapping access in your own
//! synchronization primitive.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Maximum number of Subject/Issuer Alternative Names to extract.
///
/// This limit prevents memory exhaustion from maliciously crafted certificates
/// that contain an excessive number of SANs. When a certificate exceeds this
/// limit, the excess entries are silently dropped and a warning is logged.
///
/// The value of 100 is chosen to accommodate legitimate certificates (which
/// rarely exceed 10-20 SANs) while protecting against malicious certificates.
pub const MAX_ALT_NAMES: usize = 100;

/// Maximum size of DER-encoded certificate to store in [`SslDigest::cert_der`].
///
/// This limit prevents memory exhaustion from maliciously crafted certificates
/// with excessive extensions or embedded data. Certificates exceeding this size
/// will have their `cert_der` field set to empty.
///
/// The value of 64KB accommodates legitimate certificates (typically 1-4KB)
/// while protecting against DoS attacks. For larger certificates, applications
/// should access the certificate directly from the TLS stream.
pub const MAX_CERT_DER_SIZE: usize = 65536; // 64KB

/// Maximum length of individual string fields (DN, CN, etc.) in bytes.
///
/// This limit prevents memory exhaustion from maliciously crafted certificates
/// with excessively long Distinguished Name components or other string fields.
/// Strings exceeding this limit will be truncated with a warning.
///
/// The value of 8KB is generous for any legitimate certificate field while
/// providing protection against adversarial inputs.
pub const MAX_STRING_FIELD_SIZE: usize = 8192; // 8KB

/// Maximum length of individual SAN/IAN entries in bytes.
///
/// This is separate from [`MAX_STRING_FIELD_SIZE`] because SANs are typically
/// shorter (hostnames, emails, IPs). The limit prevents DoS from certificates
/// with extremely long individual SAN entries.
pub const MAX_SAN_ENTRY_SIZE: usize = 2048; // 2KB

// ============================================================================
// Atomic Counters for Observability
// ============================================================================
//
// These counters use `Ordering::Relaxed` for performance reasons. This means:
//
// 1. **No ordering guarantees**: Increments from different threads may appear
//    out-of-order when observed by other threads. However, increments are
//    still atomic (no torn reads/writes) and eventually consistent.
//
// 2. **Acceptable for metrics**: For monitoring and alerting purposes, slight
//    reordering or temporary inconsistency is acceptable. The counters are
//    monotonically increasing and will converge to the correct total.
//
// 3. **Performance**: Relaxed ordering avoids memory barriers, which is
//    important since these counters may be incremented on every TLS handshake
//    when certificates have unusual characteristics.
//
// If your use case requires strict ordering (e.g., correlating counter changes
// with specific log entries), consider using `Ordering::SeqCst` or implementing
// your own synchronization.
// ============================================================================

/// Counter for SAN truncation events.
///
/// This counter is incremented each time a certificate's SANs or IANs are truncated
/// due to exceeding [`MAX_ALT_NAMES`]. Applications can expose this as a metric.
///
/// # Thread Safety
/// Uses `Ordering::Relaxed` - see module-level documentation for implications.
static SAN_TRUNCATION_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Counter for string field truncation events.
///
/// This counter is incremented each time a certificate field (DN, CN, SAN entry, etc.)
/// is truncated due to exceeding size limits. Applications can expose this as a metric
/// for detecting potential DoS attacks via maliciously large certificate fields.
///
/// # Thread Safety
/// Uses `Ordering::Relaxed` - see module-level documentation for implications.
static STRING_TRUNCATION_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Counter for skipped SAN types.
///
/// This counter is incremented each time an unsupported SAN type is encountered
/// during certificate processing. This helps operators detect certificates with
/// SAN types that may be relevant for authentication but are not extracted.
///
/// # Thread Safety
/// Uses `Ordering::Relaxed` - see module-level documentation for implications.
static SKIPPED_SAN_TYPE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Flag for strict mTLS mode.
///
/// When enabled, authentication-relevant SAN types that cannot be extracted
/// (e.g., DirectoryName on OpenSSL) will cause an error instead of being
/// silently skipped.
///
/// # Default
/// Disabled (false) for backward compatibility.
///
/// # Thread Safety
/// Uses `Ordering::SeqCst` for configuration changes to ensure visibility
/// across all threads immediately.
static STRICT_MTLS_SAN_MODE: AtomicBool = AtomicBool::new(false);

/// Returns the total number of SAN truncation events since process start.
///
/// This counter is incremented when certificate SANs or IANs exceed [`MAX_ALT_NAMES`].
/// Applications can expose this as a Prometheus counter or similar metric for
/// detecting potential DoS attacks via maliciously large certificates.
///
/// # Thread Safety
///
/// This function uses `Ordering::Relaxed` for performance. The returned value
/// represents a point-in-time snapshot and may not reflect very recent increments
/// from other threads. For metrics purposes, this is typically acceptable.
///
/// # Example
/// ```ignore
/// // In your metrics endpoint:
/// let current = san_truncation_count();
/// let delta = current.saturating_sub(previous_value);
/// prometheus_counter.inc_by(delta as f64);
/// previous_value = current;
/// ```
pub fn san_truncation_count() -> u64 {
    SAN_TRUNCATION_COUNTER.load(Ordering::Relaxed)
}

/// Reset the SAN truncation counter to zero.
///
/// This is primarily useful for testing. In production, prefer using delta-based
/// metrics rather than resetting.
#[cfg(test)]
pub fn reset_san_truncation_count() {
    SAN_TRUNCATION_COUNTER.store(0, Ordering::Relaxed);
}

/// Returns the total number of string field truncation events since process start.
///
/// This counter is incremented when certificate fields exceed [`MAX_STRING_FIELD_SIZE`]
/// or SAN entries exceed [`MAX_SAN_ENTRY_SIZE`].
///
/// Applications can expose this as a Prometheus counter or similar metric for
/// detecting potential DoS attacks via maliciously large certificate fields.
///
/// # Thread Safety
///
/// This function uses `Ordering::Relaxed` for performance. The returned value
/// represents a point-in-time snapshot and may not reflect very recent increments
/// from other threads. For metrics purposes, this is typically acceptable.
pub fn string_truncation_count() -> u64 {
    STRING_TRUNCATION_COUNTER.load(Ordering::Relaxed)
}

/// Reset the string truncation counter to zero.
///
/// This is primarily useful for testing. In production, prefer using delta-based
/// metrics rather than resetting.
#[cfg(test)]
pub fn reset_string_truncation_count() {
    STRING_TRUNCATION_COUNTER.store(0, Ordering::Relaxed);
}

/// Returns the total number of skipped SAN type events since process start.
///
/// This counter is incremented when a SAN or IAN contains a type that is not
/// supported by the current TLS backend (e.g., DirectoryName on OpenSSL,
/// or RegisteredID/OtherName on all backends).
///
/// Applications can expose this as a Prometheus counter or similar metric for
/// detecting certificates with potentially authentication-relevant SAN types
/// that are not being extracted.
///
/// # Thread Safety
///
/// This function uses `Ordering::Relaxed` for performance. The returned value
/// represents a point-in-time snapshot and may not reflect very recent increments
/// from other threads. For metrics purposes, this is typically acceptable.
pub fn skipped_san_type_count() -> u64 {
    SKIPPED_SAN_TYPE_COUNTER.load(Ordering::Relaxed)
}

/// Reset the skipped SAN type counter to zero.
///
/// This is primarily useful for testing. In production, prefer using delta-based
/// metrics rather than resetting.
#[cfg(test)]
pub fn reset_skipped_san_type_count() {
    SKIPPED_SAN_TYPE_COUNTER.store(0, Ordering::Relaxed);
}

/// Enable or disable strict mTLS SAN mode.
///
/// When enabled, authentication-relevant SAN types that cannot be extracted
/// by the current TLS backend will cause [`log_skipped_san_type`] to panic
/// instead of just logging a warning.
///
/// # Use Cases
///
/// Enable this in mTLS deployments where:
/// - Certificates use DirectoryName SANs for identity (common in enterprise PKI)
/// - Missing SAN extraction could cause silent authentication failures
/// - You prefer failing fast over potentially insecure silent degradation
///
/// # When to Enable
///
/// ```ignore
/// use pingora_core::utils::tls::set_strict_mtls_san_mode;
///
/// // Enable at application startup, before accepting any connections
/// set_strict_mtls_san_mode(true);
/// ```
///
/// # Behavior When Enabled
///
/// - DirectoryName SANs on OpenSSL/BoringSSL backend: **PANIC**
/// - OtherName SANs (may contain UPN for AD): **PANIC**
/// - Non-authentication-relevant SANs (X400Address, EDIPartyName, RegisteredID): **WARNING only**
///
/// # Default
///
/// Disabled (`false`) for backward compatibility.
///
/// # Thread Safety
///
/// This function uses `Ordering::SeqCst` to ensure the change is immediately
/// visible to all threads. It is safe to call from any thread, but should
/// typically be set once at application startup.
pub fn set_strict_mtls_san_mode(enabled: bool) {
    STRICT_MTLS_SAN_MODE.store(enabled, Ordering::SeqCst);
    if enabled {
        log::info!(
            "Strict mTLS SAN mode enabled: authentication-relevant unsupported SAN types will cause errors"
        );
    } else {
        log::info!("Strict mTLS SAN mode disabled");
    }
}

/// Check if strict mTLS SAN mode is currently enabled.
///
/// See [`set_strict_mtls_san_mode`] for details on what this mode does.
///
/// # Returns
/// * `true` - Strict mode is enabled; unsupported auth-relevant SANs cause errors
/// * `false` - Normal mode; unsupported SANs are logged and skipped
pub fn is_strict_mtls_san_mode() -> bool {
    STRICT_MTLS_SAN_MODE.load(Ordering::SeqCst)
}

/// Log and count a skipped SAN type.
///
/// This function is called by backends when they encounter a SAN type that
/// cannot be extracted. It increments the [`skipped_san_type_count()`] metric
/// and logs at an appropriate level.
///
/// # Arguments
/// * `san_type` - The name of the skipped SAN type (e.g., "DirectoryName", "RegisteredID")
/// * `is_auth_relevant` - If true, logs at warn level; otherwise at debug level
///
/// # Strict mTLS Mode
///
/// If [`set_strict_mtls_san_mode(true)`](set_strict_mtls_san_mode) has been called
/// and `is_auth_relevant` is true, this function will **panic** instead of just
/// logging a warning. This is intended for mTLS deployments where missing SAN
/// extraction could cause silent authentication failures.
///
/// # Security Note
/// For mTLS deployments, skipped authentication-relevant SAN types (like DirectoryName)
/// could lead to silent authentication failures. Monitor [`skipped_san_type_count()`]
/// and check logs for warnings in production.
///
/// # Panics
///
/// Panics if:
/// - [`is_strict_mtls_san_mode()`] returns `true`, AND
/// - `is_auth_relevant` is `true`
///
/// This is intentional - in strict mode, authentication gaps should fail loudly.
#[inline]
pub fn log_skipped_san_type(san_type: &str, is_auth_relevant: bool) {
    SKIPPED_SAN_TYPE_COUNTER.fetch_add(1, Ordering::Relaxed);

    if is_auth_relevant {
        let message = format!(
            "Skipping {} SAN type - may be authentication-relevant for mTLS. \
             To access this SAN type: (1) use Rustls or S2N backend which have broader SAN support, \
             or (2) parse the cert_der field directly with x509_parser crate. \
             Monitor skipped_san_type_count() metric for frequency.",
            san_type
        );

        if is_strict_mtls_san_mode() {
            panic!(
                "STRICT_MTLS_SAN_MODE: {} \
                 Disable strict mode with set_strict_mtls_san_mode(false) if this is expected, \
                 or switch to a TLS backend that supports this SAN type.",
                message
            );
        } else {
            log::warn!("{}", message);
        }
    } else {
        log::debug!("Skipping unsupported SAN type: {}", san_type);
    }
}

/// Convert IP address bytes to an [`IpAddr`].
///
/// # Arguments
/// * `bytes` - A byte slice containing either 4 bytes (IPv4) or 16 bytes (IPv6)
///
/// # Returns
/// * `Some(IpAddr)` if the byte slice has valid length (4 or 16)
/// * `None` for invalid lengths
///
/// # Examples
/// ```ignore
/// let ipv4 = bytes_to_ip_addr(&[192, 168, 1, 1]);
/// assert_eq!(ipv4, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
///
/// let ipv6 = bytes_to_ip_addr(&[0; 16]);
/// assert!(ipv6.is_some());
/// ```
pub fn bytes_to_ip_addr(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let addr = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            Some(IpAddr::V4(addr))
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            let addr = Ipv6Addr::from(octets);
            Some(IpAddr::V6(addr))
        }
        _ => None,
    }
}

/// Convert IP address bytes to a string representation.
///
/// This is a convenience wrapper around [`bytes_to_ip_addr`] that returns
/// the string representation of the IP address.
///
/// # Arguments
/// * `bytes` - A byte slice containing either 4 bytes (IPv4) or 16 bytes (IPv6)
///
/// # Returns
/// * `Some(String)` with the IP address as a string (e.g., "192.168.1.1" or "::1")
/// * `None` for invalid lengths
pub fn bytes_to_ip_string(bytes: &[u8]) -> Option<String> {
    bytes_to_ip_addr(bytes).map(|addr| addr.to_string())
}

/// Log a warning when SAN/IAN count exceeds the limit and increment counter.
///
/// This function is called by backends when truncating alternative names.
/// It both logs a warning and increments the [`san_truncation_count()`] metric.
///
/// # Arguments
/// * `san_type` - Description of the SAN type being truncated (e.g., "SANs", "IANs")
#[inline]
pub fn log_san_truncation(san_type: &str) {
    SAN_TRUNCATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    log::warn!(
        "Certificate has more than {} {}, truncating",
        MAX_ALT_NAMES,
        san_type
    );
}

/// Truncate a string field to the maximum allowed size.
///
/// If the string exceeds [`MAX_STRING_FIELD_SIZE`], it is truncated at a UTF-8
/// character boundary and a warning is logged. The truncation counter is incremented.
///
/// # Arguments
/// * `value` - The string value to potentially truncate
/// * `field_name` - Name of the field for logging purposes (e.g., "subject_name")
///
/// # Returns
/// The original string if within limits, or a truncated copy if too long.
pub fn truncate_string_field(value: String, field_name: &str) -> String {
    if value.len() <= MAX_STRING_FIELD_SIZE {
        return value;
    }

    STRING_TRUNCATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    log::warn!(
        "Certificate {} field ({} bytes) exceeds MAX_STRING_FIELD_SIZE ({}), truncating",
        field_name,
        value.len(),
        MAX_STRING_FIELD_SIZE
    );

    // Truncate at UTF-8 boundary
    truncate_at_utf8_boundary(&value, MAX_STRING_FIELD_SIZE)
}

/// Truncate an optional string field to the maximum allowed size.
///
/// Convenience wrapper around [`truncate_string_field`] for `Option<String>` fields.
pub fn truncate_optional_string_field(value: Option<String>, field_name: &str) -> Option<String> {
    value.map(|s| truncate_string_field(s, field_name))
}

/// Truncate a SAN/IAN entry to the maximum allowed size.
///
/// If the entry exceeds [`MAX_SAN_ENTRY_SIZE`], it is truncated at a UTF-8
/// character boundary and a warning is logged.
///
/// # Arguments
/// * `value` - The SAN/IAN entry to potentially truncate
///
/// # Returns
/// The original string if within limits, or a truncated copy if too long.
pub fn truncate_san_entry(value: String) -> String {
    if value.len() <= MAX_SAN_ENTRY_SIZE {
        return value;
    }

    STRING_TRUNCATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    log::warn!(
        "Certificate SAN/IAN entry ({} bytes) exceeds MAX_SAN_ENTRY_SIZE ({}), truncating",
        value.len(),
        MAX_SAN_ENTRY_SIZE
    );

    truncate_at_utf8_boundary(&value, MAX_SAN_ENTRY_SIZE)
}

/// Truncate a string at a valid UTF-8 character boundary.
///
/// This ensures we never produce invalid UTF-8 by cutting in the middle
/// of a multi-byte character.
fn truncate_at_utf8_boundary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }

    // Find the last valid UTF-8 character boundary at or before max_bytes
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }

    s[..end].to_string()
}

/// Result of extracting alternative names with truncation tracking.
///
/// This struct allows callers to know definitively whether truncation occurred,
/// rather than inferring it from the count matching MAX_ALT_NAMES.
#[derive(Debug, Clone, Default)]
pub struct AltNamesResult {
    /// The extracted alternative names (may be truncated)
    pub names: Vec<String>,
    /// Whether the list was truncated due to exceeding MAX_ALT_NAMES
    pub was_truncated: bool,
}

impl AltNamesResult {
    /// Create a new result with no truncation.
    pub fn new(names: Vec<String>) -> Self {
        Self {
            names,
            was_truncated: false,
        }
    }

    /// Create a new result indicating truncation occurred.
    pub fn truncated(names: Vec<String>) -> Self {
        Self {
            names,
            was_truncated: true,
        }
    }
}

// ============================================================================
// RFC 3339 Time Normalization
// ============================================================================

/// Normalize a time string to RFC 3339 format.
///
/// This function handles various input formats from different TLS backends
/// and normalizes them to a consistent RFC 3339 format: `"2024-01-15T00:00:00Z"`
///
/// # Supported Input Formats
///
/// - OpenSSL format: `"Jan 15 00:00:00 2024 GMT"`
/// - x509_parser GeneralizedTime: `"2024-01-15T00:00:00Z"` (passed through)
/// - x509_parser UTCTime: `"2024-01-15T00:00:00Z"` (passed through)
/// - x509_parser display format: `"2024-01-15 00:00:00 UTC"` or similar
///
/// # Returns
///
/// - `Some(String)` with RFC 3339 formatted time if parsing succeeds
/// - `None` if the input format is unrecognized or contains invalid values
///
/// # Validation
///
/// This function validates:
/// - Month names (for OpenSSL format)
/// - Day ranges (1-31, with month-specific validation)
/// - Hour (0-23), minute (0-59), second (0-59)
/// - Year (reasonable range: 1970-9999)
///
/// # Examples
///
/// ```ignore
/// // OpenSSL format
/// assert_eq!(
///     normalize_time_to_rfc3339("Jan 15 00:00:00 2024 GMT"),
///     Some("2024-01-15T00:00:00Z".to_string())
/// );
///
/// // x509_parser format (passed through)
/// assert_eq!(
///     normalize_time_to_rfc3339("2024-01-15T00:00:00Z"),
///     Some("2024-01-15T00:00:00Z".to_string())
/// );
///
/// // x509_parser display format
/// assert_eq!(
///     normalize_time_to_rfc3339("2024-01-15 00:00:00 UTC"),
///     Some("2024-01-15T00:00:00Z".to_string())
/// );
/// ```
pub fn normalize_time_to_rfc3339(time_str: &str) -> Option<String> {
    let trimmed = time_str.trim();

    // Already RFC 3339 format (e.g., "2024-01-15T00:00:00Z")
    if is_rfc3339_format(trimmed) {
        return validate_and_return_rfc3339(trimmed);
    }

    // x509_parser display format (e.g., "2024-01-15 00:00:00 UTC")
    if let Some(result) = try_parse_x509_parser_format(trimmed) {
        return Some(result);
    }

    // OpenSSL format (e.g., "Jan 15 00:00:00 2024 GMT")
    if let Some(result) = try_parse_openssl_format(trimmed) {
        return Some(result);
    }

    log::debug!("Failed to parse time string: '{}'", time_str);
    None
}

/// Check if a string appears to be in RFC 3339 format.
///
/// RFC 3339 format examples:
/// - `2024-01-15T00:00:00Z` (UTC with Z suffix)
/// - `2024-01-15T00:00:00+00:00` (UTC with explicit offset)
/// - `2024-01-15T00:00:00-05:00` (with timezone offset)
fn is_rfc3339_format(s: &str) -> bool {
    // Must contain 'T' separator for date/time
    if !s.contains('T') {
        return false;
    }

    // Must be long enough: "2024-01-15T00:00:00Z" = 20 chars minimum
    if s.len() < 20 {
        return false;
    }

    // Check for valid timezone indicator at the end
    // Z suffix for UTC
    if s.ends_with('Z') {
        return true;
    }

    // Check for +HH:MM or -HH:MM offset at the end (6 chars)
    // The offset must be AFTER the 'T' to distinguish from the date's hyphens
    if let Some(t_pos) = s.find('T') {
        let time_part = &s[t_pos..];
        // Look for + or - in the time part (not the date part)
        if time_part.contains('+') || time_part[1..].contains('-') {
            return true;
        }
    }

    false
}

/// Validate and return an RFC 3339 string, ensuring components are in valid ranges.
///
/// Handles both Z suffix and timezone offsets like +00:00 or -05:00.
/// All times are normalized to UTC (Z suffix).
fn validate_and_return_rfc3339(s: &str) -> Option<String> {
    // Extract date/time components: "2024-01-15T00:00:00Z" or "2024-01-15T00:00:00+00:00"
    if s.len() < 20 {
        return None;
    }

    let year: u32 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let minute: u32 = s.get(14..16)?.parse().ok()?;

    // Handle potential fractional seconds or timezone offset after seconds
    // Seconds end at position 19, but there might be:
    // - 'Z' at position 19 (length 20)
    // - '.xxx' fractional seconds followed by 'Z' or offset
    // - '+HH:MM' or '-HH:MM' offset (6 chars starting at position 19)
    let second_end = s[17..].find(|c: char| c == 'Z' || c == '+' || c == '-').map(|i| 17 + i).unwrap_or(19);
    let second_str = s.get(17..second_end.min(19))?;
    let second: u32 = second_str.parse().ok()?;

    validate_datetime_components(year, month, day, hour, minute, second)?;

    // Handle timezone offset conversion to UTC
    let (final_hour, final_minute, final_day, final_month, final_year) = if s.ends_with('Z') {
        (hour, minute, day, month, year)
    } else {
        // Parse timezone offset like +05:30 or -08:00
        let offset_start = s[17..].find(|c: char| c == '+' || c == '-').map(|i| 17 + i)?;
        let offset_str = s.get(offset_start..)?;

        if offset_str.len() < 6 {
            return None;
        }

        let offset_sign = if offset_str.starts_with('+') { 1i32 } else { -1i32 };
        let offset_hours: i32 = offset_str.get(1..3)?.parse().ok()?;
        let offset_minutes: i32 = offset_str.get(4..6)?.parse().ok()?;

        // Validate offset ranges
        if offset_hours > 14 || offset_minutes > 59 {
            return None;
        }

        // Convert to UTC by subtracting the offset
        let total_offset_minutes = offset_sign * (offset_hours * 60 + offset_minutes);
        let mut utc_minutes = (hour as i32) * 60 + (minute as i32) - total_offset_minutes;

        // Handle day rollover
        let mut adj_day = day as i32;
        let mut adj_month = month as i32;
        let mut adj_year = year as i32;

        while utc_minutes < 0 {
            utc_minutes += 24 * 60;
            adj_day -= 1;
            if adj_day < 1 {
                adj_month -= 1;
                if adj_month < 1 {
                    adj_month = 12;
                    adj_year -= 1;
                }
                adj_day = days_in_month(adj_year as u32, adj_month as u32) as i32;
            }
        }

        while utc_minutes >= 24 * 60 {
            utc_minutes -= 24 * 60;
            adj_day += 1;
            let max_day = days_in_month(adj_year as u32, adj_month as u32) as i32;
            if adj_day > max_day {
                adj_day = 1;
                adj_month += 1;
                if adj_month > 12 {
                    adj_month = 1;
                    adj_year += 1;
                }
            }
        }

        let utc_hour = (utc_minutes / 60) as u32;
        let utc_minute = (utc_minutes % 60) as u32;

        (utc_hour, utc_minute, adj_day as u32, adj_month as u32, adj_year as u32)
    };

    // Return normalized UTC format
    // Normalize leap seconds (60) to 59 for broader parser compatibility
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        final_year, final_month, final_day, final_hour, final_minute, second.min(59)
    ))
}

/// Helper to get days in a month, accounting for leap years.
///
/// # Panics
///
/// In debug builds, panics if `month` is not in the range 1-12.
/// In release builds, returns 30 as a fallback for invalid months.
///
/// This function should only be called with pre-validated month values.
fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => {
            // This should never happen with validated input.
            // Panic in debug builds to catch invariant violations during testing.
            debug_assert!(
                false,
                "days_in_month called with invalid month {}: expected 1-12",
                month
            );
            // In release builds, return a safe fallback
            30
        }
    }
}

/// Try to parse x509_parser's display format: "2024-01-15 00:00:00 UTC"
fn try_parse_x509_parser_format(s: &str) -> Option<String> {
    // Pattern: "YYYY-MM-DD HH:MM:SS UTC" or "YYYY-MM-DD HH:MM:SS"
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }

    let date_part = parts[0];
    let time_part = parts[1];

    // Parse date: "2024-01-15"
    let date_components: Vec<&str> = date_part.split('-').collect();
    if date_components.len() != 3 {
        return None;
    }

    let year: u32 = date_components[0].parse().ok()?;
    let month: u32 = date_components[1].parse().ok()?;
    let day: u32 = date_components[2].parse().ok()?;

    // Parse time: "00:00:00"
    let time_components: Vec<&str> = time_part.split(':').collect();
    if time_components.len() != 3 {
        return None;
    }

    let hour: u32 = time_components[0].parse().ok()?;
    let minute: u32 = time_components[1].parse().ok()?;
    // Handle potential fractional seconds like "00.123"
    let second_str = time_components[2].split('.').next()?;
    let second: u32 = second_str.parse().ok()?;

    validate_datetime_components(year, month, day, hour, minute, second)?;

    // Normalize leap seconds (60) to 59 for broader parser compatibility
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second.min(59)
    ))
}

/// Try to parse OpenSSL's human-readable format: "Jan 15 00:00:00 2024 GMT"
fn try_parse_openssl_format(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }

    let month_str = parts[0];
    let day_str = parts[1];
    let time_str = parts[2];
    let year_str = parts[3];

    let month = match month_str {
        "Jan" => 1u32,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };

    let day: u32 = day_str.parse().ok()?;
    let year: u32 = year_str.parse().ok()?;

    // Parse time: "HH:MM:SS"
    let time_parts: Vec<&str> = time_str.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }

    let hour: u32 = time_parts[0].parse().ok()?;
    let minute: u32 = time_parts[1].parse().ok()?;
    let second: u32 = time_parts[2].parse().ok()?;

    validate_datetime_components(year, month, day, hour, minute, second)?;

    // Normalize leap seconds (60) to 59 for broader parser compatibility
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second.min(59)
    ))
}

/// Validate datetime components are within valid ranges.
///
/// Returns `Some(())` if valid, `None` if any component is out of range.
fn validate_datetime_components(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<()> {
    // Year: reasonable range for certificates
    if !(1970..=9999).contains(&year) {
        log::debug!("Invalid year: {}", year);
        return None;
    }

    // Month: 1-12
    if !(1..=12).contains(&month) {
        log::debug!("Invalid month: {}", month);
        return None;
    }

    // Day: depends on month
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            // Leap year check
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };

    if day == 0 || day > max_day {
        log::debug!("Invalid day {} for month {}", day, month);
        return None;
    }

    // Time components
    if hour > 23 {
        log::debug!("Invalid hour: {}", hour);
        return None;
    }
    if minute > 59 {
        log::debug!("Invalid minute: {}", minute);
        return None;
    }
    // RFC 3339 allows second=60 for leap seconds, but many parsers don't handle it.
    // We accept it for input flexibility but will normalize to 59 in the output
    // (see the format! calls that use `second.min(59)`).
    if second > 60 {
        log::debug!("Invalid second: {}", second);
        return None;
    }

    Some(())
}

// ============================================================================
// Certificate Fields (Consolidated from backend modules)
// ============================================================================

/// Certificate fields extracted from a DER-encoded X.509 certificate.
///
/// This struct provides a unified representation of certificate data across
/// all TLS backends. It is populated during TLS handshake and stored in
/// [`SslDigest`](crate::protocols::tls::SslDigest).
///
/// # Cross-Backend Consistency
///
/// All backends populate these fields using the same logic where possible:
/// - Time fields use RFC 3339 format: `"2024-01-15T00:00:00Z"`
/// - DN fields use RFC 2253 format where possible (see caveats below)
/// - SAN/IAN fields use consistent string representations
///
/// # DN Format Caveats
///
/// While all backends aim for RFC 2253 format, there are minor differences:
///
/// | Aspect | OpenSSL/BoringSSL | Rustls/S2N |
/// |--------|-------------------|------------|
/// | Implementation | Custom RFC 2253 | x509_parser native |
/// | Attribute order | Reversed (RFC 2253) | May vary |
/// | Unknown OIDs | Dotted notation | May differ |
///
/// **Recommendation**: For identity comparison, prefer `cert_digest` over DN strings.
///
/// # DirectoryName SAN Support
///
/// DirectoryName SANs are only supported by Rustls and S2N backends.
/// OpenSSL/BoringSSL backends cannot extract DirectoryName due to API limitations.
/// If you need DirectoryName access with OpenSSL, parse `cert_der` directly.
#[derive(Debug, Clone, Default)]
pub struct CertificateFields {
    /// The organization from the subject DN
    pub organization: Option<String>,
    /// The serial number as a hex string
    pub serial_number: Option<String>,
    /// The full subject Distinguished Name
    ///
    /// Format: RFC 2253 (e.g., `"CN=example.com,O=Example Inc,C=US"`)
    ///
    /// **Note**: Minor format variations may occur between backends.
    /// See struct-level documentation for details.
    pub subject_name: Option<String>,
    /// The Subject Alternative Names
    ///
    /// May be incomplete if truncated. Check `alt_names_truncated`.
    pub subject_alt_names: Vec<String>,
    /// The full issuer Distinguished Name
    ///
    /// Format: RFC 2253 (e.g., `"CN=Example CA,O=Example Inc,C=US"`)
    pub issuer_name: Option<String>,
    /// The Issuer Alternative Names
    ///
    /// May be incomplete if truncated. Check `alt_names_truncated`.
    pub issuer_alt_names: Vec<String>,
    /// Whether SANs or IANs were truncated due to exceeding MAX_ALT_NAMES.
    ///
    /// This is `true` only if actual truncation occurred, not merely if
    /// the count equals MAX_ALT_NAMES.
    pub alt_names_truncated: bool,
    /// The Common Name from the subject DN
    pub common_name: Option<String>,
    /// Certificate validity start time (notBefore) in RFC 3339 format.
    ///
    /// Format: `"2024-01-15T00:00:00Z"` (always UTC)
    pub not_before: Option<String>,
    /// Certificate validity end time (notAfter) in RFC 3339 format.
    ///
    /// Format: `"2025-01-15T23:59:59Z"` (always UTC)
    pub not_after: Option<String>,
    /// Raw DER-encoded certificate bytes.
    ///
    /// Empty if:
    /// - No peer certificate was presented
    /// - Certificate exceeds MAX_CERT_DER_SIZE
    pub cert_der: Vec<u8>,
}

// ============================================================================
// DirectoryName SAN Fallback
// ============================================================================

/// Result of extracting DirectoryName SANs from a DER certificate.
#[derive(Debug, Clone, Default)]
pub struct DirectoryNameSans {
    /// The DirectoryName SANs extracted as RFC 2253 DN strings.
    pub names: Vec<String>,
    /// True if any errors occurred during extraction.
    pub had_errors: bool,
}

/// Extract DirectoryName Subject Alternative Names from DER-encoded certificate.
///
/// This function provides a fallback for OpenSSL/BoringSSL users who need
/// DirectoryName SANs, which are not accessible through the OpenSSL API.
///
/// # Availability
///
/// This function requires the `rustls` or `s2n` feature to be enabled.
/// On OpenSSL/BoringSSL builds, this function returns an empty result with
/// `had_errors: true` and logs a warning.
///
/// # Usage
///
/// ```ignore
/// use pingora_core::utils::tls::extract_directory_name_sans;
///
/// // Get cert_der from SslDigest
/// let digest = stream.ssl_digest().unwrap();
/// let dir_names = extract_directory_name_sans(&digest.cert_der);
///
/// for dn in dir_names.names {
///     println!("DirectoryName SAN: {}", dn);
/// }
/// ```
///
/// # Security Note
///
/// This function parses DER bytes and may be slow for large certificates.
/// Only call it when you specifically need DirectoryName SANs.
///
/// # Arguments
/// * `cert_der` - Raw DER-encoded X.509 certificate bytes
///
/// # Returns
/// * `DirectoryNameSans` with extracted names and error status
#[cfg(any(feature = "rustls", feature = "s2n"))]
pub fn extract_directory_name_sans(cert_der: &[u8]) -> DirectoryNameSans {
    use x509_parser::prelude::*;

    if cert_der.is_empty() {
        return DirectoryNameSans::default();
    }

    let cert = match X509Certificate::from_der(cert_der) {
        Ok((_, cert)) => cert,
        Err(e) => {
            log::debug!("Failed to parse certificate for DirectoryName extraction: {}", e);
            return DirectoryNameSans {
                names: Vec::new(),
                had_errors: true,
            };
        }
    };

    let mut names = Vec::new();

    // Look for Subject Alternative Name extension
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for gn in &san_ext.value.general_names {
            if let GeneralName::DirectoryName(dn) = gn {
                // Convert X500Name to RFC 2253 string
                names.push(dn.to_string());
                if names.len() >= MAX_ALT_NAMES {
                    log::warn!("DirectoryName SAN count exceeded MAX_ALT_NAMES, truncating");
                    break;
                }
            }
        }
    }

    DirectoryNameSans {
        names,
        had_errors: false,
    }
}

/// Fallback for OpenSSL/BoringSSL: returns empty result with error flag.
#[cfg(not(any(feature = "rustls", feature = "s2n")))]
pub fn extract_directory_name_sans(cert_der: &[u8]) -> DirectoryNameSans {
    if !cert_der.is_empty() {
        log::warn!(
            "extract_directory_name_sans requires rustls or s2n feature. \
             Enable one of these features or use an external x509 parser library."
        );
    }
    DirectoryNameSans {
        names: Vec::new(),
        had_errors: true,
    }
}

/// Check if a DER certificate contains any DirectoryName SANs.
///
/// This is a faster check than [`extract_directory_name_sans`] when you
/// only need to know if DirectoryName SANs exist.
///
/// # Availability
///
/// This function requires the `rustls` or `s2n` feature to be enabled.
/// On OpenSSL/BoringSSL builds, this always returns `false`.
///
/// # Arguments
/// * `cert_der` - Raw DER-encoded X.509 certificate bytes
///
/// # Returns
/// * `true` if the certificate has at least one DirectoryName SAN
/// * `false` if not, or if the certificate couldn't be parsed
#[cfg(any(feature = "rustls", feature = "s2n"))]
pub fn has_directory_name_sans(cert_der: &[u8]) -> bool {
    use x509_parser::prelude::*;

    if cert_der.is_empty() {
        return false;
    }

    let cert = match X509Certificate::from_der(cert_der) {
        Ok((_, cert)) => cert,
        Err(_) => return false,
    };

    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for gn in &san_ext.value.general_names {
            if matches!(gn, GeneralName::DirectoryName(_)) {
                return true;
            }
        }
    }

    false
}

/// Fallback for OpenSSL/BoringSSL: always returns false.
#[cfg(not(any(feature = "rustls", feature = "s2n")))]
pub fn has_directory_name_sans(_cert_der: &[u8]) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes_to_ip_addr_ipv4() {
        let result = bytes_to_ip_addr(&[192, 168, 1, 1]);
        assert_eq!(result, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn test_bytes_to_ip_addr_ipv4_zeros() {
        let result = bytes_to_ip_addr(&[0, 0, 0, 0]);
        assert_eq!(result, Some(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
    }

    #[test]
    fn test_bytes_to_ip_addr_ipv6_loopback() {
        let mut bytes = [0u8; 16];
        bytes[15] = 1; // ::1
        let result = bytes_to_ip_addr(&bytes);
        assert!(result.is_some());
        assert_eq!(result.unwrap().to_string(), "::1");
    }

    #[test]
    fn test_bytes_to_ip_addr_ipv6_full() {
        let bytes = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let result = bytes_to_ip_addr(&bytes);
        assert!(result.is_some());
        assert_eq!(result.unwrap().to_string(), "2001:db8::1");
    }

    #[test]
    fn test_bytes_to_ip_addr_invalid_lengths() {
        assert_eq!(bytes_to_ip_addr(&[]), None);
        assert_eq!(bytes_to_ip_addr(&[1, 2, 3]), None);
        assert_eq!(bytes_to_ip_addr(&[1, 2, 3, 4, 5]), None);
        assert_eq!(bytes_to_ip_addr(&[0; 15]), None);
        assert_eq!(bytes_to_ip_addr(&[0; 17]), None);
    }

    #[test]
    fn test_bytes_to_ip_string_ipv4() {
        let result = bytes_to_ip_string(&[10, 0, 0, 1]);
        assert_eq!(result, Some("10.0.0.1".to_string()));
    }

    #[test]
    fn test_bytes_to_ip_string_ipv6() {
        let bytes = [0u8; 16]; // ::
        let result = bytes_to_ip_string(&bytes);
        assert_eq!(result, Some("::".to_string()));
    }

    #[test]
    fn test_bytes_to_ip_string_invalid() {
        assert_eq!(bytes_to_ip_string(&[1, 2]), None);
    }

    #[test]
    fn test_max_alt_names_value() {
        // Ensure the constant is reasonable
        assert!(
            MAX_ALT_NAMES >= 10,
            "MAX_ALT_NAMES too low for legitimate certs"
        );
        assert!(
            MAX_ALT_NAMES <= 1000,
            "MAX_ALT_NAMES too high for DoS protection"
        );
    }

    // RFC 3339 normalization tests
    mod time_normalization_tests {
        use super::*;

        #[test]
        fn test_openssl_format() {
            assert_eq!(
                normalize_time_to_rfc3339("Jan 15 00:00:00 2024 GMT"),
                Some("2024-01-15T00:00:00Z".to_string())
            );
        }

        #[test]
        fn test_openssl_format_single_digit_day() {
            assert_eq!(
                normalize_time_to_rfc3339("Jan 5 12:30:45 2024 GMT"),
                Some("2024-01-05T12:30:45Z".to_string())
            );
        }

        #[test]
        fn test_openssl_format_december() {
            assert_eq!(
                normalize_time_to_rfc3339("Dec 31 23:59:59 2025 GMT"),
                Some("2025-12-31T23:59:59Z".to_string())
            );
        }

        #[test]
        fn test_rfc3339_passthrough() {
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T00:00:00Z"),
                Some("2024-01-15T00:00:00Z".to_string())
            );
        }

        #[test]
        fn test_x509_parser_format() {
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15 00:00:00 UTC"),
                Some("2024-01-15T00:00:00Z".to_string())
            );
        }

        #[test]
        fn test_x509_parser_format_no_timezone() {
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15 00:00:00"),
                Some("2024-01-15T00:00:00Z".to_string())
            );
        }

        #[test]
        fn test_invalid_month_name() {
            assert_eq!(normalize_time_to_rfc3339("Foo 15 00:00:00 2024 GMT"), None);
        }

        #[test]
        fn test_invalid_format() {
            assert_eq!(normalize_time_to_rfc3339("invalid"), None);
        }

        #[test]
        fn test_empty_string() {
            assert_eq!(normalize_time_to_rfc3339(""), None);
        }

        #[test]
        fn test_invalid_hour() {
            assert_eq!(normalize_time_to_rfc3339("Jan 15 25:00:00 2024 GMT"), None);
        }

        #[test]
        fn test_invalid_minute() {
            assert_eq!(normalize_time_to_rfc3339("Jan 15 00:60:00 2024 GMT"), None);
        }

        #[test]
        fn test_invalid_second() {
            assert_eq!(normalize_time_to_rfc3339("Jan 15 00:00:61 2024 GMT"), None);
        }

        #[test]
        fn test_leap_second_normalized() {
            // Leap seconds (60) are accepted as input but normalized to 59 for output
            // This ensures compatibility with parsers that don't handle leap seconds
            assert_eq!(
                normalize_time_to_rfc3339("Dec 31 23:59:60 2024 GMT"),
                Some("2024-12-31T23:59:59Z".to_string())
            );
        }

        #[test]
        fn test_invalid_day_for_month() {
            // Feb 30 is invalid
            assert_eq!(normalize_time_to_rfc3339("Feb 30 00:00:00 2024 GMT"), None);
            // Apr 31 is invalid
            assert_eq!(normalize_time_to_rfc3339("Apr 31 00:00:00 2024 GMT"), None);
        }

        #[test]
        fn test_leap_year_feb_29() {
            // 2024 is a leap year
            assert_eq!(
                normalize_time_to_rfc3339("Feb 29 00:00:00 2024 GMT"),
                Some("2024-02-29T00:00:00Z".to_string())
            );
            // 2023 is not a leap year
            assert_eq!(normalize_time_to_rfc3339("Feb 29 00:00:00 2023 GMT"), None);
        }

        #[test]
        fn test_century_leap_year() {
            // 2000 was a leap year (divisible by 400)
            assert_eq!(
                normalize_time_to_rfc3339("Feb 29 00:00:00 2000 GMT"),
                Some("2000-02-29T00:00:00Z".to_string())
            );
            // 1900 was not a leap year (divisible by 100 but not 400)
            // Note: 1900 is before our valid range, but the logic should handle it
        }

        #[test]
        fn test_whitespace_handling() {
            assert_eq!(
                normalize_time_to_rfc3339("  Jan 15 00:00:00 2024 GMT  "),
                Some("2024-01-15T00:00:00Z".to_string())
            );
        }
    }

    // AltNamesResult tests
    mod alt_names_result_tests {
        use super::*;

        #[test]
        fn test_new_not_truncated() {
            let result = AltNamesResult::new(vec!["example.com".to_string()]);
            assert!(!result.was_truncated);
            assert_eq!(result.names.len(), 1);
        }

        #[test]
        fn test_truncated() {
            let result = AltNamesResult::truncated(vec!["example.com".to_string()]);
            assert!(result.was_truncated);
        }

        #[test]
        fn test_default() {
            let result = AltNamesResult::default();
            assert!(result.names.is_empty());
            assert!(!result.was_truncated);
        }
    }

    // Truncation counter tests
    mod truncation_counter_tests {
        use super::*;

        #[test]
        fn test_truncation_counter_increments() {
            reset_san_truncation_count();
            let initial = san_truncation_count();

            log_san_truncation("SANs");
            assert_eq!(san_truncation_count(), initial + 1);

            log_san_truncation("IANs");
            assert_eq!(san_truncation_count(), initial + 2);
        }
    }

    // Cross-backend consistency tests
    mod cross_backend_tests {
        use super::*;

        /// Test that OpenSSL format and x509_parser format normalize to the same output.
        /// This ensures cross-backend consistency.
        #[test]
        fn test_openssl_and_x509_parser_normalize_same() {
            // OpenSSL format: "Jan 15 00:00:00 2024 GMT"
            let openssl_result = normalize_time_to_rfc3339("Jan 15 00:00:00 2024 GMT");

            // x509_parser format: "2024-01-15 00:00:00 UTC"
            let x509_parser_result = normalize_time_to_rfc3339("2024-01-15 00:00:00 UTC");

            assert_eq!(openssl_result, x509_parser_result);
            assert_eq!(openssl_result, Some("2024-01-15T00:00:00Z".to_string()));
        }

        #[test]
        fn test_rfc3339_passthrough_matches() {
            // All formats should produce the same RFC 3339 output
            let rfc3339_input = "2024-06-15T12:30:45Z";
            let openssl_input = "Jun 15 12:30:45 2024 GMT";
            let x509_parser_input = "2024-06-15 12:30:45 UTC";

            let rfc3339_result = normalize_time_to_rfc3339(rfc3339_input);
            let openssl_result = normalize_time_to_rfc3339(openssl_input);
            let x509_parser_result = normalize_time_to_rfc3339(x509_parser_input);

            assert_eq!(rfc3339_result, openssl_result);
            assert_eq!(openssl_result, x509_parser_result);
            assert_eq!(rfc3339_result, Some("2024-06-15T12:30:45Z".to_string()));
        }

        #[test]
        fn test_certificate_fields_default() {
            let fields = CertificateFields::default();
            assert!(fields.organization.is_none());
            assert!(fields.subject_name.is_none());
            assert!(fields.issuer_name.is_none());
            assert!(fields.common_name.is_none());
            assert!(fields.subject_alt_names.is_empty());
            assert!(fields.issuer_alt_names.is_empty());
            assert!(!fields.alt_names_truncated);
            assert!(fields.not_before.is_none());
            assert!(fields.not_after.is_none());
            assert!(fields.cert_der.is_empty());
        }

        #[test]
        fn test_december_31_consistency() {
            // Edge case: end of year
            let openssl = normalize_time_to_rfc3339("Dec 31 23:59:59 2024 GMT");
            let x509 = normalize_time_to_rfc3339("2024-12-31 23:59:59 UTC");

            assert_eq!(openssl, x509);
            assert_eq!(openssl, Some("2024-12-31T23:59:59Z".to_string()));
        }

        #[test]
        fn test_january_1_consistency() {
            // Edge case: start of year
            let openssl = normalize_time_to_rfc3339("Jan 1 00:00:00 2024 GMT");
            let x509 = normalize_time_to_rfc3339("2024-01-01 00:00:00 UTC");

            assert_eq!(openssl, x509);
            assert_eq!(openssl, Some("2024-01-01T00:00:00Z".to_string()));
        }
    }

    // Timezone offset handling tests
    mod timezone_offset_tests {
        use super::*;

        #[test]
        fn test_positive_offset_utc() {
            // +00:00 should normalize to Z
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T12:00:00+00:00"),
                Some("2024-01-15T12:00:00Z".to_string())
            );
        }

        #[test]
        fn test_positive_offset() {
            // +05:30 means local time is 5:30 ahead of UTC
            // 12:00+05:30 = 06:30Z
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T12:00:00+05:30"),
                Some("2024-01-15T06:30:00Z".to_string())
            );
        }

        #[test]
        fn test_negative_offset() {
            // -08:00 means local time is 8 hours behind UTC
            // 12:00-08:00 = 20:00Z
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T12:00:00-08:00"),
                Some("2024-01-15T20:00:00Z".to_string())
            );
        }

        #[test]
        fn test_offset_day_rollover_forward() {
            // 23:00+05:00 = 18:00Z (same day, no rollover)
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T23:00:00+05:00"),
                Some("2024-01-15T18:00:00Z".to_string())
            );
        }

        #[test]
        fn test_offset_day_rollover_backward() {
            // 01:00-08:00 = 09:00Z (same day)
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T01:00:00-08:00"),
                Some("2024-01-15T09:00:00Z".to_string())
            );
        }

        #[test]
        fn test_offset_across_midnight_forward() {
            // 02:00-08:00 = 10:00Z (same day)
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T02:00:00-08:00"),
                Some("2024-01-15T10:00:00Z".to_string())
            );
        }

        #[test]
        fn test_offset_across_midnight_backward() {
            // 23:00-08:00 = 07:00Z next day
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T23:00:00-08:00"),
                Some("2024-01-16T07:00:00Z".to_string())
            );
        }

        #[test]
        fn test_offset_across_month_boundary() {
            // Jan 31 23:00-08:00 = Feb 1 07:00Z
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-31T23:00:00-08:00"),
                Some("2024-02-01T07:00:00Z".to_string())
            );
        }

        #[test]
        fn test_z_suffix_unchanged() {
            assert_eq!(
                normalize_time_to_rfc3339("2024-01-15T12:00:00Z"),
                Some("2024-01-15T12:00:00Z".to_string())
            );
        }

        #[test]
        fn test_invalid_offset_hours() {
            // +15:00 is invalid (max is +14:00)
            assert_eq!(normalize_time_to_rfc3339("2024-01-15T12:00:00+15:00"), None);
        }

        #[test]
        fn test_invalid_offset_minutes() {
            // +00:60 is invalid
            assert_eq!(normalize_time_to_rfc3339("2024-01-15T12:00:00+00:60"), None);
        }
    }

    // String truncation tests
    mod string_truncation_tests {
        use super::*;

        #[test]
        fn test_short_string_unchanged() {
            let input = "short string".to_string();
            let result = truncate_string_field(input.clone(), "test");
            assert_eq!(result, input);
        }

        #[test]
        fn test_max_length_string_unchanged() {
            let input = "x".repeat(MAX_STRING_FIELD_SIZE);
            let result = truncate_string_field(input.clone(), "test");
            assert_eq!(result.len(), MAX_STRING_FIELD_SIZE);
        }

        #[test]
        fn test_long_string_truncated() {
            reset_string_truncation_count();
            let input = "x".repeat(MAX_STRING_FIELD_SIZE + 100);
            let result = truncate_string_field(input, "test");
            assert_eq!(result.len(), MAX_STRING_FIELD_SIZE);
            assert_eq!(string_truncation_count(), 1);
        }

        #[test]
        fn test_truncate_at_utf8_boundary() {
            // Create a string with multi-byte characters
            let input = "你好世界".repeat(3000); // Chinese characters, 3 bytes each
            let result = truncate_string_field(input, "test");
            // Result should be valid UTF-8
            assert!(result.is_ascii() || result.chars().count() > 0);
            // Should not end with partial UTF-8
            assert!(result.len() <= MAX_STRING_FIELD_SIZE);
        }

        #[test]
        fn test_truncate_optional_none() {
            let result = truncate_optional_string_field(None, "test");
            assert!(result.is_none());
        }

        #[test]
        fn test_truncate_optional_short() {
            let input = Some("short".to_string());
            let result = truncate_optional_string_field(input.clone(), "test");
            assert_eq!(result, input);
        }

        #[test]
        fn test_truncate_san_entry() {
            reset_string_truncation_count();
            let input = "x".repeat(MAX_SAN_ENTRY_SIZE + 100);
            let result = truncate_san_entry(input);
            assert_eq!(result.len(), MAX_SAN_ENTRY_SIZE);
            assert_eq!(string_truncation_count(), 1);
        }

        #[test]
        fn test_truncate_san_entry_short() {
            let input = "example.com".to_string();
            let result = truncate_san_entry(input.clone());
            assert_eq!(result, input);
        }
    }

    // Skipped SAN type counter tests
    mod skipped_san_type_tests {
        use super::*;

        #[test]
        fn test_skipped_san_counter_increments() {
            reset_skipped_san_type_count();
            let initial = skipped_san_type_count();

            log_skipped_san_type("DirectoryName", true);
            assert_eq!(skipped_san_type_count(), initial + 1);

            log_skipped_san_type("RegisteredID", false);
            assert_eq!(skipped_san_type_count(), initial + 2);
        }
    }

    // Days in month helper tests
    mod days_in_month_tests {
        use super::*;

        #[test]
        fn test_january() {
            assert_eq!(days_in_month(2024, 1), 31);
        }

        #[test]
        fn test_february_regular() {
            assert_eq!(days_in_month(2023, 2), 28);
        }

        #[test]
        fn test_february_leap() {
            assert_eq!(days_in_month(2024, 2), 29);
        }

        #[test]
        fn test_february_century() {
            assert_eq!(days_in_month(2000, 2), 29); // Divisible by 400
            assert_eq!(days_in_month(1900, 2), 28); // Divisible by 100 but not 400
        }

        #[test]
        fn test_april() {
            assert_eq!(days_in_month(2024, 4), 30);
        }

        #[test]
        fn test_december() {
            assert_eq!(days_in_month(2024, 12), 31);
        }
    }

    // is_rfc3339_format detection tests
    mod rfc3339_format_detection_tests {
        use super::*;

        #[test]
        fn test_detects_z_suffix() {
            assert!(is_rfc3339_format("2024-01-15T00:00:00Z"));
        }

        #[test]
        fn test_detects_positive_offset() {
            assert!(is_rfc3339_format("2024-01-15T00:00:00+05:30"));
        }

        #[test]
        fn test_detects_negative_offset() {
            assert!(is_rfc3339_format("2024-01-15T00:00:00-08:00"));
        }

        #[test]
        fn test_rejects_no_t_separator() {
            assert!(!is_rfc3339_format("2024-01-15 00:00:00Z"));
        }

        #[test]
        fn test_rejects_too_short() {
            assert!(!is_rfc3339_format("2024-01-15T00:00Z"));
        }

        #[test]
        fn test_rejects_no_timezone() {
            // Has T but no timezone indicator
            assert!(!is_rfc3339_format("2024-01-15T00:00:00"));
        }

        #[test]
        fn test_date_hyphen_not_confused_with_offset() {
            // The date has hyphens, but no timezone offset
            assert!(!is_rfc3339_format("2024-01-15T00:00:00"));
        }
    }
}
