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

mod common;
pub use common::{
    bytes_to_ip_addr, bytes_to_ip_string, extract_directory_name_sans, has_directory_name_sans,
    is_strict_mtls_san_mode, log_skipped_san_type, normalize_time_to_rfc3339, san_truncation_count,
    set_strict_mtls_san_mode, skipped_san_type_count, string_truncation_count,
    truncate_optional_string_field, truncate_san_entry, truncate_string_field, AltNamesResult,
    CertificateFields, DirectoryNameSans, MAX_ALT_NAMES, MAX_CERT_DER_SIZE, MAX_SAN_ENTRY_SIZE,
    MAX_STRING_FIELD_SIZE,
};

#[cfg(feature = "openssl_derived")]
mod boringssl_openssl;

#[cfg(feature = "openssl_derived")]
pub use boringssl_openssl::*;

#[cfg(feature = "rustls")]
mod rustls;

#[cfg(feature = "rustls")]
pub use rustls::*;

#[cfg(feature = "s2n")]
mod s2n;

#[cfg(feature = "s2n")]
pub use s2n::*;
