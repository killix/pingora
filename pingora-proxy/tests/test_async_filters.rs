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

//! Tests for async body filter functionality

use async_trait::async_trait;
use bytes::Bytes;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_proxy::{ProxyHttp, Session};
use std::time::Duration;

/// Test service with sync filters (default behavior)
struct SyncTestService;

#[async_trait]
impl ProxyHttp for SyncTestService {
    type CTX = Vec<u8>;

    // Default: USE_ASYNC_BODY_FILTERS = false

    fn new_ctx(&self) -> Self::CTX {
        Vec::new()
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(
            ("127.0.0.1", 80),
            false,
            "test".to_string(),
        )))
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if let Some(chunk) = body {
            ctx.extend_from_slice(chunk);
        }
        Ok(None)
    }
}

/// Test service with async filters (opt-in)
struct AsyncTestService;

#[async_trait]
impl ProxyHttp for AsyncTestService {
    type CTX = Vec<u8>;

    // Opt-in to async filters
    const USE_ASYNC_BODY_FILTERS: bool = true;

    fn new_ctx(&self) -> Self::CTX {
        Vec::new()
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(
            ("127.0.0.1", 80),
            false,
            "test".to_string(),
        )))
    }

    async fn response_body_filter_async(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        // Simulate async I/O
        tokio::time::sleep(Duration::from_micros(1)).await;

        if let Some(chunk) = body {
            ctx.extend_from_slice(chunk);
        }

        if end_of_stream {
            // Transform at end
            let text = String::from_utf8_lossy(ctx);
            let upper = text.to_uppercase();
            *body = Some(Bytes::from(upper));
        }

        Ok(None)
    }
}

/// Test service that uses async upstream filter
struct AsyncUpstreamTestService;

#[async_trait]
impl ProxyHttp for AsyncUpstreamTestService {
    type CTX = usize;

    const USE_ASYNC_BODY_FILTERS: bool = true;

    fn new_ctx(&self) -> Self::CTX {
        0
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(
            ("127.0.0.1", 80),
            false,
            "test".to_string(),
        )))
    }

    async fn upstream_response_body_filter_async(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        // Simulate async validation/logging
        tokio::time::sleep(Duration::from_micros(1)).await;

        if let Some(chunk) = body {
            *ctx += chunk.len();
        }

        Ok(None)
    }
}

#[test]
fn test_sync_service_has_flag_false() {
    assert_eq!(SyncTestService::USE_ASYNC_BODY_FILTERS, false);
}

#[test]
fn test_async_service_has_flag_true() {
    assert_eq!(AsyncTestService::USE_ASYNC_BODY_FILTERS, true);
}

#[test]
fn test_async_upstream_service_has_flag_true() {
    assert_eq!(AsyncUpstreamTestService::USE_ASYNC_BODY_FILTERS, true);
}

#[test]
fn test_sync_service_creates_context() {
    let service = SyncTestService;
    let ctx = service.new_ctx();
    assert!(ctx.is_empty());
}

#[test]
fn test_async_service_creates_context() {
    let service = AsyncTestService;
    let ctx = service.new_ctx();
    assert!(ctx.is_empty());
}

#[test]
fn test_const_flag_is_compile_time() {
    // This test verifies that the const flag can be used in const contexts
    const SYNC_FLAG: bool = SyncTestService::USE_ASYNC_BODY_FILTERS;
    const ASYNC_FLAG: bool = AsyncTestService::USE_ASYNC_BODY_FILTERS;

    assert!(!SYNC_FLAG);
    assert!(ASYNC_FLAG);
}
