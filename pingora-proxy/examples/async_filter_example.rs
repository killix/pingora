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

//! Example: Async body filter with simulated cache lookup
//!
//! This example demonstrates using async filters to perform I/O operations
//! (simulated cache lookup) during response filtering without blocking.
//!
//! The key difference from sync filters:
//! - Set `USE_ASYNC_BODY_FILTERS = true`
//! - Implement `response_body_filter_async()` instead of `response_body_filter()`
//! - Can use `.await` directly for async I/O
//!
//! Run: `RUST_LOG=INFO cargo run --example async_filter_example`
//! Test: `curl http://127.0.0.1:6194/html`

use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

use pingora_core::server::configuration::Opt;
use pingora_core::server::Server;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_http::ResponseHeader;
use pingora_proxy::{ProxyHttp, Session};

const HOST: &str = "httpbin.org";

/// Simulated async cache/database for transformation rules
pub struct AsyncTransformCache {
    rules: RwLock<HashMap<String, String>>,
}

impl AsyncTransformCache {
    pub fn new() -> Self {
        let mut rules = HashMap::new();
        // Pre-populate with some transformation rules
        rules.insert("author".to_string(), "Captain Ahab".to_string());
        rules.insert("style".to_string(), "uppercase".to_string());

        Self {
            rules: RwLock::new(rules),
        }
    }

    /// Simulates an async cache/database lookup
    pub async fn get_rule(&self, key: &str) -> Option<String> {
        // Simulate network latency (e.g., Redis/database call)
        tokio::time::sleep(Duration::from_micros(100)).await;

        let rules = self.rules.read().await;
        rules.get(key).cloned()
    }
}

pub struct AsyncFilterProxy {
    addr: std::net::SocketAddr,
    cache: Arc<AsyncTransformCache>,
}

/// Context to buffer response chunks for transformation
pub struct AsyncCtx {
    buffer: Vec<u8>,
    bytes_processed: usize,
}

#[async_trait]
impl ProxyHttp for AsyncFilterProxy {
    type CTX = AsyncCtx;

    /// Enable async body filters
    ///
    /// This const flag enables compile-time dispatch to async filter methods.
    /// When `true`, `response_body_filter_async()` is called instead of
    /// `response_body_filter()`.
    const USE_ASYNC_BODY_FILTERS: bool = true;

    fn new_ctx(&self) -> Self::CTX {
        AsyncCtx {
            buffer: Vec::new(),
            bytes_processed: 0,
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let peer = Box::new(HttpPeer::new(self.addr, true, HOST.to_owned()));
        Ok(peer)
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut pingora_http::RequestHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        upstream_request.insert_header("Host", HOST)?;
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // Remove content-length since we'll transform the body
        upstream_response.remove_header("Content-Length");
        upstream_response.insert_header("Transfer-Encoding", "chunked")?;
        upstream_response.insert_header("X-Async-Filter", "active")?;
        Ok(())
    }

    /// Async body filter - can perform I/O without blocking
    ///
    /// This method is called when `USE_ASYNC_BODY_FILTERS = true`.
    /// Unlike the sync version, we can use `.await` directly here for
    /// database queries, cache lookups, or external API calls.
    async fn response_body_filter_async(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>>
    where
        Self::CTX: Send + Sync,
    {
        // Buffer chunks until we have the complete response
        if let Some(chunk) = body.take() {
            ctx.bytes_processed += chunk.len();
            ctx.buffer.extend_from_slice(&chunk);
        }

        if !end_of_stream {
            // More chunks coming, keep buffering
            return Ok(None);
        }

        // End of stream - now transform the complete response
        let text = String::from_utf8_lossy(&ctx.buffer);

        // Perform async cache lookups to get transformation rules
        // This is where the async capability shines - no blocking!
        let author_replacement = self
            .cache
            .get_rule("author")
            .await
            .unwrap_or_else(|| "Unknown Author".to_string());

        let style = self
            .cache
            .get_rule("style")
            .await
            .unwrap_or_else(|| "none".to_string());

        // Apply transformations based on cache rules
        let mut transformed = text.replace("Herman Melville", &author_replacement);

        if style == "uppercase" {
            transformed = transformed.to_uppercase();
        }

        log::info!(
            "Async filter processed {} bytes with {} async cache lookups",
            ctx.bytes_processed,
            2
        );

        *body = Some(Bytes::from(transformed));
        Ok(None)
    }
}

fn main() {
    env_logger::init();

    let opt = Opt::parse_args();
    let mut server = Server::new(Some(opt)).unwrap();
    server.bootstrap();

    let addr = (HOST, 443).to_socket_addrs().unwrap().next().unwrap();

    let mut proxy = pingora_proxy::http_proxy_service(
        &server.configuration,
        AsyncFilterProxy {
            addr,
            cache: Arc::new(AsyncTransformCache::new()),
        },
    );

    proxy.add_tcp("127.0.0.1:6194");

    server.add_service(proxy);

    println!("Async filter proxy listening on http://127.0.0.1:6194");
    println!("Try: curl http://127.0.0.1:6194/html");
    println!("Note: Response will be transformed based on async cache lookups:");
    println!("  - 'Herman Melville' -> 'Captain Ahab' (from cache)");
    println!("  - Text will be UPPERCASED (style rule from cache)");

    server.run_forever();
}
