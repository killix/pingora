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

//! Example: Sync body filter (existing behavior)
//!
//! This example demonstrates that existing sync filters work unchanged with
//! zero overhead. The default `USE_ASYNC_BODY_FILTERS = false` is used.
//!
//! Run: `RUST_LOG=INFO cargo run --example sync_filter_example`
//! Test: `curl http://127.0.0.1:6193/html`

use async_trait::async_trait;
use bytes::Bytes;
use std::net::ToSocketAddrs;
use std::time::Duration;

use pingora_core::server::configuration::Opt;
use pingora_core::server::Server;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_http::ResponseHeader;
use pingora_proxy::{ProxyHttp, Session};

const HOST: &str = "httpbin.org";

pub struct SyncFilterProxy {
    addr: std::net::SocketAddr,
}

/// Simple context to track bytes processed
pub struct SyncCtx {
    bytes_processed: usize,
}

#[async_trait]
impl ProxyHttp for SyncFilterProxy {
    type CTX = SyncCtx;

    // Note: USE_ASYNC_BODY_FILTERS defaults to false, so sync filters are used

    fn new_ctx(&self) -> Self::CTX {
        SyncCtx { bytes_processed: 0 }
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
        // Add a custom header to show the filter is active
        upstream_response.insert_header("X-Sync-Filter", "active")?;
        Ok(())
    }

    /// Sync body filter - the traditional approach
    ///
    /// This method is called for each response body chunk. It cannot perform
    /// async I/O directly without workarounds (spawn+channel or block_on).
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>>
    where
        Self::CTX: Send + Sync,
    {
        if let Some(chunk) = body {
            ctx.bytes_processed += chunk.len();

            // Example: Simple text transformation (no async I/O needed)
            if let Ok(text) = std::str::from_utf8(chunk) {
                let modified = text.replace("Herman Melville", "Captain Ahab");
                *body = Some(Bytes::from(modified));
            }
        }

        if end_of_stream {
            log::info!("Sync filter processed {} bytes", ctx.bytes_processed);
        }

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
        SyncFilterProxy { addr },
    );

    proxy.add_tcp("127.0.0.1:6193");

    server.add_service(proxy);

    println!("Sync filter proxy listening on http://127.0.0.1:6193");
    println!("Try: curl http://127.0.0.1:6193/html");
    println!("Note: 'Herman Melville' will be replaced with 'Captain Ahab'");

    server.run_forever();
}
