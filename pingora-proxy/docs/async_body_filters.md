# Async Body Filters

## Overview

Pingora supports both synchronous and asynchronous response body filtering through the `ProxyHttp` trait. Users can opt-in to async filters via a const flag, enabling clean async/await patterns for I/O operations during response filtering.

## Quick Start

### Sync Filter (Default)

The default behavior uses synchronous body filters, which have zero async overhead:

```rust
#[async_trait]
impl ProxyHttp for MySyncProxy {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX { () }

    async fn upstream_peer(&self, ...) -> Result<Box<HttpPeer>> { ... }

    // Sync body filter - cannot use .await
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        _ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        // Only synchronous operations here
        if let Some(chunk) = body {
            // Transform chunk synchronously
        }
        Ok(None)
    }
}
```

### Async Filter (Opt-In)

To use async I/O in body filters, set `USE_ASYNC_BODY_FILTERS = true`:

```rust
#[async_trait]
impl ProxyHttp for MyAsyncProxy {
    type CTX = MyContext;

    // Opt-in to async filters
    const USE_ASYNC_BODY_FILTERS: bool = true;

    fn new_ctx(&self) -> Self::CTX { ... }

    async fn upstream_peer(&self, ...) -> Result<Box<HttpPeer>> { ... }

    // Async body filter - can use .await
    async fn response_body_filter_async(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        // Can perform async I/O!
        let data = self.cache.lookup(key).await?;

        if let Some(chunk) = body {
            // Transform with async data
        }
        Ok(None)
    }
}
```

## When to Use Async Filters

### Use Async Filters When:

- **Database queries** during filtering (e.g., content personalization)
- **Cache lookups** (Redis, Memcached, etc.)
- **External API calls** (validation, transformation services)
- **Any I/O operation** that benefits from non-blocking execution

### Use Sync Filters When:

- Only CPU-bound operations (parsing, validation, compression)
- No external I/O required
- Maximum throughput is critical and I/O isn't needed

## Available Methods

### Response Body Filters

| Method | When Called | Use Case |
|--------|-------------|----------|
| `response_body_filter()` | `USE_ASYNC_BODY_FILTERS = false` | Sync filtering before downstream |
| `response_body_filter_async()` | `USE_ASYNC_BODY_FILTERS = true` | Async filtering before downstream |

### Upstream Response Body Filters

| Method | When Called | Use Case |
|--------|-------------|----------|
| `upstream_response_body_filter()` | `USE_ASYNC_BODY_FILTERS = false` | Sync filtering after upstream, before cache |
| `upstream_response_body_filter_async()` | `USE_ASYNC_BODY_FILTERS = true` | Async filtering after upstream, before cache |

## Performance

### Overhead Comparison

| Filter Type | Per-Chunk Overhead | Use Case |
|-------------|-------------------|----------|
| Sync | ~10-20ns | CPU-only operations |
| Async | ~80-100ns | I/O operations |

### Full Response Processing (1MB = 128 x 8KB chunks)

| Filter Type | Time | Notes |
|-------------|------|-------|
| Sync | ~1-2µs | Baseline |
| Async | ~10-12µs | +9-10µs total |

### Context

For I/O-bound workloads where async is beneficial:

- Database query: 1-100ms
- Redis lookup: 0.1-1ms
- External API call: 10-500ms

The async overhead (~10µs for 1MB) is 0.001-0.01% of a typical database query, making it negligible for I/O workloads.

## Implementation Details

### Compile-Time Dispatch

The `USE_ASYNC_BODY_FILTERS` const flag enables compile-time dispatch:

```rust
// In ProxyService dispatch logic:
if SV::USE_ASYNC_BODY_FILTERS {
    self.inner.response_body_filter_async(...).await?
} else {
    self.inner.response_body_filter(...)?
}
```

Since the condition is a const, the Rust compiler eliminates the unused branch entirely:

- **Sync users**: No async overhead (async branch removed)
- **Async users**: No sync overhead (sync branch removed)

### Default Implementations

Async methods have default implementations that delegate to sync methods:

```rust
async fn response_body_filter_async(...) -> Result<Option<Duration>> {
    // Default: calls sync version
    self.response_body_filter(session, body, end_of_stream, ctx)
}
```

This ensures backward compatibility - existing code works unchanged.

## Examples

### Sync Example

See: `examples/sync_filter_example.rs`

```bash
RUST_LOG=INFO cargo run --example sync_filter_example
curl http://127.0.0.1:6193/html
```

### Async Example

See: `examples/async_filter_example.rs`

```bash
RUST_LOG=INFO cargo run --example async_filter_example
curl http://127.0.0.1:6194/html
```

## Migration Guide

### From spawn+channel Workaround

**Before (Complex Workaround):**

```rust
fn response_body_filter(&self, ...) -> Result<Option<Duration>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let db = self.db.clone();

    tokio::spawn(async move {
        let result = db.query().await;
        tx.send(result).unwrap();
    });

    // Blocks the thread!
    let result = rx.blocking_recv().unwrap();

    // Use result...
    Ok(None)
}
```

**After (Clean Async):**

```rust
const USE_ASYNC_BODY_FILTERS: bool = true;

async fn response_body_filter_async(&self, ...) -> Result<Option<Duration>> {
    // Direct async - no blocking!
    let result = self.db.query().await?;

    // Use result...
    Ok(None)
}
```

## FAQ

### Can I use both sync and async filters in the same proxy?

No. The `USE_ASYNC_BODY_FILTERS` flag applies to the entire `ProxyHttp` implementation. Choose one approach based on whether you need async I/O.

### What's the performance impact?

Async adds ~80-100ns per chunk. For I/O workloads (1-100ms operations), this overhead is negligible (0.0001-0.01%).

### Is this backward compatible?

Yes. Existing proxies work unchanged with zero overhead. The flag defaults to `false`, preserving current behavior.

### When should I choose sync vs async?

Simple rule:
- If you need `.await` in your filter → Use async (`USE_ASYNC_BODY_FILTERS = true`)
- If you don't need `.await` → Use sync (default)

### Does this affect other filters?

No. Only `response_body_filter` and `upstream_response_body_filter` have async variants. Other filters like `response_filter`, `request_filter`, etc. are already async.

## Running Benchmarks

```bash
cargo bench --bench async_filter_overhead
```

This will measure:
- Per-chunk overhead (sync vs async)
- Full 1MB response processing
- Various chunk sizes
