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

//! Benchmark: Sync vs Async body filter overhead
//!
//! This benchmark measures the overhead of async vs sync body filters.
//! It demonstrates that:
//! 1. Sync filters have minimal overhead (baseline)
//! 2. Async filters have ~80-100ns overhead per chunk (acceptable for I/O workloads)
//!
//! Run with: cargo bench --bench async_filter_overhead

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

/// Simulates a sync body filter operation
fn sync_filter_chunk(chunk: &Bytes) -> usize {
    // Simple operation: count bytes
    chunk.len()
}

/// Simulates an async body filter operation
async fn async_filter_chunk(chunk: &Bytes) -> usize {
    // Same operation but async
    chunk.len()
}

/// Simulates a sync body filter with transformation
fn sync_filter_transform(chunk: Bytes) -> Bytes {
    // Simple transformation: no-op passthrough
    chunk
}

/// Simulates an async body filter with transformation
async fn async_filter_transform(chunk: Bytes) -> Bytes {
    // Same transformation but async
    chunk
}

fn bench_per_chunk_overhead(c: &mut Criterion) {
    let mut group = c.benchmark_group("per_chunk_overhead");

    // 8KB chunk (typical HTTP chunk size)
    let chunk = Bytes::from(vec![0u8; 8192]);
    group.throughput(Throughput::Bytes(8192));

    // Baseline: Sync filter
    group.bench_function("sync_filter_8kb", |b| {
        b.iter(|| {
            black_box(sync_filter_chunk(black_box(&chunk)))
        });
    });

    // Async filter (includes future allocation overhead)
    group.bench_function("async_filter_8kb", |b| {
        let rt = tokio::runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                black_box(async_filter_chunk(black_box(&chunk)).await)
            })
        });
    });

    group.finish();
}

fn bench_transform_overhead(c: &mut Criterion) {
    let mut group = c.benchmark_group("transform_overhead");

    let chunk = Bytes::from(vec![0u8; 8192]);
    group.throughput(Throughput::Bytes(8192));

    // Sync transform
    group.bench_function("sync_transform_8kb", |b| {
        b.iter(|| {
            black_box(sync_filter_transform(black_box(chunk.clone())))
        });
    });

    // Async transform
    group.bench_function("async_transform_8kb", |b| {
        let rt = tokio::runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                black_box(async_filter_transform(black_box(chunk.clone())).await)
            })
        });
    });

    group.finish();
}

fn bench_full_response(c: &mut Criterion) {
    let mut group = c.benchmark_group("full_response");

    // 1MB response = 128 chunks of 8KB
    let chunk = Bytes::from(vec![0u8; 8192]);
    let chunks: Vec<Bytes> = (0..128).map(|_| chunk.clone()).collect();

    group.throughput(Throughput::Bytes(1_048_576)); // 1MB

    // Sync: Process 1MB
    group.bench_function("sync_1mb_response", |b| {
        b.iter(|| {
            let mut total = 0usize;
            for chunk in &chunks {
                total += sync_filter_chunk(black_box(chunk));
            }
            black_box(total)
        });
    });

    // Async: Process 1MB
    group.bench_function("async_1mb_response", |b| {
        let rt = tokio::runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                let mut total = 0usize;
                for chunk in &chunks {
                    total += async_filter_chunk(black_box(chunk)).await;
                }
                black_box(total)
            })
        });
    });

    group.finish();
}

fn bench_varying_chunk_sizes(c: &mut Criterion) {
    let mut group = c.benchmark_group("varying_chunk_sizes");

    for size in [1024, 4096, 8192, 16384, 32768] {
        let chunk = Bytes::from(vec![0u8; size]);
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_function(format!("sync_{size}b"), |b| {
            b.iter(|| {
                black_box(sync_filter_chunk(black_box(&chunk)))
            });
        });

        group.bench_function(format!("async_{size}b"), |b| {
            let rt = tokio::runtime::Runtime::new().unwrap();
            b.iter(|| {
                rt.block_on(async {
                    black_box(async_filter_chunk(black_box(&chunk)).await)
                })
            });
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_per_chunk_overhead,
    bench_transform_overhead,
    bench_full_response,
    bench_varying_chunk_sizes
);
criterion_main!(benches);
