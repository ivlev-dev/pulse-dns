//! Per-zone ACL источников запросов: `ZoneView::allows_query` и движок.

#![cfg(feature = "testkit")]

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::{example_zone, query};
use pulse_dns::{DecodeLimits, EncodeOptions, Message, MessageRef, Rcode, Rtype};
use pulse_server::application::{
    EngineConfig, QueryEngine, QueryStats, ResponseCache, ResponseCacheConfig, Scratch, Transport,
};
use pulse_server::testkit::InMemoryZone;

fn ip(text: &str) -> IpAddr {
    text.parse().expect("valid ip")
}

fn acl_zone() -> InMemoryZone {
    example_zone().with_allowed_sources([ip("192.0.2.1")])
}

fn stats_engine(zone: InMemoryZone) -> (QueryEngine, Arc<QueryStats>) {
    let stats = Arc::new(QueryStats::new());
    let engine = QueryEngine::with_stats(vec![Arc::new(zone)], Arc::clone(&stats));
    (engine, stats)
}

#[test]
fn allowed_source_gets_answer() {
    let (engine, stats) = stats_engine(acl_zone());
    let response = engine.respond(
        &query("www.example.com", Rtype::A),
        Transport::Udp,
        Some(ip("192.0.2.1")),
    );
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answers().len(), 1);
    assert_eq!(stats.refused(), 0);
}

#[test]
fn unknown_source_skips_acl() {
    let (engine, stats) = stats_engine(acl_zone());
    let response = engine.respond(&query("www.example.com", Rtype::A), Transport::Udp, None);
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answers().len(), 1);
    assert_eq!(stats.refused(), 0);
}

#[test]
fn default_acl_allows_every_source() {
    let (engine, stats) = stats_engine(example_zone());
    let response = engine.respond(
        &query("www.example.com", Rtype::A),
        Transport::Udp,
        Some(ip("198.51.100.7")),
    );
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(stats.refused(), 0);
}

#[test]
fn denied_source_is_refused_on_owned_path() {
    let (engine, stats) = stats_engine(acl_zone());
    let response = engine.respond(
        &query("www.example.com", Rtype::A),
        Transport::Udp,
        Some(ip("198.51.100.7")),
    );
    assert_eq!(response.rcode(), Rcode::REFUSED);
    assert_eq!(response.answers(), []);
    assert_eq!(stats.refused(), 1);
    assert_eq!(stats.servfail(), 0);
}

#[test]
fn denied_source_is_refused_on_streaming_path() {
    let (engine, stats) = stats_engine(acl_zone());
    let request = query("www.example.com", Rtype::A);
    let mut out = vec![0_u8; 4096];
    let mut scratch = Scratch::new();
    let len = engine
        .respond_into(
            &request,
            Transport::Udp,
            Some(ip("198.51.100.7")),
            &mut out,
            &mut scratch,
        )
        .expect("encode refused");
    let response = Message::decode(&out[..len], &DecodeLimits::default()).expect("decode");
    assert_eq!(response.rcode(), Rcode::REFUSED);
    assert_eq!(response.answers(), []);
    assert_eq!(stats.refused(), 1);
}

#[test]
fn denied_source_is_refused_on_ref_path() {
    let (engine, stats) = stats_engine(acl_zone());
    let request = query("www.example.com", Rtype::A);
    let wire = request
        .encode(&EncodeOptions::compressed())
        .expect("encode query");
    let parsed = MessageRef::decode_simple_edns(&wire).expect("simple query");
    let mut out = vec![0_u8; 4096];
    let mut scratch = Scratch::new();
    let len = engine
        .respond_ref_into(
            &parsed,
            Transport::Udp,
            Some(ip("198.51.100.7")),
            &mut out,
            &mut scratch,
        )
        .expect("fast path handles refused");
    let response = Message::decode(&out[..len], &DecodeLimits::default()).expect("decode");
    assert_eq!(response.rcode(), Rcode::REFUSED);
    assert_eq!(response.answers(), []);
    assert_eq!(stats.refused(), 1);
    assert_eq!(stats.queries(), 1);
}

#[test]
fn denied_source_does_not_read_cached_answer() {
    let cache = Arc::new(ResponseCache::new(ResponseCacheConfig {
        enabled: true,
        max_entries: 1024,
        max_bytes: 8 * 1024 * 1024,
        shards: 4,
    }));
    let engine = QueryEngine::with_cache(
        vec![Arc::new(acl_zone())],
        Arc::new(QueryStats::new()),
        EngineConfig::default(),
        cache,
    );
    let request = query("www.example.com", Rtype::A);
    let wire = request
        .encode(&EncodeOptions::compressed())
        .expect("encode query");
    let parsed = MessageRef::decode_simple_edns(&wire).expect("simple query");
    let mut out = vec![0_u8; 4096];
    let mut scratch = Scratch::new();

    let allowed = engine
        .respond_ref_into(
            &parsed,
            Transport::Udp,
            Some(ip("192.0.2.1")),
            &mut out,
            &mut scratch,
        )
        .expect("allowed answer");
    assert_eq!(
        Message::decode(&out[..allowed], &DecodeLimits::default())
            .expect("decode")
            .rcode(),
        Rcode::NOERROR
    );

    let denied = engine
        .respond_ref_into(
            &parsed,
            Transport::Udp,
            Some(ip("198.51.100.7")),
            &mut out,
            &mut scratch,
        )
        .expect("denied answer");
    assert_eq!(
        Message::decode(&out[..denied], &DecodeLimits::default())
            .expect("decode")
            .rcode(),
        Rcode::REFUSED
    );
}
