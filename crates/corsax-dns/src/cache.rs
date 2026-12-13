//! Bounded in-memory TTL cache for validated upstream DNS responses.
//!
//! One [`ResponseCache`] is shared by every listener of a
//! [`DnsServer`](crate::DnsServer). Entries are keyed by the normalized
//! question plus the [`DnsRoutingState`](crate::DnsRoutingState)
//! generation, so publishing a new routing state (a config change or a
//! `Direct`/`SOCKS5` switch) makes every entry from the previous
//! generation unreachable without touching the cache itself.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

use crate::config::DnsCacheConfig;

/// Largest response the cache will re-serve: the biggest message a
/// length-prefixed TCP (or TCP-transported secure) query can carry.
pub(crate) const MAX_CACHED_RESPONSE_BYTES: usize = 65535;

/// Cache key: the normalized question, the routing generation, and
/// every per-query flag that shapes the correct response. Two queries
/// whose flags differ can legitimately receive different answers from
/// the same upstream (a CD=1 query bypasses validation, a DO=1 query
/// gets RRSIGs, an RD=0 query gets a referral), so they must never
/// share an entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    /// Question name, lowercased so lookups are case-insensitive.
    name: Name,
    /// Question type (`A`, `AAAA`, ...).
    record_type: RecordType,
    /// Question class (almost always `IN`).
    class: DNSClass,
    /// Routing generation the answer was obtained under.
    generation: u64,
    /// Operation code (almost always `Query`).
    op_code: OpCode,
    /// Per-query shaping flags (RD, CD, EDNS presence, DO), packed.
    shaping: QueryShapingFlags,
}

/// The per-query flag bits that shape the correct response, packed
/// into one value (four loose bools would also trip
/// `clippy::struct_excessive_bools`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
struct QueryShapingFlags(u8);

impl QueryShapingFlags {
    /// Recursion-desired bit of the query.
    const RECURSION_DESIRED: Self = Self(1 << 0);
    /// Checking-disabled bit of the query.
    const CHECKING_DISABLED: Self = Self(1 << 1);
    /// The query carried an EDNS OPT record.
    const HAS_EDNS: Self = Self(1 << 2);
    /// DNSSEC-OK bit of the query's EDNS.
    const DNSSEC_OK: Self = Self(1 << 3);

    /// Extracts the shaping flags from `query`.
    fn from_query(query: &Message) -> Self {
        let mut flags = Self::default();
        if query.metadata.recursion_desired {
            flags.0 |= Self::RECURSION_DESIRED.0;
        }
        if query.metadata.checking_disabled {
            flags.0 |= Self::CHECKING_DISABLED.0;
        }
        if let Some(edns) = &query.edns {
            flags.0 |= Self::HAS_EDNS.0;
            if edns.flags().dnssec_ok {
                flags.0 |= Self::DNSSEC_OK.0;
            }
        }
        flags
    }
}

/// One cached response and the span during which it may be re-served.
#[derive(Debug)]
struct CacheEntry {
    /// Parsed upstream response, with a placeholder transaction ID.
    response: Message,
    /// Instant the response was received.
    stored_at: Instant,
    /// Time the entry stays fresh, derived from its record TTLs.
    lifetime: Duration,
    /// Insertion sequence, used for oldest-first eviction.
    sequence: u64,
}

/// Bounded oldest-first cache of upstream responses.
///
/// Error (`SERVFAIL`, `FORMERR`, `REFUSED`, ...) and truncated responses
/// are never inserted, and responses whose effective lifetime is zero
/// (TTL 0 with no `min_ttl` floor) are not cached either.
#[derive(Debug)]
pub(crate) struct ResponseCache {
    /// Cache settings (enabled flag, capacity, TTL clamps).
    config: DnsCacheConfig,
    /// Live entries by question and generation.
    entries: HashMap<CacheKey, CacheEntry>,
    /// Insertion order for eviction, keyed by sequence.
    order: BTreeMap<u64, CacheKey>,
    /// Sequence assigned to the next inserted entry.
    next_sequence: u64,
}

impl ResponseCache {
    /// Creates an empty cache with `config` settings.
    pub(crate) fn new(config: DnsCacheConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_sequence: 0,
        }
    }

    /// Returns whether lookups and inserts do anything.
    pub(crate) fn is_enabled(&self) -> bool {
        self.config.enabled && self.config.max_entries > 0
    }

    /// Builds the cache key for `query`, or `None` when it cannot be
    /// cached unambiguously: zero or multiple questions, or an EDNS
    /// OPT carrying options (ECS, cookies, ...) whose effect on the
    /// answer is client-specific and cannot be replayed.
    pub(crate) fn key_for(query: &Message, generation: u64) -> Option<CacheKey> {
        let [question] = query.queries.as_slice() else {
            return None;
        };
        if query
            .edns
            .as_ref()
            .is_some_and(|edns| !edns.options().options.is_empty())
        {
            return None;
        }
        Some(CacheKey {
            name: question.name().to_lowercase(),
            record_type: question.query_type(),
            class: question.query_class(),
            generation,
            op_code: query.metadata.op_code,
            shaping: QueryShapingFlags::from_query(query),
        })
    }

    /// Serves `key` if a live entry exists and fits in
    /// `max_response_bytes`, patching it for `query`: the transaction
    /// ID and question section are rewritten to the query's own
    /// (preserving its name case), TTLs are decremented by the time
    /// spent cached, and EDNS is dropped when the client did not ask
    /// for it. An entry too large for this client (for example a
    /// TCP-obtained response re-served to a 512-byte UDP client) is a
    /// miss and stays cached for clients that can carry it.
    pub(crate) fn lookup(
        &mut self,
        key: &CacheKey,
        query: &Message,
        now: Instant,
        max_response_bytes: usize,
    ) -> Option<Vec<u8>> {
        if !self.is_enabled() {
            return None;
        }
        let (elapsed, lifetime, sequence) = {
            let entry = self.entries.get(key)?;
            (
                now.saturating_duration_since(entry.stored_at),
                entry.lifetime,
                entry.sequence,
            )
        };
        if elapsed >= lifetime {
            self.entries.remove(key);
            self.order.remove(&sequence);
            return None;
        }
        let mut response = self.entries.get(key)?.response.clone();
        response.metadata.id = query.metadata.id;
        // Echo the question exactly as this client sent it (including
        // 0x20 name case); the stored copy is the first querier's.
        response.queries.clone_from(&query.queries);
        // The upstream response echoed the original query's flags;
        // make them consistent with the client being answered.
        response.metadata.recursion_desired = query.metadata.recursion_desired;
        response.metadata.checking_disabled = query.metadata.checking_disabled;
        if query.edns.is_none() {
            response.edns = None;
        }
        let elapsed_secs = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
        for record in response
            .answers
            .iter_mut()
            .chain(response.authorities.iter_mut())
            .chain(response.additionals.iter_mut())
        {
            record.decrement_ttl(elapsed_secs);
        }
        let serialized = response.to_vec().ok()?;
        if serialized.len() > max_response_bytes {
            return None;
        }
        Some(serialized)
    }

    /// Inserts `response` (obtained for `key`) if it is cacheable.
    pub(crate) fn insert(&mut self, key: CacheKey, response: &Message, now: Instant) {
        if !self.is_enabled() || !is_cacheable(response) {
            return;
        }
        let lifetime = self.lifetime_for(response);
        if lifetime.is_zero() {
            self.remove(&key);
            return;
        }
        self.remove(&key);
        if self.next_sequence == u64::MAX {
            // Sequence space exhausted (unreachable in practice):
            // flush instead of wrapping onto a live entry's sequence.
            self.entries.clear();
            self.order.clear();
            self.next_sequence = 0;
        }
        while self.entries.len() >= self.config.max_entries && self.evict_oldest() {}
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        let mut stored = response.clone();
        stored.metadata.id = 0;
        self.entries.insert(
            key.clone(),
            CacheEntry {
                response: stored,
                stored_at: now,
                lifetime,
                sequence,
            },
        );
        self.order.insert(sequence, key);
    }

    /// Returns how many live entries the cache holds.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Removes `key` and its eviction-order record, if present.
    fn remove(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.sequence);
        }
    }

    /// Evicts the oldest live entry, returning whether one was found.
    fn evict_oldest(&mut self) -> bool {
        let Some((_sequence, key)) = self.order.pop_first() else {
            return false;
        };
        // `order` is kept in lockstep with `entries`, so the popped
        // sequence always names the entry that is leaving.
        self.entries.remove(&key);
        true
    }

    /// Effective lifetime of `response`: its shortest record TTL,
    /// clamped to the configured bounds. For a negative answer
    /// (`NXDOMAIN`, or `NoError` with no answers) carrying an SOA in
    /// the authority section, RFC 2308 caps the lifetime at the SOA
    /// `MINIMUM` field as well; the SOA record's own TTL is typically
    /// much larger and must not govern negative caching.
    fn lifetime_for(&self, response: &Message) -> Duration {
        let shortest = response
            .answers
            .iter()
            .chain(response.authorities.iter())
            .chain(response.additionals.iter())
            .map(|record| record.ttl)
            .min()
            .map_or(self.config.min_ttl, |ttl| {
                Duration::from_secs(u64::from(ttl))
            });
        let is_negative = response.metadata.response_code == ResponseCode::NXDomain
            || (response.metadata.response_code == ResponseCode::NoError
                && response.answers.is_empty());
        let negative_cap = if is_negative {
            response
                .authorities
                .iter()
                .find_map(|record| match &record.data {
                    RData::SOA(soa) => Some(Duration::from_secs(u64::from(soa.minimum))),
                    _ => None,
                })
        } else {
            None
        };
        let effective = negative_cap.map_or(shortest, |cap| shortest.min(cap));
        effective.max(self.config.min_ttl).min(self.config.max_ttl)
    }
}

/// Returns whether a response may be cached: only successful or
/// non-existent-domain answers, never truncated or error responses.
fn is_cacheable(response: &Message) -> bool {
    !response.metadata.truncation
        && matches!(
            response.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    use hickory_proto::op::{Edns, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use hickory_proto::rr::rdata::{A, SOA};
    use hickory_proto::rr::{RData, Record};

    use super::*;

    fn query_message(id: u16, name: &str) -> Message {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        let mut question = Query::new();
        question.set_name(Name::from_str(name).expect("test name parses"));
        question.set_query_type(RecordType::A);
        question.set_query_class(DNSClass::IN);
        message.add_query(question);
        message
    }

    fn response_message(
        id: u16,
        name: &str,
        ttl: u32,
        response_code: ResponseCode,
        truncation: bool,
    ) -> Message {
        let mut message = Message::new(id, MessageType::Response, OpCode::Query);
        message.add_query(query_message(id, name).queries[0].clone());
        if response_code == ResponseCode::NoError {
            message.add_answer(Record::from_rdata(
                Name::from_str(name).expect("test name parses"),
                ttl,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            ));
        }
        message.metadata.response_code = response_code;
        message.metadata.truncation = truncation;
        message
    }

    fn parse(bytes: &[u8]) -> Message {
        Message::from_vec(bytes).expect("cached response parses")
    }

    #[test]
    fn hit_rewrites_id_and_decays_ttls() {
        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 7).expect("single-question key");
        let response = response_message(0x1111, "example.test.", 300, ResponseCode::NoError, false);
        let stored = Instant::now();
        cache.insert(key.clone(), &response, stored);

        let hit_query = query_message(0x2222, "example.test.");
        let hit = cache
            .lookup(
                &key,
                &hit_query,
                stored + Duration::from_secs(10),
                MAX_CACHED_RESPONSE_BYTES,
            )
            .expect("entry is fresh");
        let parsed = parse(&hit);
        assert_eq!(parsed.metadata.id, 0x2222, "id must match the new query");
        assert_eq!(parsed.answers[0].ttl, 290, "TTL must decay with age");
    }

    #[test]
    fn entry_expires_and_leaves_the_cache() {
        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        cache.insert(
            key.clone(),
            &response_message(0x1111, "example.test.", 30, ResponseCode::NoError, false),
            Instant::now(),
        );
        let expired = cache.lookup(
            &key,
            &query,
            Instant::now() + Duration::from_secs(31),
            MAX_CACHED_RESPONSE_BYTES,
        );
        assert!(expired.is_none(), "expired entries must not be served");
        assert_eq!(cache.len(), 0, "expired entries must be dropped");
    }

    #[test]
    fn key_normalizes_case_and_separates_generations() {
        let upper = query_message(1, "ExAmPle.TeSt.");
        let lower = query_message(2, "example.test.");
        assert_eq!(
            ResponseCache::key_for(&upper, 3),
            ResponseCache::key_for(&lower, 3),
            "question names must compare case-insensitively"
        );
        assert_ne!(
            ResponseCache::key_for(&lower, 3),
            ResponseCache::key_for(&lower, 4),
            "a routing generation bump must separate keys"
        );
    }

    #[test]
    fn entries_are_bounded_and_evicted_oldest_first() {
        let mut cache = ResponseCache::new(DnsCacheConfig {
            max_entries: 2,
            ..DnsCacheConfig::default()
        });
        let now = Instant::now();
        for (index, name) in ["a.test.", "b.test.", "c.test."].into_iter().enumerate() {
            let query = query_message(u16::try_from(index).expect("small index"), name);
            let key = ResponseCache::key_for(&query, 0).expect("single-question key");
            cache.insert(
                key,
                &response_message(1, name, 300, ResponseCode::NoError, false),
                now,
            );
        }
        assert_eq!(cache.len(), 2, "capacity must be enforced");
        let evicted = query_message(9, "a.test.");
        let key = ResponseCache::key_for(&evicted, 0).expect("single-question key");
        assert!(
            cache
                .lookup(&key, &evicted, now, MAX_CACHED_RESPONSE_BYTES)
                .is_none(),
            "the oldest entry must have been evicted"
        );
        let survivor = query_message(9, "c.test.");
        let key = ResponseCache::key_for(&survivor, 0).expect("single-question key");
        assert!(
            cache
                .lookup(&key, &survivor, now, MAX_CACHED_RESPONSE_BYTES)
                .is_some(),
            "the newest entry must survive"
        );
    }

    #[test]
    fn error_and_truncated_responses_are_not_stored() {
        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        let now = Instant::now();
        for response in [
            response_message(0x1111, "example.test.", 300, ResponseCode::ServFail, false),
            response_message(0x1111, "example.test.", 300, ResponseCode::FormErr, false),
            response_message(0x1111, "example.test.", 300, ResponseCode::Refused, false),
            response_message(0x1111, "example.test.", 300, ResponseCode::NoError, true),
        ] {
            cache.insert(key.clone(), &response, now);
            assert_eq!(cache.len(), 0, "response must not be cached: {response:?}");
        }
    }

    #[test]
    fn zero_ttl_is_not_cached_unless_min_ttl_raises_it() {
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        let now = Instant::now();
        let response = response_message(0x1111, "example.test.", 0, ResponseCode::NoError, false);

        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        cache.insert(key.clone(), &response, now);
        assert_eq!(cache.len(), 0, "TTL 0 answers must not be cached");

        let mut cache = ResponseCache::new(DnsCacheConfig {
            min_ttl: Duration::from_secs(5),
            ..DnsCacheConfig::default()
        });
        cache.insert(key, &response, now);
        assert_eq!(cache.len(), 1, "min_ttl may floor a TTL 0 answer");
    }

    #[test]
    fn max_ttl_caps_entry_lifetime() {
        let mut cache = ResponseCache::new(DnsCacheConfig {
            max_ttl: Duration::from_secs(10),
            ..DnsCacheConfig::default()
        });
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        let now = Instant::now();
        cache.insert(
            key.clone(),
            &response_message(0x1111, "example.test.", 3600, ResponseCode::NoError, false),
            now,
        );
        assert!(
            cache
                .lookup(
                    &key,
                    &query,
                    now + Duration::from_secs(9),
                    MAX_CACHED_RESPONSE_BYTES
                )
                .is_some(),
            "entry must live until max_ttl"
        );
        assert!(
            cache
                .lookup(
                    &key,
                    &query,
                    now + Duration::from_secs(10),
                    MAX_CACHED_RESPONSE_BYTES
                )
                .is_none(),
            "entry must not outlive max_ttl"
        );
    }

    #[test]
    fn key_separates_shaping_flags_and_bypasses_unreplayable_queries() {
        let base = query_message(1, "example.test.");
        let base_key = ResponseCache::key_for(&base, 0).expect("single-question key");

        let mut rd = base.clone();
        rd.metadata.recursion_desired = true;
        assert_ne!(
            ResponseCache::key_for(&rd, 0),
            Some(base_key.clone()),
            "RD shapes the upstream answer and must separate keys"
        );

        let mut cd = base.clone();
        cd.metadata.checking_disabled = true;
        assert_ne!(
            ResponseCache::key_for(&cd, 0),
            Some(base_key.clone()),
            "CD must separate keys"
        );

        let mut status = base.clone();
        status.metadata.op_code = OpCode::Status;
        assert_ne!(
            ResponseCache::key_for(&status, 0),
            Some(base_key.clone()),
            "opcode must separate keys"
        );

        let mut no_edns_do = base.clone();
        no_edns_do.set_edns(Edns::new());
        let no_edns_key = ResponseCache::key_for(&no_edns_do, 0).expect("EDNS key");
        assert_ne!(no_edns_key, base_key, "EDNS presence must separate keys");

        let mut do_edns = base.clone();
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        do_edns.set_edns(edns);
        assert_ne!(
            ResponseCache::key_for(&do_edns, 0),
            Some(no_edns_key),
            "the DO bit must separate keys"
        );

        let mut multi = base.clone();
        multi.add_query(base.queries[0].clone());
        assert_eq!(
            ResponseCache::key_for(&multi, 0),
            None,
            "multi-question queries must bypass the cache"
        );

        let empty = Message::new(9, MessageType::Query, OpCode::Query);
        assert_eq!(
            ResponseCache::key_for(&empty, 0),
            None,
            "zero-question queries must bypass the cache"
        );

        let mut with_option = base.clone();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(65001, vec![1]));
        with_option.set_edns(edns);
        assert_eq!(
            ResponseCache::key_for(&with_option, 0),
            None,
            "EDNS options (ECS, cookies) cannot be replayed from cache"
        );
    }

    #[test]
    fn hit_restores_the_query_question_case() {
        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        let now = Instant::now();
        cache.insert(
            key.clone(),
            &response_message(0x1111, "example.test.", 300, ResponseCode::NoError, false),
            now,
        );

        // `from_ascii` preserves case (the `from_str` IDNA path
        // lowercases), matching what the wire decoder hands us.
        let mut upper = query_message(0x2222, "example.test.");
        upper.queries[0]
            .set_name(Name::from_ascii("ExAmPle.TeSt.").expect("mixed-case name parses"));
        let hit = cache
            .lookup(&key, &upper, now, MAX_CACHED_RESPONSE_BYTES)
            .expect("case-insensitive hit");
        let parsed = parse(&hit);
        assert_eq!(
            parsed.queries[0].name().to_string(),
            "ExAmPle.TeSt.",
            "the echoed question must carry this query's 0x20 case"
        );
    }

    #[test]
    fn oversize_hit_is_a_miss_but_the_entry_survives() {
        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        let query = query_message(0x1111, "example.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        let now = Instant::now();
        cache.insert(
            key.clone(),
            &response_message(0x1111, "example.test.", 300, ResponseCode::NoError, false),
            now,
        );
        assert!(
            cache.lookup(&key, &query, now, 10).is_none(),
            "a response over the client's limit must not be served"
        );
        assert_eq!(cache.len(), 1, "an oversize miss must keep the entry");
        assert!(
            cache
                .lookup(&key, &query, now, MAX_CACHED_RESPONSE_BYTES)
                .is_some(),
            "a client that can carry the response still hits"
        );
    }

    #[test]
    fn soa_minimum_caps_negative_cache_lifetime() {
        let mut cache = ResponseCache::new(DnsCacheConfig::default());
        let query = query_message(0x1111, "missing.test.");
        let key = ResponseCache::key_for(&query, 0).expect("single-question key");
        let mut response =
            response_message(0x1111, "missing.test.", 0, ResponseCode::NXDomain, false);
        response.add_authority(Record::from_rdata(
            Name::from_str("test.").expect("zone parses"),
            3600,
            RData::SOA(SOA::new(
                Name::from_str("ns1.test.").expect("mname parses"),
                Name::from_str("hostmaster.test.").expect("rname parses"),
                1,
                7200,
                3600,
                1_209_600,
                300,
            )),
        ));
        let now = Instant::now();
        cache.insert(key.clone(), &response, now);
        assert!(
            cache
                .lookup(
                    &key,
                    &query,
                    now + Duration::from_secs(299),
                    MAX_CACHED_RESPONSE_BYTES
                )
                .is_some(),
            "negative entry lives until the SOA minimum"
        );
        assert!(
            cache
                .lookup(
                    &key,
                    &query,
                    now + Duration::from_secs(300),
                    MAX_CACHED_RESPONSE_BYTES
                )
                .is_none(),
            "negative entry must not outlive the SOA minimum (RFC 2308)"
        );
    }

    #[test]
    fn reinserting_a_key_refreshes_its_eviction_position() {
        let mut cache = ResponseCache::new(DnsCacheConfig {
            max_entries: 2,
            ..DnsCacheConfig::default()
        });
        let now = Instant::now();
        let insert = |cache: &mut ResponseCache, name: &str| {
            let query = query_message(1, name);
            let key = ResponseCache::key_for(&query, 0).expect("single-question key");
            cache.insert(
                key,
                &response_message(1, name, 300, ResponseCode::NoError, false),
                now,
            );
        };
        insert(&mut cache, "a.test.");
        insert(&mut cache, "b.test.");
        insert(&mut cache, "a.test.");
        insert(&mut cache, "c.test.");
        assert_eq!(cache.len(), 2);
        for (name, expect_hit) in [("a.test.", true), ("b.test.", false)] {
            let query = query_message(9, name);
            let key = ResponseCache::key_for(&query, 0).expect("single-question key");
            assert_eq!(
                cache
                    .lookup(&key, &query, now, MAX_CACHED_RESPONSE_BYTES)
                    .is_some(),
                expect_hit,
                "re-inserted entry must survive; the stale one evicts: {name}"
            );
        }
    }
}
