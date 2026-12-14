use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::Instant;

use cidr::IpInet;
use hickory_proto26::op::{Message, Query, ResponseCode};
use hickory_proto26::rr::{RData, Record};
use quick_cache::sync::Cache as S3FifoCache;

/// Upper bound for cached TTLs.  Without this a single broken upstream record
/// with a TTL of several years would pin a response (and the client-side view
/// of the zone) for far longer than is useful.
const MAX_CACHE_TTL: u32 = 86_400;

#[derive(Debug)]
pub struct Cache {
    inner: S3FifoCache<RequestKey, CacheResponse>,
    ipv4_prefix: u8,
    ipv6_prefix: u8,
}

impl Cache {
    pub fn new(capacity: NonZeroUsize, ipv4_prefix: u8, ipv6_prefix: u8) -> Self {
        Self {
            inner: S3FifoCache::new(capacity.get()),
            ipv4_prefix,
            ipv6_prefix,
        }
    }

    pub fn get_cache_response(&self, query: Query, src_ip: IpAddr) -> Option<Message> {
        let src_ip = src_ip.to_canonical();
        let prefix = match src_ip {
            IpAddr::V4(_) => self.ipv4_prefix,
            IpAddr::V6(_) => self.ipv6_prefix,
        };
        let ip_inet = IpInet::new(src_ip, prefix).ok()?.first();
        self.get_response(query, ip_inet)
    }

    pub fn put_cache_response(&self, query: Query, src_ip: IpAddr, response: Message) {
        let src_ip = src_ip.to_canonical();
        let prefix = match src_ip {
            IpAddr::V4(_) => self.ipv4_prefix,
            IpAddr::V6(_) => self.ipv6_prefix,
        };
        let Some(ip_inet) = IpInet::new(src_ip, prefix).ok().map(|i| i.first()) else {
            return;
        };
        self.add_response(query, ip_inet, response);
    }

    fn get_response(&self, query: Query, src_ip: IpInet) -> Option<Message> {
        let key = RequestKey { query, src_ip };
        let mut cache_resp = self.inner.get(&key)?;
        let elapsed = cache_resp.cache_time.elapsed().as_secs() as u32;
        let ttl = cache_resp.ttl;

        if elapsed >= ttl {
            self.inner.remove(&key);
            None
        } else {
            let remaining = ttl - elapsed;

            // Age every section, not just the answer section.  Negative
            // responses only carry an SOA in the authority section and would
            // otherwise be served with a stale TTL.
            clamp_ttl(cache_resp.response.answers_mut(), remaining);
            clamp_ttl(cache_resp.response.authorities_mut(), remaining);
            clamp_ttl(cache_resp.response.additionals_mut(), remaining);

            Some(cache_resp.response.clone())
        }
    }

    fn add_response(&self, query: Query, src_ip: IpInet, response: Message) {
        let Some(ttl) = cache_ttl(&response) else {
            return;
        };

        let key = RequestKey { query, src_ip };
        self.inner.insert(
            key,
            CacheResponse {
                response,
                ttl,
                cache_time: Instant::now(),
            },
        );
    }
}

fn clamp_ttl(records: &mut [Record], ttl: u32) {
    for record in records {
        record.set_ttl(record.ttl().min(ttl));
    }
}

/// Compute the TTL for a response, including RFC 2308 negative caching.
///
/// Returns `None` for responses that must not be cached (SERVFAIL, REFUSED,
/// truncated responses, and empty responses without an SOA).
fn cache_ttl(response: &Message) -> Option<u32> {
    if response.truncated() {
        return None;
    }

    let answer_ttl = response
        .answers()
        .iter()
        .map(Record::ttl)
        .min()
        .filter(|ttl| *ttl > 0);

    let ttl = match response.response_code() {
        // NODATA may contain a CNAME chain, so both the answer TTL and the
        // RFC 2308 negative TTL must be respected when an SOA is present.
        ResponseCode::NoError => match (answer_ttl, negative_ttl(response)) {
            (Some(answer), Some(negative)) => Some(answer.min(negative)),
            (Some(answer), None) => Some(answer),
            (None, Some(negative)) => Some(negative),
            (None, None) => None,
        },
        // NXDOMAIN is only cacheable when the authority section has an SOA
        // that defines how long the negative result may live.
        ResponseCode::NXDomain => {
            let negative = negative_ttl(response)?;
            Some(answer_ttl.map_or(negative, |answer| answer.min(negative)))
        }
        _ => None,
    }?;

    Some(ttl.min(MAX_CACHE_TTL))
}

/// RFC 2308 negative TTL: `min(SOA TTL, SOA MINIMUM)`.
fn negative_ttl(response: &Message) -> Option<u32> {
    response.authorities().iter().find_map(|record| {
        let RData::SOA(soa) = record.data() else {
            return None;
        };
        let ttl = record.ttl().min(soa.minimum());

        (ttl > 0).then_some(ttl)
    })
}

#[derive(Debug, Eq, PartialEq, Hash, Clone)]
struct RequestKey {
    query: Query,
    src_ip: IpInet,
}

#[derive(Debug, Clone)]
struct CacheResponse {
    response: Message,
    ttl: u32,
    cache_time: Instant,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto26::op::{MessageType, OpCode};
    use hickory_proto26::rr::rdata::SOA;
    use hickory_proto26::rr::{Name, RecordType};

    use super::*;

    fn query() -> Query {
        Query::query(Name::from_utf8("example.com.").unwrap(), RecordType::A)
    }

    fn cache() -> Cache {
        Cache::new(NonZeroUsize::new(8).unwrap(), 24, 56)
    }

    fn src() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn response(code: ResponseCode) -> Message {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.set_response_code(code);
        message.add_query(query());

        message
    }

    fn positive_response(ttl: u32) -> Message {
        let mut message = response(ResponseCode::NoError);
        message.add_answer(Record::from_rdata(
            query().name().clone(),
            ttl,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));

        message
    }

    fn negative_response(code: ResponseCode, soa_ttl: u32, minimum: u32) -> Message {
        let mut message = response(code);
        message.add_authority(Record::from_rdata(
            Name::from_utf8("example.com.").unwrap(),
            soa_ttl,
            RData::SOA(SOA::new(
                Name::from_utf8("ns.example.com.").unwrap(),
                Name::from_utf8("hostmaster.example.com.").unwrap(),
                1,
                3600,
                600,
                86_400,
                minimum,
            )),
        ));

        message
    }

    #[test]
    fn positive_response_is_cached() {
        let cache = cache();
        cache.put_cache_response(query(), src(), positive_response(300));

        let response = cache.get_cache_response(query(), src()).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.answers().len(), 1);
        assert!(response.answers()[0].ttl() <= 300);
    }

    #[test]
    fn nxdomain_uses_soa_negative_ttl() {
        let cache = cache();
        cache.put_cache_response(
            query(),
            src(),
            negative_response(ResponseCode::NXDomain, 300, 60),
        );

        let response = cache.get_cache_response(query(), src()).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        assert!(response.authorities()[0].ttl() <= 60);
        assert!(response.authorities()[0].ttl() > 0);
    }

    #[test]
    fn nodata_uses_soa_negative_ttl() {
        let cache = cache();
        cache.put_cache_response(
            query(),
            src(),
            negative_response(ResponseCode::NoError, 300, 60),
        );

        let response = cache.get_cache_response(query(), src()).unwrap();
        assert!(response.answers().is_empty());
        assert!(response.authorities()[0].ttl() <= 60);
    }

    #[test]
    fn empty_response_without_soa_is_not_cached() {
        let cache = cache();
        cache.put_cache_response(query(), src(), response(ResponseCode::NoError));

        assert!(cache.get_cache_response(query(), src()).is_none());
    }

    #[test]
    fn servfail_is_not_cached() {
        let cache = cache();
        cache.put_cache_response(query(), src(), response(ResponseCode::ServFail));

        assert!(cache.get_cache_response(query(), src()).is_none());
    }

    #[test]
    fn zero_ttl_is_not_cached() {
        let cache = cache();
        cache.put_cache_response(query(), src(), positive_response(0));

        assert!(cache.get_cache_response(query(), src()).is_none());
    }

    #[test]
    fn ipv4_mapped_source_uses_ipv4_cache_key() {
        let cache = cache();
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());

        cache.put_cache_response(query(), mapped, positive_response(300));
        assert!(cache.get_cache_response(query(), src()).is_some());

        cache.put_cache_response(query(), src(), positive_response(300));
        assert!(cache.get_cache_response(query(), mapped).is_some());
    }
}
