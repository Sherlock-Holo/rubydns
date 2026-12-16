use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::Arc;

use hickory_proto26::op::Message;
use tracing::{info, instrument};

use crate::backend::{Backend, DynBackend};
use crate::cache::Cache;
use crate::log::MessageSummary;
use crate::route::Route;
use crate::utils::retry;

pub struct ProxyBackend {
    cache: Option<Arc<Cache>>,
    default_backend: Rc<dyn DynBackend>,
    route: Route,
    attempts: NonZeroUsize,
}

impl ProxyBackend {
    pub fn new(
        cache: Option<Arc<Cache>>,
        default_backend: Rc<dyn DynBackend>,
        route: Route,
        attempts: NonZeroUsize,
    ) -> Self {
        Self {
            cache,
            default_backend,
            route,
            attempts,
        }
    }
}

impl Backend for ProxyBackend {
    #[instrument(skip(self, message, src), fields(request = %MessageSummary::new(&message)))]
    async fn send_request(&self, message: Message, src: SocketAddr) -> anyhow::Result<Message> {
        let query = message
            .queries()
            .first()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no query found"))?;

        if let Some(cache) = &self.cache
            && let Some(mut resp) = cache.get_cache_response(query.clone(), src.ip())
        {
            resp.set_id(message.id());

            info!(
                cache = true,
                response = %MessageSummary::new(&resp),
                "dns query handled"
            );

            return Ok(resp);
        }

        let backend = self
            .route
            .get_backend(query.name())
            .unwrap_or_else(|| self.default_backend.as_ref());

        let response = retry(self.attempts, || {
            backend.dyn_send_request(message.clone(), src)
        })
        .await?;

        if let Some(cache) = &self.cache {
            cache.put_cache_response(query, src.ip(), response.clone());
        }

        info!(
            cache = false,
            response = %MessageSummary::new(&response),
            "dns query handled"
        );

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Mutex;

    use hickory_proto26::op::{MessageType, OpCode, Query};
    use hickory_proto26::rr::{Name, RecordType};
    use tracing::level_filters::LevelFilter;
    use tracing::{Subscriber, subscriber};
    use tracing_subscriber::Registry;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::backend::StaticFileBackend;
    use crate::config::{StaticFileBackendConfig, StaticRecord};
    use crate::log::PrettyOrCompact;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    struct BufGuard(Arc<Mutex<Vec<u8>>>);

    impl Write for BufGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);

            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufGuard;

        fn make_writer(&'a self) -> Self::Writer {
            BufGuard(self.0.clone())
        }
    }

    impl SharedBuf {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn clear(&self) {
            self.0.lock().unwrap().clear();
        }
    }

    fn build_compact_subscriber(
        level: LevelFilter,
        buf: SharedBuf,
    ) -> impl Subscriber + Send + Sync {
        let fmt_layer = PrettyOrCompact::fmt_layer(false, buf);

        Registry::default().with(level).with(fmt_layer)
    }

    fn sample_query() -> Message {
        let mut msg = Message::new(39970, MessageType::Query, OpCode::Query);

        msg.set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_utf8("stun.sipgate.net.").unwrap(),
            RecordType::A,
        ));

        msg
    }

    #[compio::test]
    async fn proxy_logs_single_line_summary_in_info_and_debug() {
        let static_backend = StaticFileBackend::new(StaticFileBackendConfig {
            records: vec![StaticRecord {
                domain: "stun.sipgate.net".to_string(),
                ips: vec!["217.10.68.152".to_string()],
            }],
        })
        .unwrap();

        let cache = Arc::new(Cache::new(NonZeroUsize::new(8).unwrap(), 24, 56));

        let proxy = ProxyBackend::new(
            Some(cache),
            Rc::new(static_backend),
            Route::default(),
            NonZeroUsize::new(1).unwrap(),
        );

        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47850);

        // INFO level: cache miss + cache hit each produce 1 single-line summary event.
        let info_buf = SharedBuf::default();
        let info_sub = build_compact_subscriber(LevelFilter::INFO, info_buf.clone());

        {
            let _guard = subscriber::set_default(info_sub);

            proxy.send_request(sample_query(), src).await.unwrap();
            let miss_out = info_buf.contents();

            assert_eq!(miss_out.lines().count(), 1);
            assert!(miss_out.contains("cache=false"));
            assert!(miss_out.contains("stun.sipgate.net. IN A"));
            assert!(miss_out.contains("1/0/0"));
            assert!(!miss_out.contains("; header"));

            info_buf.clear();

            proxy.send_request(sample_query(), src).await.unwrap();
            let hit_out = info_buf.contents();

            assert_eq!(hit_out.lines().count(), 1);
            assert!(hit_out.contains("cache=true"));
            assert!(hit_out.contains("stun.sipgate.net. IN A"));
            assert!(!hit_out.contains("; header"));
        }

        // DEBUG level: no full DNS packet dump either.
        let debug_buf = SharedBuf::default();
        let debug_sub = build_compact_subscriber(LevelFilter::DEBUG, debug_buf.clone());

        {
            let _guard = subscriber::set_default(debug_sub);

            let mut query = sample_query();
            query.set_id(39971);
            query
                .queries_mut()
                .first_mut()
                .unwrap()
                .set_query_type(RecordType::AAAA);

            proxy.send_request(query, src).await.unwrap();
            let debug_out = debug_buf.contents();

            assert!(debug_out.lines().count() >= 1);
            for line in debug_out.lines() {
                assert!(!line.contains("; header"));
                assert!(!line.contains(";; "));
            }
            assert!(debug_out.contains("dns query handled"));
        }
    }
}
