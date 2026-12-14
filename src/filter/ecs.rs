use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use hickory_proto26::op::{Edns, Message};
use hickory_proto26::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use tower::Layer;

use crate::backend::{Backend, DynBackend};

#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct EcsFilterLayer {
    ipv4_prefix: Option<u8>,
    ipv6_prefix: Option<u8>,
}

impl EcsFilterLayer {
    pub fn new(ipv4_prefix: Option<u8>, ipv6_prefix: Option<u8>) -> Self {
        EcsFilterLayer {
            ipv4_prefix,
            ipv6_prefix,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct EcsFilter<B> {
    ipv4_prefix: Option<u8>,
    ipv6_prefix: Option<u8>,
    backend: B,
}

impl<B> Layer<B> for EcsFilterLayer {
    type Service = EcsFilter<B>;

    fn layer(&self, inner: B) -> Self::Service {
        EcsFilter {
            ipv4_prefix: self.ipv4_prefix,
            ipv6_prefix: self.ipv6_prefix,
            backend: inner,
        }
    }
}

impl Backend for EcsFilter<Rc<dyn DynBackend>> {
    async fn send_request(&self, mut message: Message, src: SocketAddr) -> anyhow::Result<Message> {
        let extensions = message.extensions_mut();
        let opt = extensions.get_or_insert_with(Edns::new).options_mut();
        if opt.get(EdnsCode::Subnet).is_none() {
            let src_ip = src.ip().to_canonical();
            let prefix = match src_ip {
                IpAddr::V4(_) => self.ipv4_prefix,
                IpAddr::V6(_) => self.ipv6_prefix,
            };

            if let Some(prefix) = prefix {
                opt.insert(EdnsOption::Subnet(ClientSubnet::new(src_ip, prefix, 0)));
            }
        }

        self.backend.dyn_send_request(message, src).await
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::super::tests::{client_subnet, create_query_message, echo_backend};
    use super::*;

    fn filter(ipv4_prefix: Option<u8>, ipv6_prefix: Option<u8>) -> EcsFilter<Rc<dyn DynBackend>> {
        EcsFilter {
            ipv4_prefix,
            ipv6_prefix,
            backend: echo_backend(),
        }
    }

    #[compio::test]
    async fn ipv4_mapped_source_uses_ipv4_prefix() {
        let src_ip = Ipv4Addr::new(113, 108, 1, 1);
        let src = SocketAddr::new(IpAddr::V6(src_ip.to_ipv6_mapped()), 1234);

        let response = filter(Some(16), Some(64))
            .send_request(create_query_message(), src)
            .await
            .unwrap();

        let subnet = client_subnet(&response);
        assert_eq!(subnet.addr(), IpAddr::V4(src_ip));
        assert_eq!(subnet.source_prefix(), 16);
    }

    #[compio::test]
    async fn ipv6_source_uses_ipv6_prefix() {
        let src_ip = Ipv6Addr::new(0x240e, 0x3b0, 0x1000, 0, 0, 0, 0, 1);
        let src = SocketAddr::new(IpAddr::V6(src_ip), 1234);

        let response = filter(Some(16), Some(64))
            .send_request(create_query_message(), src)
            .await
            .unwrap();

        let subnet = client_subnet(&response);
        assert_eq!(subnet.addr(), IpAddr::V6(src_ip));
        assert_eq!(subnet.source_prefix(), 64);
    }
}
