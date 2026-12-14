pub mod ecs;
pub mod static_ecs;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::rc::Rc;

    use hickory_proto26::op::{Message, Query};
    use hickory_proto26::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
    use hickory_proto26::rr::{Name, RecordType};

    use crate::backend::{Backend, DynBackend};

    #[derive(Debug)]
    struct EchoBackend;

    impl Backend for EchoBackend {
        async fn send_request(&self, message: Message, _: SocketAddr) -> anyhow::Result<Message> {
            Ok(message)
        }
    }

    pub fn echo_backend() -> Rc<dyn DynBackend> {
        Rc::new(EchoBackend)
    }

    pub fn create_query_message() -> Message {
        let mut message = Message::query();
        message.add_query(Query::query(
            Name::from_utf8("example.com").unwrap(),
            RecordType::A,
        ));
        message.set_recursion_desired(true);
        message
    }

    pub fn client_subnet(message: &Message) -> ClientSubnet {
        let opt = message
            .extensions()
            .as_ref()
            .expect("edns should exist")
            .options();

        match opt.get(EdnsCode::Subnet).expect("subnet should exist") {
            EdnsOption::Subnet(subnet) => *subnet,
            _ => unreachable!("expected subnet option"),
        }
    }
}
