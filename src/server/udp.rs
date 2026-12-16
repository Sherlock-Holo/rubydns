use std::net::SocketAddr;
use std::rc::Rc;

use compio::net::UdpSocket;
use compio::runtime;
use hickory_proto26::op::{Message, ResponseCode};
use tracing::{debug, error, instrument};

use crate::backend::DynBackend;
use crate::log::MessageSummary;

pub struct UdpServer {
    udp_socket: UdpSocket,
    backend: Rc<dyn DynBackend>,
}

impl UdpServer {
    pub fn new(udp_socket: UdpSocket, backend: Rc<dyn DynBackend>) -> anyhow::Result<Self> {
        Ok(Self {
            udp_socket,
            backend,
        })
    }

    pub async fn run(self) {
        loop {
            let res = self.udp_socket.recv_from_managed(8192).await;
            let (buf, src) = match res {
                Err(err) => {
                    error!(%err, "recv udp socket failed");

                    continue;
                }

                Ok(Some((buf, src))) => {
                    if buf.is_empty() {
                        error!(%src, "recv empty udp socket");

                        continue;
                    }

                    (buf, src)
                }

                Ok(None) => continue,
            };

            let message = match Message::from_vec(&buf) {
                Err(err) => {
                    error!(%err, %src, "parse udp message failed");

                    continue;
                }

                Ok(message) => message,
            };

            debug!(
                %src,
                message = %MessageSummary::new(&message),
                "parse udp message done"
            );

            runtime::spawn(Self::handle_message(
                self.backend.clone(),
                src,
                message,
                self.udp_socket.clone(),
            ))
            .detach();
        }
    }

    #[instrument(skip(backend, udp_socket, message))]
    async fn handle_message(
        backend: Rc<dyn DynBackend>,
        src: SocketAddr,
        message: Message,
        udp_socket: UdpSocket,
    ) {
        let id = message.id();
        let op_code = message.op_code();
        let response = match backend.dyn_send_request(message, src).await {
            Err(err) => {
                error!(%err, "backend handle message failed");
                Message::error_msg(id, op_code, ResponseCode::ServFail)
            }
            Ok(response) => {
                debug!(
                    response = %MessageSummary::new(&response),
                    "backend handle message done"
                );
                response
            }
        };

        let data = match response.to_vec() {
            Ok(d) => d,
            Err(err) => {
                error!(%err, "serialize dns response failed");
                return;
            }
        };

        if let Err(err) = udp_socket.send_to(data, src).await.0 {
            error!(%err, "send dns response failed");
        } else {
            debug!("send dns response done");
        }
    }
}
