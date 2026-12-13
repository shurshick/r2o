use super::MAX_H2_PACKET;
use super::{ServerName, capsule, check_response};
#[cfg(test)]
use crate::MTU;
use bytes::{Buf as _, Bytes};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpSocket;
use tokio::task::JoinHandle;

pub(super) struct Session {
    driver: Driver,
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    current: Bytes,
    decoder: capsule::Decoder<MAX_H2_PACKET>,
}

impl Session {
    pub async fn connect(
        endpoint: SocketAddr,
        tls: Arc<rustls::ClientConfig>,
        name: ServerName,
    ) -> io::Result<Self> {
        let socket = if endpoint.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            super::set_outer_mark(socket.as_raw_fd(), endpoint)?;
        }
        let socket = socket.connect(endpoint).await?;
        socket.set_nodelay(true)?;
        let name =
            rustls::pki_types::ServerName::try_from(name.as_str()).map_err(io::Error::other)?;
        let tls = tokio_rustls::TlsConnector::from(tls)
            .connect(name, socket)
            .await?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "сервер MASQUE не согласовал HTTP/2",
            ));
        }
        let (sender, connection) = h2::client::Builder::new()
            .max_header_list_size(8192)
            .max_concurrent_streams(1)
            .initial_window_size(128 * 1024)
            .initial_connection_window_size(128 * 1024)
            .handshake(tls)
            .await
            .map_err(io::Error::other)?;
        let driver = Driver(tokio::spawn(connection));
        let result: io::Result<_> = async {
            let mut sender = sender.ready().await.map_err(io::Error::other)?;
            let request = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("https://cloudflareaccess.com")
                .header("cf-connect-proto", "cf-connect-ip")
                .header("pq-enabled", "false")
                .body(())
                .map_err(io::Error::other)?;
            let (response, send) = sender
                .send_request(request, false)
                .map_err(io::Error::other)?;
            let response = response.await.map_err(io::Error::other)?;
            check_response(response.status().as_u16())?;
            let recv = response.into_body();
            if recv.is_end_stream() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "пустой CONNECT-стрим MASQUE",
                ));
            }
            Ok((send, recv))
        }
        .await;
        match result {
            Ok((send, recv)) => Ok(Self {
                driver,
                send,
                recv,
                current: Bytes::new(),
                decoder: capsule::Decoder::new(),
            }),
            Err(error) => {
                drop(driver);
                Err(error)
            }
        }
    }

    pub async fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        self.check()?;
        let mut data = capsule::encode_packet(packet);
        while data.has_remaining() {
            self.send.reserve_capacity(data.len());
            let mut capacity = self.send.capacity();
            if capacity == 0 {
                capacity = poll_fn(|context| self.send.poll_capacity(context))
                    .await
                    .transpose()
                    .map_err(io::Error::other)?
                    .ok_or(io::ErrorKind::BrokenPipe)?;
            }
            if capacity == 0 {
                continue;
            }
            let chunk = data.split_to(data.len().min(capacity));
            self.send
                .send_data(chunk, false)
                .map_err(io::Error::other)?;
        }
        tokio::task::yield_now().await;
        Ok(())
    }

    pub async fn receive(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let before = self.current.len();
            let packet = self.decoder.feed(&mut self.current, out)?;
            let consumed = before - self.current.len();
            if consumed != 0 {
                self.recv
                    .flow_control()
                    .release_capacity(consumed)
                    .map_err(io::Error::other)?;
            }
            if let Some(size) = packet {
                return Ok(size);
            }
            self.current = self
                .recv
                .data()
                .await
                .transpose()
                .map_err(io::Error::other)?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
        }
    }

    pub fn check(&self) -> io::Result<()> {
        if self.driver.0.is_finished() || self.recv.is_end_stream() && self.current.is_empty() {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}

struct Driver(JoinHandle<Result<(), h2::Error>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::{Account, Protocol, Tunnel};
    use std::time::{Duration, Instant};

    fn serve(
        cert: rcgen::Certificate,
        require_alternate_name: bool,
        stalled: Option<std::sync::mpsc::Sender<()>>,
    ) -> (SocketAddr, std::thread::JoinHandle<io::Result<()>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let target = listener.local_addr().unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.serialize_der().unwrap().into()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der())
                    .into(),
            )
            .unwrap();
        tls.alpn_protocols.push(b"h2".to_vec());
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                tokio::time::timeout(Duration::from_secs(4), async move {
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    let (socket, _) = listener.accept().await?;
                    let mut tls = acceptor.accept(socket).await?;
                    assert_eq!(
                        tls.get_ref().1.server_name(),
                        Some(ServerName::Consumer.as_str())
                    );
                    if require_alternate_name {
                        drop(tls);
                        let (socket, _) = listener.accept().await?;
                        tls = acceptor.accept(socket).await?;
                        assert_eq!(
                            tls.get_ref().1.server_name(),
                            Some(ServerName::Cloudflare.as_str())
                        );
                    }
                    let mut builder = h2::server::Builder::new();
                    if stalled.is_some() {
                        builder.initial_window_size(1);
                    }
                    let mut connection = builder
                        .handshake::<_, Bytes>(tls)
                        .await
                        .map_err(io::Error::other)?;
                    let (request, mut respond) = connection
                        .accept()
                        .await
                        .ok_or(io::ErrorKind::UnexpectedEof)?
                        .map_err(io::Error::other)?;
                    assert_eq!(request.method(), http::Method::CONNECT);
                    assert_eq!(
                        request.uri().authority().unwrap().as_str(),
                        "cloudflareaccess.com"
                    );
                    assert_eq!(request.headers()["cf-connect-proto"], "cf-connect-ip");
                    let mut send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    let mut receive = request.into_body();
                    // accept продолжает обслуживать этот же HTTP/2-сеанс до его закрытия.
                    let driver = tokio::spawn(async move {
                        let _ = connection.accept().await;
                    });
                    let bytes = receive.data().await.unwrap().unwrap();
                    if let Some(started) = stalled {
                        assert_eq!(bytes.len(), 1);
                        started.send(()).unwrap();
                        // Не возвращаем окно. Закрыть соединение должен клиент.
                        let _ = receive.data().await;
                        driver.abort();
                        return Ok(());
                    }
                    let mut capsule = bytes.clone();
                    let mut packet = [0; MAX_H2_PACKET];
                    let mut decoder = capsule::Decoder::<MAX_H2_PACKET>::new();
                    let count = decoder.feed(&mut capsule, &mut packet).unwrap().unwrap();
                    assert_eq!(packet[19], 13);
                    packet[19] = 17;
                    let reply = capsule::encode_packet(&packet[..count]);
                    send.send_data(reply.slice(..7), false).unwrap();
                    send.send_data(reply.slice(7..), false).unwrap();
                    // Вторая запись подтверждает, что сервер успел передать обе части.
                    let _ = receive.data().await;
                    driver.abort();
                    Ok(())
                })
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?
            })
        });
        (target, thread)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stop_is_bounded_with_exhausted_h2_window() {
        let cert = rcgen::generate_simple_self_signed(vec!["fixture.local".into()]).unwrap();
        let account = Account::fixture(cert.get_key_pair().public_key_der());
        let (started, waiting) = std::sync::mpsc::channel();
        let (target, server) = serve(cert, false, Some(started));
        let mut tunnel = Tunnel::open(&account, target, Protocol::H2, None).unwrap();
        tunnel
            .handshake(Instant::now() + Duration::from_secs(3))
            .unwrap();
        tunnel.enable_readiness().unwrap();
        let mut packet = [0u8; MAX_H2_PACKET];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(MAX_H2_PACKET as u16).to_be_bytes());
        tunnel.write(&packet).unwrap();
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        let since = Instant::now();
        drop(tunnel);
        let elapsed = since.elapsed();
        eprintln!("MASQUE H2 stop {elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "stop took {elapsed:?}");
        server.join().unwrap().unwrap();
    }

    #[test]
    fn native_h2_connect_ip_roundtrip_and_pinning() {
        let cert = rcgen::generate_simple_self_signed(vec!["fixture.local".into()]).unwrap();
        let account = Account::fixture(cert.get_key_pair().public_key_der());
        let (target, server) = serve(cert, true, None);
        let mut tunnel = Tunnel::open(&account, target, Protocol::H2, None).unwrap();
        tunnel
            .handshake(Instant::now() + Duration::from_secs(3))
            .unwrap();
        assert_eq!(tunnel.server_name(), ServerName::Cloudflare);
        #[cfg(target_os = "linux")]
        {
            tunnel.enable_readiness().unwrap();
            assert!(tunnel.raw_fd().is_some());
        }
        assert_eq!(
            tunnel
                .receive(&mut [0; MTU], Instant::now() + Duration::from_millis(30))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut,
        );
        let mut packet = [0; MAX_H2_PACKET];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(MAX_H2_PACKET as u16).to_be_bytes());
        packet[19] = 13;
        tunnel.write(&packet).unwrap();
        let mut reply = [0; MAX_H2_PACKET];
        let count = tunnel
            .receive(&mut reply, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(count, packet.len());
        assert_eq!(reply[19], 17);
        tunnel.write(&packet).unwrap();
        drop(tunnel);
        server.join().unwrap().unwrap();

        let wrong_cert = rcgen::generate_simple_self_signed(vec!["fixture.local".into()]).unwrap();
        let (target, server) = serve(wrong_cert, false, None);
        let result = Tunnel::open(&account, target, Protocol::H2, None)
            .unwrap()
            .handshake(Instant::now() + Duration::from_secs(3));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(server.join().unwrap().is_err());
    }
}
