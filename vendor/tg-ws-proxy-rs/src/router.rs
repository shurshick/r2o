//! Embedding hooks for a router that owns its REDIRECT rules and DC map.

use std::fmt::Debug;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::crypto::{AesCtr256, ProtoTag};
use crate::ws_client::TgWsStream;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkerPort {
    Standard,
    Prefer5222,
    Require443,
    Require5222,
}

pub enum InterceptedRoute {
    Direct(Arc<dyn TcpObserver>),
    Tunnel {
        dc_idx: i16,
        proto: ProtoTag,
        worker_port: WorkerPort,
        secret: Option<Vec<u8>>,
    },
}

pub struct RouteRequest {
    pub peer: SocketAddr,
    pub destination: SocketAddr,
    pub dc: u32,
    pub media: bool,
    pub intercepted: bool,
    pub worker_port: WorkerPort,
}

pub enum RouterUpstream {
    Ws {
        stream: TgWsStream,
        packet_framing: bool,
        observer: Arc<dyn WsObserver>,
    },
    Media(Box<dyn MediaBridge>),
    Tcp {
        observer: Arc<dyn TcpObserver>,
    },
}

pub trait TcpObserver: Send + Sync {
    fn connected(&self);
    fn failed(&self, timed_out: bool);
    fn upload(&self, bytes: usize);
    fn download(&self, bytes: usize);
    fn socket_error(&self, _error: &std::io::Error) {}
    fn finished(&self, _reason: BridgeEnd) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeEnd {
    ClientClosed,
    ClientReadError,
    ClientWriteError,
    UpstreamClosed,
    /// End of the WebSocket stream without a Close frame.
    UpstreamEof,
    UpstreamReadError,
    UpstreamSendError,
    Stalled,
    TaskFailed,
}

pub trait WsObserver: Send + Sync {
    fn start(&self, proto: ProtoTag, reply_cipher: Option<AesCtr256>);
    fn upload(&self, bytes: usize);
    fn download(&self, payload: &[u8]);
    fn sent(&self, _bytes: usize) {}
    fn socket_error(&self, _error: &std::io::Error) {}
    fn close_code(&self, _code: u16) {}
    fn client_write_resumed(&self);
    fn finished(&self, reason: BridgeEnd);
    fn wait_for_stall(&self) -> BoxFuture<'_, ()>;
}

pub struct MediaClient {
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    pub writer: Box<dyn AsyncWrite + Unpin + Send>,
    pub decrypt: AesCtr256,
    pub encrypt: AesCtr256,
    pub proto: ProtoTag,
}

pub trait MediaBridge: Send {
    fn relay(self: Box<Self>, client: MediaClient) -> BoxFuture<'static, ()>;
}

pub trait RouterPolicy: Debug + Send + Sync {
    fn interception_ip(&self) -> Option<IpAddr>;
    fn original_destination(&self, stream: &TcpStream) -> Option<SocketAddr>;
    fn intercepted_route(
        &self,
        destination: SocketAddr,
        header: &mut [u8; 64],
    ) -> Option<InterceptedRoute>;
    fn dc_destination(&self, dc: u32, media: bool) -> Option<SocketAddr>;
    fn select_upstream(&self, request: RouteRequest) -> BoxFuture<'_, Option<RouterUpstream>>;
}
