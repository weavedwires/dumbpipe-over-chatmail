//! The transport object both sides of a tunnel use.
//!
//! `Plan` describes how many QUIC connections to keep and how many virtual
//! connections each may carry. `Streams` is the dialing side, `Server` is the
//! accepting side, and both hand out the same kind of stream ends. `Datagrams`
//! carries unreliable, unordered payloads addressed by peer.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{Context, Result};
use iroh::{
    endpoint::{
        ConnectOptions, Connection as QuicConnection, Incoming, RecvStream, SendStream,
        TransportConfig, VarInt,
    },
    Endpoint, NodeAddr,
};
use tokio::sync::Mutex;

const ADDRESS_V4: u8 = 4;
const ADDRESS_V6: u8 = 6;
const HEADER_LEN_V4: usize = 1 + 4 + 2;
const HEADER_LEN_V6: usize = 1 + 16 + 2;

/// Pings keep a pooled connection alive and make a dead one noticeable.
const POOL_KEEP_ALIVE: Duration = Duration::from_secs(1);
/// Shortest idle timeout a pool accepts: a few missed keep-alives.
const MIN_POOL_IDLE: Duration = Duration::from_secs(3);

/// How many real connections to keep and how many virtual ones each may carry.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub connections: usize,
    pub streams: usize,
    /// How long a pooled connection may hear nothing from the peer before it is
    /// dropped. `None` keeps the endpoint default.
    pub idle_timeout: Option<Duration>,
}

impl Plan {
    /// `None` when the pool is disabled and every forwarded connection dials its own.
    pub fn new(connections: usize, streams: usize, idle_timeout: Option<Duration>) -> Option<Self> {
        (connections > 0).then(|| Self {
            connections,
            streams: streams.max(1),
            idle_timeout: idle_timeout.map(|idle| idle.max(MIN_POOL_IDLE)),
        })
    }

    /// QUIC settings for pooled connections. A peer that restarted never sends
    /// CONNECTION_CLOSE, so the idle timeout is the only thing that ends the
    /// connection, and streams opened on it hang until then.
    fn transport_config(&self) -> Option<Arc<TransportConfig>> {
        let idle = self.idle_timeout?;
        let millis = VarInt::from_u64(idle.as_millis() as u64).ok()?;
        let mut config = TransportConfig::default();
        config.keep_alive_interval(Some(POOL_KEEP_ALIVE));
        config.max_idle_timeout(Some(millis.into()));
        Some(Arc::new(config))
    }
}

struct Member {
    connection: QuicConnection,
    active: AtomicUsize,
}

impl Member {
    fn new(connection: QuicConnection) -> Arc<Self> {
        Arc::new(Self {
            connection,
            active: AtomicUsize::new(0),
        })
    }

    fn load(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    fn has_room(&self, streams: usize) -> bool {
        self.load() < streams
    }

    async fn open(self: &Arc<Self>) -> Result<(SendStream, RecvStream, Lease)> {
        let (send, recv) = self.connection.open_bi().await?;
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok((send, recv, Lease(self.clone())))
    }
}

/// Keeps a virtual connection counted for as long as it lives.
pub struct Lease(Arc<Member>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The dialing side: a pool of warm QUIC connections carrying virtual ones.
pub struct Streams {
    endpoint: Endpoint,
    addr: NodeAddr,
    alpn: Vec<u8>,
    starting: usize,
    limit: usize,
    transport: Option<Arc<TransportConfig>>,
    members: Mutex<Vec<Arc<Member>>>,
    growing: Mutex<()>,
}

impl Streams {
    pub async fn warm(endpoint: &Endpoint, addr: NodeAddr, alpn: Vec<u8>, plan: Plan) -> Self {
        let pool = Self {
            endpoint: endpoint.clone(),
            addr,
            alpn,
            starting: plan.connections,
            limit: plan.streams,
            transport: plan.transport_config(),
            members: Mutex::new(Vec::with_capacity(plan.connections)),
            growing: Mutex::new(()),
        };
        for _ in 0..plan.connections {
            if let Err(cause) = pool.dial().await {
                tracing::warn!("error warming a multiplexed connection: {cause:#}");
                break;
            }
        }
        tracing::info!(
            "{} of {} multiplexed connections warm, {} streams each",
            pool.members.lock().await.len(),
            plan.connections,
            plan.streams
        );
        pool
    }

    pub async fn open(&self) -> Result<(SendStream, RecvStream, Lease)> {
        loop {
            if let Some(member) = self.choose().await {
                match member.open().await {
                    Ok(stream) => return Ok(stream),
                    Err(cause) => {
                        tracing::warn!("multiplexed connection failed, redialing: {cause:#}");
                        self.evict(&member).await;
                        continue;
                    }
                }
            }
            let growing = self.growing.lock().await;
            if self.choose().await.is_some() {
                continue;
            }
            let busy = self.members.lock().await.len();
            tracing::info!(
                "{} connections carry {} streams each (pool started at {}), spawning another",
                busy,
                self.limit,
                self.starting
            );
            let member = self.dial().await?;
            drop(growing);
            return member.open().await;
        }
    }

    async fn dial(&self) -> Result<Arc<Member>> {
        let mut options = ConnectOptions::new();
        if let Some(transport) = &self.transport {
            options = options.with_transport_config(transport.clone());
        }
        let connection = self
            .endpoint
            .connect_with_opts(self.addr.clone(), &self.alpn, options)
            .await?
            .await?;
        let member = Member::new(connection);
        self.members.lock().await.push(member.clone());
        Ok(member)
    }

    async fn choose(&self) -> Option<Arc<Member>> {
        self.members
            .lock()
            .await
            .iter()
            .filter(|member| member.has_room(self.limit))
            .min_by_key(|member| member.load())
            .cloned()
    }

    async fn evict(&self, dead: &Arc<Member>) {
        self.members
            .lock()
            .await
            .retain(|member| !Arc::ptr_eq(member, dead));
    }
}

/// The accepting side: every stream of every incoming connection, handled the same way.
pub struct Server;

impl Server {
    /// Runs until the endpoint closes, handing each virtual connection to `handle`.
    pub async fn serve<F, Fut>(endpoint: &Endpoint, handle: F) -> Result<()>
    where
        F: Fn(SendStream, RecvStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle = Arc::new(handle);
        loop {
            let Some(incoming) = endpoint.accept().await else {
                break;
            };
            let handle = handle.clone();
            tokio::spawn(async move {
                if let Err(cause) = Self::accept_connection(incoming, handle).await {
                    tracing::warn!("error handling connection: {cause:#}");
                }
            });
        }
        Ok(())
    }

    /// The single virtual connection of a one-shot tunnel (stdio, unix).
    pub async fn accept_one(endpoint: &Endpoint) -> Result<(SendStream, RecvStream)> {
        let incoming = endpoint
            .accept()
            .await
            .context("no incoming connection")?;
        let connection = incoming.await.context("error accepting connection")?;
        let stream = connection
            .accept_bi()
            .await
            .context("error accepting stream")?;
        Ok(stream)
    }

    async fn accept_connection<F, Fut>(accepting: Incoming, handle: Arc<F>) -> Result<()>
    where
        F: Fn(SendStream, RecvStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let connection = accepting.await.context("error accepting connection")?;
        let remote = connection.remote_node_id().context("no peer certificate")?;
        tracing::info!("got connection from {remote}");
        loop {
            let (send, recv) = match connection.accept_bi().await {
                Ok(stream) => stream,
                Err(cause) => {
                    tracing::debug!("connection from {remote} closed: {cause}");
                    break;
                }
            };
            tracing::info!("accepted bidi stream from {remote}");
            let handle = handle.clone();
            tokio::spawn(handle(send, recv));
        }
        Ok(())
    }
}

/// An unreliable payload addressed to one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    pub peer: SocketAddr,
    pub payload: Vec<u8>,
}

impl DatagramFrame {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        match self.peer.ip() {
            IpAddr::V4(ip) => {
                out.push(ADDRESS_V4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(ADDRESS_V6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&self.peer.port().to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    pub fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN_V6 + self.payload.len());
        self.encode(&mut out);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (peer, header) = match bytes.first()? {
            &ADDRESS_V4 => {
                let octets: [u8; 4] = bytes.get(1..5)?.try_into().ok()?;
                let port = u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?);
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port),
                    HEADER_LEN_V4,
                )
            }
            &ADDRESS_V6 => {
                let octets: [u8; 16] = bytes.get(1..17)?.try_into().ok()?;
                let port = u16::from_be_bytes(bytes.get(17..19)?.try_into().ok()?);
                (
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port),
                    HEADER_LEN_V6,
                )
            }
            _ => return None,
        };
        Some(Self {
            peer,
            payload: bytes.get(header..)?.to_vec(),
        })
    }

    /// Bytes a frame with an empty payload costs, so callers can size payloads.
    pub fn header_len(peer: &SocketAddr) -> usize {
        match peer {
            SocketAddr::V4(_) => HEADER_LEN_V4,
            SocketAddr::V6(_) => HEADER_LEN_V6,
        }
    }
}

/// The unreliable side: payloads addressed by peer, no streams and no per-peer
/// state on the wire. Everything a peer needs is in the frame header.
#[derive(Clone)]
pub struct Datagrams {
    connection: QuicConnection,
}

impl Datagrams {
    pub async fn dial(endpoint: &Endpoint, addr: NodeAddr, alpn: Vec<u8>) -> Result<Self> {
        let connection = endpoint.connect(addr, &alpn).await?;
        Self::require_support(&connection)?;
        Ok(Self { connection })
    }

    pub async fn accept(endpoint: &Endpoint) -> Result<Self> {
        let incoming = endpoint.accept().await.context("no incoming connection")?;
        let connection = incoming.await.context("error accepting connection")?;
        Self::require_support(&connection)?;
        Ok(Self { connection })
    }

    /// Hands every incoming datagram connection to `handle`.
    pub async fn serve<F, Fut>(endpoint: &Endpoint, handle: F) -> Result<()>
    where
        F: Fn(Self) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle = Arc::new(handle);
        loop {
            let Some(incoming) = endpoint.accept().await else {
                break;
            };
            let handle = handle.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(connection) => {
                        if Self::require_support(&connection).is_ok() {
                            handle(Self { connection }).await;
                        }
                    }
                    Err(cause) => tracing::warn!("error accepting datagram connection: {cause:#}"),
                }
            });
        }
        Ok(())
    }

    pub fn limit(&self) -> usize {
        self.connection.max_datagram_size().unwrap_or(0)
    }

    /// Largest payload that still fits one datagram to `peer`.
    pub fn payload_limit(&self, peer: &SocketAddr) -> usize {
        self.limit().saturating_sub(DatagramFrame::header_len(peer))
    }

    /// Sends one payload to `peer`. Returns false when it was dropped: too large
    /// for a datagram, or the connection is gone. Reliable delivery is the
    /// caller's problem, exactly like plain UDP.
    pub fn send(&self, peer: SocketAddr, payload: &[u8]) -> bool {
        if payload.len() > self.payload_limit(&peer) {
            tracing::debug!(
                "dropping {} byte payload to {peer}: limit {} bytes",
                payload.len(),
                self.payload_limit(&peer)
            );
            return false;
        }
        let frame = DatagramFrame {
            peer,
            payload: payload.to_vec(),
        };
        self.connection.send_datagram(frame.encode_to_vec().into()).is_ok()
    }

    pub async fn recv(&self) -> Result<DatagramFrame> {
        let bytes = self.connection.read_datagram().await?;
        DatagramFrame::decode(&bytes).context("malformed datagram frame")
    }

    fn require_support(connection: &QuicConnection) -> Result<()> {
        connection
            .max_datagram_size()
            .context("peer does not accept QUIC datagrams")
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_clamps_pool_idle_timeout() {
        let plan = |idle| Plan::new(2, 10, idle).unwrap();
        assert_eq!(plan(None).idle_timeout, None);
        assert_eq!(
            plan(Some(Duration::from_secs(1))).idle_timeout,
            Some(MIN_POOL_IDLE)
        );
        assert_eq!(
            plan(Some(Duration::from_secs(10))).idle_timeout,
            Some(Duration::from_secs(10))
        );
        assert!(Plan::new(0, 10, Some(Duration::from_secs(10))).is_none());
    }

    #[test]
    fn pool_transport_config_only_when_idle_timeout_is_set() {
        assert!(Plan::new(1, 1, None).unwrap().transport_config().is_none());
        assert!(Plan::new(1, 1, Some(Duration::from_secs(5)))
            .unwrap()
            .transport_config()
            .is_some());
    }

    #[test]
    fn datagram_frame_roundtrips_v4() {
        let frame = DatagramFrame {
            peer: "203.0.113.7:5353".parse().unwrap(),
            payload: b"query".to_vec(),
        };
        assert_eq!(DatagramFrame::decode(&frame.encode_to_vec()), Some(frame));
    }

    #[test]
    fn datagram_frame_roundtrips_v6() {
        let frame = DatagramFrame {
            peer: "[2001:db8::1]:443".parse().unwrap(),
            payload: b"payload".to_vec(),
        };
        assert_eq!(DatagramFrame::decode(&frame.encode_to_vec()), Some(frame));
    }

    #[test]
    fn datagram_frame_keeps_empty_payload() {
        let frame = DatagramFrame {
            peer: "192.0.2.1:1".parse().unwrap(),
            payload: Vec::new(),
        };
        assert_eq!(DatagramFrame::decode(&frame.encode_to_vec()), Some(frame));
    }

    #[test]
    fn datagram_frame_rejects_truncated_and_unknown() {
        assert_eq!(DatagramFrame::decode(&[]), None);
        assert_eq!(DatagramFrame::decode(&[ADDRESS_V4, 127, 0, 0]), None);
        assert_eq!(DatagramFrame::decode(&[9, 0, 0, 0, 0, 0, 1]), None);
    }

    #[test]
    fn datagram_header_len_matches_encoding() {
        let v4: SocketAddr = "198.51.100.1:9".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::2]:9".parse().unwrap();
        let empty = |peer| DatagramFrame {
            peer,
            payload: Vec::new(),
        };
        assert_eq!(DatagramFrame::header_len(&v4), empty(v4).encode_to_vec().len());
        assert_eq!(DatagramFrame::header_len(&v6), empty(v6).encode_to_vec().len());
    }
}
