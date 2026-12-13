//! The transport object both sides of a tunnel use.
//!
//! `Plan` describes how many QUIC connections to keep and how many virtual
//! connections each may carry. `Streams` is the dialing side, `Server` is the
//! accepting side, and both hand out the same kind of stream ends. `Datagrams`
//! carries unreliable, unordered payloads addressed by peer.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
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

/// Shortest keepalive a pool accepts: pings plus a few missed ones.
const MIN_POOL_KEEPALIVE: Duration = Duration::from_secs(3);

/// What a real connection has shown so far.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    /// Only ordinary traffic: can carry neighbours of either kind.
    Mixed,
    /// Many small, short streams: one fat stream would ruin its latencies.
    Fast,
    /// A fat stream has passed: its congestion window is already busy.
    Bulk,
}

/// How many real connections to keep and how many virtual ones each may carry.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub connections: usize,
    pub streams: usize,
    pub bulk_threshold: u64,
    pub fast_bytes: u64,
    pub fast_after_ms: u64,
    pub fast_mark: usize,
    /// Ping interval for pooled connections. `None` keeps the endpoint default,
    /// which notices a restarted peer only when the QUIC idle timeout expires.
    pub keepalive: Option<Duration>,
}

impl Plan {
    /// `None` when the pool is disabled and every forwarded connection dials its own.
    pub fn new(
        connections: usize,
        streams: usize,
        bulk_threshold: u64,
        keepalive: Option<Duration>,
    ) -> Option<Self> {
        Self::with_profiles(
            connections,
            streams,
            bulk_threshold,
            64 * 1024,
            1_000,
            8,
            keepalive,
        )
    }

    pub fn with_profiles(
        connections: usize,
        streams: usize,
        bulk_threshold: u64,
        fast_bytes: u64,
        fast_after_ms: u64,
        fast_mark: usize,
        keepalive: Option<Duration>,
    ) -> Option<Self> {
        (connections > 0).then(|| Self {
            connections,
            streams: streams.max(1),
            bulk_threshold,
            fast_bytes,
            fast_after_ms,
            fast_mark: fast_mark.max(1),
            keepalive: keepalive.map(|interval| interval.max(MIN_POOL_KEEPALIVE)),
        })
    }

    /// QUIC settings for pooled connections. A peer that restarts never sends
    /// CONNECTION_CLOSE, so the keepalive interval doubles as the deadline: one
    /// silent interval and the connection is dropped instead of hanging every
    /// new stream on it.
    fn transport_config(&self) -> Option<Arc<TransportConfig>> {
        let keepalive = self.keepalive?;
        let idle = keepalive;
        let millis = VarInt::from_u64(idle.as_millis() as u64).ok()?;
        let mut config = TransportConfig::default();
        config.keep_alive_interval(Some(keepalive));
        config.max_idle_timeout(Some(millis.into()));
        Some(Arc::new(config))
    }
}

struct Member {
    connection: QuicConnection,
    active: AtomicUsize,
    carried: AtomicU64,
    bulk: AtomicBool,
    fast: AtomicUsize,
    bulk_threshold: u64,
    plan: Plan,
}

impl Member {
    fn new(connection: QuicConnection, plan: Plan) -> Arc<Self> {
        Arc::new(Self {
            connection,
            active: AtomicUsize::new(0),
            carried: AtomicU64::new(0),
            bulk: AtomicBool::new(false),
            fast: AtomicUsize::new(0),
            bulk_threshold: plan.bulk_threshold,
            plan,
        })
    }

    fn load(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    fn has_room(&self, streams: usize) -> bool {
        self.load() < streams
    }

    fn profile(&self) -> Profile {
        if self.bulk.load(Ordering::Relaxed) {
            return Profile::Bulk;
        }
        if self.fast.load(Ordering::Relaxed) >= self.plan.fast_mark {
            return Profile::Fast;
        }
        Profile::Mixed
    }

    /// A virtual connection ended: remember whether it was a fat one or a short
    /// quiet request, so the next stream lands on a suitable connection.
    fn finish_stream(&self, streamed: u64, elapsed: Duration) {
        tracing::debug!(
            "stream finished: {streamed} bytes in {elapsed:?}, profile {:?}",
            self.profile()
        );
        self.carried.fetch_max(streamed, Ordering::Relaxed);
        if self.bulk_threshold > 0 && streamed >= self.bulk_threshold {
            if !self.bulk.swap(true, Ordering::Relaxed) {
                tracing::info!(
                    "connection carried a {streamed} byte stream, reserved for bulk traffic"
                );
            }
            return;
        }
        if streamed <= self.plan.fast_bytes
            && elapsed <= Duration::from_millis(self.plan.fast_after_ms)
        {
            let marked = self.fast.fetch_add(1, Ordering::Relaxed) + 1;
            if marked == self.plan.fast_mark {
                tracing::info!(
                    "connection served {marked} short streams, kept for request traffic"
                );
            }
        }
    }

    async fn open(self: &Arc<Self>) -> Result<(SendStream, RecvStream, Lease)> {
        let (send, recv) = self.connection.open_bi().await?;
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok((send, recv, Lease::new(self.clone())))
    }
}

struct Held {
    member: Arc<Member>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.member.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Keeps a virtual connection counted for as long as it lives, and records how
/// much it has carried through its member.
#[derive(Clone)]
pub struct Lease(Arc<Held>);

impl Lease {
    fn new(member: Arc<Member>) -> Self {
        Self(Arc::new(Held { member }))
    }

    pub fn finish_stream(&self, streamed: u64, elapsed: Duration) {
        self.0.member.finish_stream(streamed, elapsed);
    }
}

/// The dialing side: a pool of warm QUIC connections carrying virtual ones.
pub struct Streams {
    endpoint: Endpoint,
    addr: NodeAddr,
    alpn: Vec<u8>,
    plan: Plan,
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
            plan,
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
            "{} of {} multiplexed connections warm, {} streams each, bulk from {} bytes",
            pool.members.lock().await.len(),
            plan.connections,
            plan.streams,
            plan.bulk_threshold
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
            let size = self.members.lock().await.len();
            tracing::info!(
                "no free connection among {size} of {} streams (pool started at {}), spawning another",
                self.plan.streams,
                self.plan.connections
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
        let member = Member::new(connection, self.plan);
        self.members.lock().await.push(member.clone());
        Ok(member)
    }

    /// Ordinary traffic first; then whatever class the pool has less of, so
    /// quiet requests and downloads do not crowd out each other.
    async fn choose(&self) -> Option<Arc<Member>> {
        let members = self.members.lock().await;
        let has_room = |profile: Profile| -> Option<Arc<Member>> {
            members
                .iter()
                .filter(|member| member.profile() == profile && member.has_room(self.plan.streams))
                .min_by_key(|member| member.load())
                .cloned()
        };
        if let Some(member) = has_room(Profile::Mixed) {
            return Some(member);
        }
        let fast = members
            .iter()
            .filter(|member| member.profile() == Profile::Fast)
            .count();
        let bulk = members
            .iter()
            .filter(|member| member.profile() == Profile::Bulk)
            .count();
        let preferred = if fast > bulk {
            Profile::Bulk
        } else if bulk > fast {
            Profile::Fast
        } else {
            Profile::Mixed
        };
        has_room(preferred)
            .or_else(|| has_room(Profile::Fast))
            .or_else(|| has_room(Profile::Bulk))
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

/// Closes a connection that has been silent for `idle`, so that a peer which
/// vanished without CONNECTION_CLOSE does not keep its QUIC state on the
/// accepting side until the transport timeout expires.
pub struct ConnectionWatchdog;

/// Frames the peer actually sent us.
///
/// Our own keepalive pings land in `udp_tx`, and `udp_rx` counts every packet
/// that arrives, so neither can tell a live peer from a dead one. These
/// counters move only when the peer itself answers.
fn peer_frames(connection: &QuicConnection) -> u64 {
    let stats = connection.stats();
    stats.frame_rx.ping
        + stats.frame_rx.datagram
        + stats.frame_rx.reset_stream
        + stats.frame_rx.connection_close
        + stats.frame_rx.stream_data_blocked
}

impl ConnectionWatchdog {
    pub fn spawn(connection: QuicConnection, idle: Option<Duration>) {
        let Some(idle) = idle else {
            return;
        };
        tokio::spawn(async move {
            let tick = (idle / 5).max(Duration::from_secs(1));
            let mut last = peer_frames(&connection);
            let mut silent = Duration::ZERO;
            loop {
                tokio::time::sleep(tick).await;
                if connection.close_reason().is_some() {
                    return;
                }
                let now = peer_frames(&connection);
                if now == last {
                    silent += tick;
                } else {
                    silent = Duration::ZERO;
                    last = now;
                }
                if silent >= idle {
                    tracing::info!("closing connection after {idle:?} of silence");
                    connection.close(0u32.into(), b"idle");
                    return;
                }
            }
        });
    }
}

impl Server {
    /// Runs until the endpoint closes, handing each virtual connection to `handle`.
    pub async fn serve<F, Fut>(
        endpoint: &Endpoint,
        conn_idle: Option<Duration>,
        handle: F,
    ) -> Result<()>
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
                if let Err(cause) = Self::accept_connection(incoming, handle, conn_idle).await {
                    tracing::warn!("error handling connection: {cause:#}");
                }
            });
        }
        Ok(())
    }

    /// The single virtual connection of a one-shot tunnel (stdio, unix).
    pub async fn accept_one(endpoint: &Endpoint) -> Result<(SendStream, RecvStream)> {
        let incoming = endpoint.accept().await.context("no incoming connection")?;
        let connection = incoming.await.context("error accepting connection")?;
        let stream = connection
            .accept_bi()
            .await
            .context("error accepting stream")?;
        Ok(stream)
    }

    async fn accept_connection<F, Fut>(
        accepting: Incoming,
        handle: Arc<F>,
        conn_idle: Option<Duration>,
    ) -> Result<()>
    where
        F: Fn(SendStream, RecvStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let connection = accepting.await.context("error accepting connection")?;
        let remote = connection.remote_node_id().context("no peer certificate")?;
        tracing::info!("got connection from {remote}");
        ConnectionWatchdog::spawn(connection.clone(), conn_idle);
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
        let (peer, header) = match *bytes.first()? {
            ADDRESS_V4 => {
                let octets: [u8; 4] = bytes.get(1..5)?.try_into().ok()?;
                let port = u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?);
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port),
                    HEADER_LEN_V4,
                )
            }
            ADDRESS_V6 => {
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

    /// Wraps an already accepted connection, so one connection can carry both
    /// streams and datagrams.
    pub fn from_connection(connection: QuicConnection) -> Result<Self> {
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
        self.connection
            .send_datagram(frame.encode_to_vec().into())
            .is_ok()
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
    fn plan_needs_a_pool_and_at_least_one_stream() {
        let plan = Plan::new(2, 0, 1024, None).expect("pool enabled");
        assert_eq!(plan.streams, 1);
        assert_eq!(plan.connections, 2);
        assert!(Plan::new(0, 50, 1024, None).is_none());
    }

    #[test]
    fn pool_keepalive_is_clamped_and_optional() {
        let plan = |keepalive| Plan::new(2, 10, 1024, keepalive).unwrap();
        assert_eq!(plan(None).keepalive, None);
        assert_eq!(
            plan(Some(Duration::from_secs(1))).keepalive,
            Some(MIN_POOL_KEEPALIVE)
        );
        assert_eq!(
            plan(Some(Duration::from_secs(3))).keepalive,
            Some(Duration::from_secs(3))
        );
    }

    #[test]
    fn pool_transport_config_follows_keepalive() {
        assert!(Plan::new(1, 1, 1024, None)
            .unwrap()
            .transport_config()
            .is_none());
        assert!(Plan::new(1, 1, 1024, Some(Duration::from_secs(3)))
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
        assert_eq!(
            DatagramFrame::header_len(&v4),
            empty(v4).encode_to_vec().len()
        );
        assert_eq!(
            DatagramFrame::header_len(&v6),
            empty(v6).encode_to_vec().len()
        );
    }
}
