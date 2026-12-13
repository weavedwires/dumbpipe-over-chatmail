//! Command line arguments.
use std::{
    collections::HashMap,
    fs, io,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs},
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock, OnceLock,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use dumbpipe::{
    link::{ConnectionWatchdog, Datagrams, Lease, Plan, Server, Streams},
    NodeTicket,
};
use iroh::{
    dns::DnsResolver,
    endpoint::{Connection as QuicConnection, RecvStream, SendStream},
    Endpoint, NodeAddr, RelayMap, RelayMode, RelayUrl, SecretKey,
};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    select,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);

const COPY_BUF_SIZE: usize = 16 * 1024;
const STOPPED_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: u64 = 30;
const DEFAULT_MUX_CONNECTIONS: usize = 4;
const DEFAULT_MUX_STREAMS: usize = 50;
const DEFAULT_KEEPALIVE: u64 = 10;
const DEFAULT_BULK_THRESHOLD: u64 = 4 * 1024 * 1024;
const DEFAULT_FAST_BYTES: u64 = 64 * 1024;
const DEFAULT_FAST_MS: u64 = 1_000;
const DEFAULT_FAST_MARK: usize = 8;
const DEFAULT_UDP_PEER_TTL: u64 = 60;

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[cfg(all(unix, feature = "jemalloc", not(feature = "dhat-heap")))]
#[global_allocator]
static GLOBAL_ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Return freed pages to the kernel at once. Default jemalloc keeps them dirty
/// for a while, which on a 2 GiB box with thousands of short-lived connections
/// looks exactly like a leak in RSS.
///
/// Note: `strip = true` in the release profile removes this symbol from the
/// binary, so jemalloc never sees it. With a stripped build the same setting
/// has to come from the environment: `MALLOC_CONF=dirty_decay_ms:0,muzzy_decay_ms:0`.
#[cfg(all(unix, feature = "jemalloc", not(feature = "dhat-heap")))]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
#[used]
pub static malloc_conf: Option<&'static std::ffi::c_char> = {
    union U {
        bytes: &'static u8,
        ptr: &'static std::ffi::c_char,
    }
    Some(unsafe {
        U {
            bytes: &b"dirty_decay_ms:0,muzzy_decay_ms:0\0"[0],
        }
        .ptr
    })
};

/// Seconds of silence after which the accepting side closes a QUIC connection.
const DEFAULT_CONN_IDLE: u64 = 30;

/// Name of the file, in the directory where the program is run, used to
/// persist the secret key for reuse across invocations.
const SECRET_FILE_NAME: &str = "iroh-secret.txt";

/// Default relay servers used when `--relay` is not specified.
///
/// These are self-hosted chatmail/RU relays (mostly Delta Chat chatmail
/// servers) that speak the plain WebSocket relay protocol, instead of the
/// built-in n0 relay preset that ships with iroh, which the iroh 0.35 relay
/// client can no longer talk to (HTTP 400).
const DEFAULT_RELAYS: &[&str] = &[
    "https://nine.testrun.org",
    "https://mehl.cloud",
    "https://mailchat.pl",
    "https://chatmail.woodpeckersnest.space",
    "https://chatmail.culturanerd.it",
    "https://chat.adminforge.de",
    "https://chika.aangat.lahat.computer",
    "https://tarpit.fun",
    "https://d.gaufr.es",
    "https://chtml.ca",
    "https://e2ee.wang",
    "https://chat.privittytech.com",
    "https://e2ee.im",
    "https://chatmail.email",
    "https://chat.in-the.eu",
    "https://chat.nuvon.app",
    "https://nibblehole.com",
    "https://chat.zashm.org",
    "https://chat.sus.fr",
    "https://delta.thelab.uno",
    "https://chat.vim.wtf",
    "https://uninterest.ing",
    "https://sweetfern.net",
    "https://delta.disobey.net",
    "https://chat.gluek.info",
    "https://chatmail.uk",
    "https://arcanechat.me",
    "https://dnd.wb.ru",
    "https://talklink.fun",
    "https://cm.dc09.xyz",
    "https://deltachat.kz",
    "https://cm1.wwire.su",
    "https://msk.ru.deltachat.fans",
    "https://krsk.ru.deltachat.fans",
    "https://se.deltachat.fans",
    "https://chat.ourpeering.cc",
    "https://chat.tatars.cc",
    "https://chat.bashkort.cc",
    "https://chat.chudppl.org",
    "https://chat.pdvkn.ru",
    "https://cm4.project26.cc",
];

/// The relay map built from [`DEFAULT_RELAYS`].
static DEFAULT_RELAY_MAP: LazyLock<RelayMap> = LazyLock::new(|| {
    RelayMap::from_iter(
        DEFAULT_RELAYS
            .iter()
            .map(|url| RelayUrl::from_str(url).expect("invalid default relay url")),
    )
});

/// Create a dumb pipe between two machines, using an iroh endpoint.
///
/// One side listens, the other side connects. Both sides are identified by a
/// 32 byte endpoint id.
///
/// Connecting to a endpoint id is independent of its IP address. Dumbpipe will try
/// to establish a direct connection even through NATs and firewalls. If that
/// fails, it will fall back to using a relay server.
///
/// For all subcommands, you can specify a secret key using the IROH_SECRET
/// environment variable. If you don't, the secret saved in `iroh-secret.txt`
/// in the current directory is reused. If there is no such file either, a
/// random one will be generated.
///
/// You can also specify a port for the endpoint. If you don't, a random one
/// will be chosen.
#[derive(Parser, Debug)]
#[clap(version)]
pub struct Args {
    #[clap(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Generate a short endpoint ticket. This ticket can be used to later connect to a
    /// listener that is using the same secret key again.
    ///
    /// This command only really makes sense when you are providing dumbpipe with a
    /// secret key.
    GenerateTicket,

    /// Generate a fresh secret key, save it to `iroh-secret.txt` in the current
    /// directory, and print a ticket for it. Future runs without IROH_SECRET
    /// will reuse the saved secret, so the ticket can be used to connect to a
    /// listener running in the same directory.
    SaveTicket,

    /// Listen on an endpoint and forward stdin/stdout to the first incoming
    /// bidi stream.
    ///
    /// Will print a endpoint ticket on stderr that can be used to connect.
    Listen(ListenArgs),

    /// Listen on an endpoint and forward incoming connections to the specified
    /// host and port. Every incoming bidi stream is forwarded to a new connection.
    ///
    /// Will print a endpoint ticket on stderr that can be used to connect.
    ///
    /// As far as the endpoint is concerned, this is listening. But it is
    /// connecting to a TCP socket for which you have to specify the host and port.
    ListenTcp(ListenTcpArgs),

    /// Connect to an endpoint, open a bidi stream, and forward stdin/stdout.
    /// Listen on a magicsocket and forward incoming connections to the specified
    /// UDP socket. Every incoming connection is forwarded to a new UDP socket.
    ///
    /// Will print a node ticket on stderr that can be used to connect.
    ListenUdp(ListenUdpArgs),

    /// Listen on one endpoint and forward TCP and UDP at once.
    ///
    /// TCP streams go to `--tcp-host`, datagrams to `--udp-host`. Both channels
    /// share the same ticket, endpoint and connections.
    ListenNet(ListenNetArgs),

    /// Connect to a magicsocket, open a bidi stream, and forward stdin/stdout.
    ///
    /// A endpoint ticket is required to connect.
    Connect(ConnectArgs),

    /// Connect to an endpoint, open a bidi stream, and forward stdin/stdout
    /// to it.
    ///
    /// A endpoint ticket is required to connect.
    ///
    /// As far as the endpoint is concerned, this is connecting. But it is
    /// listening on a TCP socket for which you have to specify the interface and port.
    ConnectTcp(ConnectTcpArgs),

    #[cfg(unix)]
    /// Listen on an endpoint and forward incoming connections to the specified
    /// Unix socket path. Every incoming bidi stream is forwarded to a new connection.
    ///
    /// Will print a endpoint ticket on stderr that can be used to connect.
    ///
    /// As far as the endpoint is concerned, this is listening. But it is
    /// connecting to a Unix socket for which you have to specify the path.
    ListenUnix(ListenUnixArgs),

    #[cfg(unix)]
    /// Connect to an endpoint, open a bidi stream, and forward connections
    /// from the specified Unix socket path.
    ///
    /// A endpoint ticket is required to connect.
    ///
    /// As far as the endpoint is concerned, this is connecting. But it is
    /// listening on a Unix socket for which you have to specify the path.
    ConnectUnix(ConnectUnixArgs),
    /// Connect to a magicsocket and forward UDP packets bidirectionally.
    ///
    /// A node ticket is required to connect.
    ///
    /// As far as the magic socket is concerned, this is connecting. But it is
    /// listening on a UDP socket for which you have to specify the interface and port.
    ConnectUdp(ConnectUdpArgs),

    /// Connect to one endpoint and forward TCP and UDP at once.
    ///
    /// Local connections to `--tcp-addr` and datagrams to `--udp-addr` share
    /// the same pool of QUIC connections.
    ConnectNet(ConnectNetArgs),
}

#[derive(Parser, Debug)]
pub struct CommonArgs {
    /// The IPv4 address that the endpoint will listen on.
    ///
    /// If None, defaults to a random free port, but it can be useful to specify a fixed
    /// port, e.g. to configure a firewall rule.
    #[clap(long, default_value = None)]
    pub ipv4_addr: Option<SocketAddrV4>,

    /// The IPv6 address that the endpoint will listen on.
    ///
    /// If None, defaults to a random free port, but it can be useful to specify a fixed
    /// port, e.g. to configure a firewall rule.
    #[clap(long, default_value = None)]
    pub ipv6_addr: Option<SocketAddrV6>,

    /// A custom ALPN to use for the endpoint.
    ///
    /// This is an expert feature that allows dumbpipe to be used to interact
    /// with existing iroh protocols.
    ///
    /// When using this option, the connect side must also specify the same ALPN.
    /// The listen side will not expect a handshake, and the connect side will
    /// not send one.
    ///
    /// Alpns are byte strings. To specify an utf8 string, prefix it with `utf8:`.
    /// Otherwise, it will be parsed as a hex string.
    #[clap(long)]
    pub custom_alpn: Option<String>,

    /// Use only the specified relay, replacing the default n0 relays
    /// (e.g. https://use1-1.relay.n0.iroh.link).
    ///
    /// Direct / hole-punching connection attempts are still made.
    #[clap(short = 'r', long)]
    pub relay: Option<RelayUrl>,

    /// DNS server(s) for relay hostname lookups (port 53 is used).
    /// Useful on Android/Termux, where /etc/resolv.conf may be inaccessible.
    ///
    /// Repeat the flag or separate values with commas to specify several.
    #[clap(
        long = "dns-server",
        env = "DUMBPIPE_DNS_SERVER",
        value_delimiter = ',',
        value_name = "IP"
    )]
    pub dns_servers: Vec<IpAddr>,

    /// Only use the relay transport: do not listen for or initiate direct
    /// (hole punching) connections. All traffic goes through a relay.
    #[clap(long)]
    pub no_direct: bool,

    /// The verbosity level. Repeat to increase verbosity.
    #[clap(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    #[clap(long, default_value_t = DEFAULT_IDLE_TIMEOUT, value_name = "SECS")]
    pub idle_timeout: u64,

    /// Close a connection that has been silent for this many seconds. `0` keeps
    /// the transport default, which lets a dead peer hold its state until the
    /// QUIC idle timeout expires.
    #[clap(long, default_value_t = DEFAULT_CONN_IDLE, value_name = "SECS")]
    pub conn_idle: u64,
}

impl CommonArgs {
    fn alpn(&self) -> Result<Vec<u8>> {
        Ok(match &self.custom_alpn {
            Some(alpn) => parse_alpn(alpn)?,
            None => dumbpipe::ALPN.to_vec(),
        })
    }

    fn is_custom_alpn(&self) -> bool {
        self.custom_alpn.is_some()
    }

    fn idle_timeout(&self) -> Option<Duration> {
        (self.idle_timeout > 0).then(|| Duration::from_secs(self.idle_timeout))
    }

    fn conn_idle(&self) -> Option<Duration> {
        (self.conn_idle > 0).then(|| Duration::from_secs(self.conn_idle))
    }
}

fn parse_alpn(alpn: &str) -> Result<Vec<u8>> {
    Ok(if let Some(text) = alpn.strip_prefix("utf8:") {
        text.as_bytes().to_vec()
    } else {
        hex::decode(alpn).context("invalid alpn")?
    })
}

#[derive(Parser, Debug)]
pub struct ListenArgs {
    /// Immediately close our sending side, indicating that we will not transmit any data
    #[clap(long)]
    pub recv_only: bool,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ListenTcpArgs {
    #[clap(long)]
    pub host: String,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ListenUdpArgs {
    #[clap(long)]
    pub host: String,

    /// Seconds of silence after which a client peer's local UDP socket is closed.
    #[clap(long = "peer-ttl", default_value_t = DEFAULT_UDP_PEER_TTL, value_name = "SECS")]
    pub peer_ttl: u64,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct MuxArgs {
    /// Starting number of QUIC connections kept warm. Every forwarded connection
    /// rides as a stream on one of them; when all of them carry `--mux-streams`
    /// streams, another connection is dialed and kept. 0 opens a fresh connection
    /// per forwarded connection.
    #[clap(long = "mux", default_value_t = DEFAULT_MUX_CONNECTIONS, value_name = "CONNS")]
    pub connections: usize,

    /// How many virtual connections one multiplexed QUIC connection may carry at
    /// the same time before another real connection is spawned.
    #[clap(long = "mux-streams", default_value_t = DEFAULT_MUX_STREAMS, value_name = "STREAMS")]
    pub streams: usize,

    /// Bytes one virtual connection may carry before its real connection is
    /// reserved for bulk traffic: downloads keep their own congestion windows and
    /// quiet streams are opened on the remaining connections. 0 disables it.
    #[clap(long = "bulk-threshold", default_value_t = DEFAULT_BULK_THRESHOLD, value_name = "BYTES")]
    pub bulk_threshold: u64,

    /// A stream no larger than this and no longer than `--fast-ms` counts as a
    /// quiet request, and its connection is kept for request traffic.
    #[clap(long = "fast-bytes", default_value_t = DEFAULT_FAST_BYTES, value_name = "BYTES")]
    pub fast_bytes: u64,

    /// How long a quiet request may take to still count as one.
    #[clap(long = "fast-ms", default_value_t = DEFAULT_FAST_MS, value_name = "MS")]
    pub fast_after_ms: u64,

    /// How many quiet requests a connection must serve before it is kept for
    /// request traffic.
    #[clap(long = "fast-mark", default_value_t = DEFAULT_FAST_MARK, value_name = "STREAMS")]
    pub fast_mark: usize,

    /// Seconds of silence after which a pooled connection is dropped: the tunnel
    /// pings that often and the same interval is the deadline, so a peer that
    /// restarts without saying goodbye is noticed in seconds instead of the QUIC
    /// idle timeout. 0 disables it.
    #[clap(long = "keepalive", default_value_t = DEFAULT_KEEPALIVE, value_name = "SECS")]
    pub keepalive: u64,
}

impl MuxArgs {
    fn plan(&self) -> Option<Plan> {
        Plan::with_profiles(
            self.connections,
            self.streams,
            self.bulk_threshold,
            self.fast_bytes,
            self.fast_after_ms,
            self.fast_mark,
            (self.keepalive > 0).then(|| Duration::from_secs(self.keepalive)),
        )
    }
}

#[derive(Parser, Debug)]
pub struct ConnectTcpArgs {
    /// The addresses to listen on for incoming tcp connections.
    ///
    /// To listen on all network interfaces, use 0.0.0.0:12345
    #[clap(long)]
    pub addr: String,

    /// The endpoint to connect to
    pub ticket: NodeTicket,

    #[clap(flatten)]
    pub mux: MuxArgs,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ConnectUdpArgs {
    /// The addresses to listen on for incoming udp datagrams.
    ///
    /// To listen on all network interfaces, use 0.0.0.0:12345
    #[clap(long)]
    pub addr: String,
    pub ticket: NodeTicket,
    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ListenNetArgs {
    /// Host and port that both tcp channels and datagrams are forwarded to.
    ///
    /// TCP and UDP are separate port spaces, so one address covers both.
    #[clap(long)]
    pub host: Option<String>,

    /// Host and port that tcp channels are forwarded to. Use with --udp-host.
    #[clap(long = "tcp-host", conflicts_with = "host", requires = "udp_host")]
    pub tcp_host: Option<String>,

    /// Host and port that datagrams are forwarded to. Use with --tcp-host.
    #[clap(long = "udp-host", conflicts_with = "host", requires = "tcp_host")]
    pub udp_host: Option<String>,

    /// Seconds of silence after which a client peer's local UDP socket is closed.
    #[clap(long = "peer-ttl", default_value_t = DEFAULT_UDP_PEER_TTL, value_name = "SECS")]
    pub peer_ttl: u64,

    #[clap(flatten)]
    pub common: CommonArgs,
}

impl ListenNetArgs {
    fn addresses(&self) -> Result<(String, String)> {
        match (&self.host, &self.tcp_host, &self.udp_host) {
            (Some(host), None, None) => Ok((host.clone(), host.clone())),
            (None, Some(tcp), Some(udp)) => Ok((tcp.clone(), udp.clone())),
            _ => bail!("use --host, or both --tcp-host and --udp-host"),
        }
    }
}

#[derive(Parser, Debug)]
pub struct ConnectNetArgs {
    /// Address to listen on for both tcp connections and udp datagrams.
    ///
    /// TCP and UDP are separate port spaces, so one number covers both.
    /// To listen on all network interfaces, use 0.0.0.0:12345
    #[clap(long)]
    pub addr: Option<String>,

    /// The addresses to listen on for incoming tcp connections. Use with --udp-addr.
    #[clap(long = "tcp-addr", conflicts_with = "addr", requires = "udp_addr")]
    pub tcp_addr: Option<String>,

    /// The addresses to listen on for incoming udp datagrams. Use with --tcp-addr.
    #[clap(long = "udp-addr", conflicts_with = "addr", requires = "tcp_addr")]
    pub udp_addr: Option<String>,

    /// The endpoint to connect to
    pub ticket: NodeTicket,

    #[clap(flatten)]
    pub mux: MuxArgs,

    #[clap(flatten)]
    pub common: CommonArgs,
}

impl ConnectNetArgs {
    fn addresses(&self) -> Result<(String, String)> {
        match (&self.addr, &self.tcp_addr, &self.udp_addr) {
            (Some(addr), None, None) => Ok((addr.clone(), addr.clone())),
            (None, Some(tcp), Some(udp)) => Ok((tcp.clone(), udp.clone())),
            _ => bail!("use --addr, or both --tcp-addr and --udp-addr"),
        }
    }
}

#[derive(Parser, Debug)]
pub struct ConnectArgs {
    /// The endpoint to connect to
    pub ticket: NodeTicket,

    /// Immediately close our sending side, indicating that we will not transmit any data
    #[clap(long)]
    pub recv_only: bool,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[cfg(unix)]
#[derive(Parser, Debug)]
pub struct ListenUnixArgs {
    /// Path to the Unix socket to connect to
    #[clap(long)]
    pub socket_path: PathBuf,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[cfg(unix)]
#[derive(Parser, Debug)]
pub struct ConnectUnixArgs {
    /// Path to the Unix socket to listen on
    #[clap(long)]
    pub socket_path: PathBuf,

    /// The endpoint to connect to
    pub ticket: NodeTicket,

    #[clap(flatten)]
    pub mux: MuxArgs,

    #[clap(flatten)]
    pub common: CommonArgs,
}

/// Forward UDP packets over a reliable QUIC bidirectional stream.
///
/// Each packet is encoded as a four-byte big-endian length followed by its
/// payload. QUIC datagrams cannot be used here: their maximum size depends on
/// the path, and sending can fail when the datagram buffer is full.
struct IdleWatch {
    start: Instant,
    last: AtomicU64,
}

impl IdleWatch {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        self.last
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        let last = self.last.load(Ordering::Relaxed);
        self.start
            .elapsed()
            .saturating_sub(Duration::from_millis(last))
    }
}

async fn watch_idle(watch: Arc<IdleWatch>, idle: Duration, token: CancellationToken) {
    let tick = (idle / 4).max(Duration::from_millis(10));
    loop {
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(tick) => {
                if watch.idle_for() >= idle {
                    tracing::info!("closing idle connection after {:?} of silence", idle);
                    token.cancel();
                    return;
                }
            }
        }
    }
}

async fn copy_watched<R, W, F>(from: &mut R, to: &mut W, on_traffic: &F) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Fn(u64),
{
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut copied = 0u64;
    loop {
        let read = from.read(&mut buf).await?;
        if read == 0 {
            return Ok(copied);
        }
        copied += read as u64;
        on_traffic(read as u64);
        to.write_all(&buf[..read]).await?;
    }
}

async fn copy_to_noq(
    mut from: impl AsyncRead + Unpin,
    mut send: SendStream,
    token: CancellationToken,
    on_traffic: impl Fn(u64) + Send + 'static,
) -> io::Result<u64> {
    tracing::trace!("copying to noq");
    tokio::select! {
        res = copy_watched(&mut from, &mut send, &on_traffic) => {
            let size = res?;
            send.finish()?;
            // Wait for the remote to acknowledge it has received all of the data.
            // Closing the endpoint too soon after `finish` may otherwise drop data still in flight.
            timeout(STOPPED_TIMEOUT, send.stopped())
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "peer did not acknowledge the end of the stream",
                    )
                })?
                .map_err(io::Error::other)?;
            Ok(size)
        }
        _ = token.cancelled() => {
            send.reset(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

async fn copy_from_noq(
    mut recv: RecvStream,
    mut to: impl AsyncWrite + Unpin,
    token: CancellationToken,
    on_traffic: impl Fn(u64) + Send + 'static,
) -> io::Result<u64> {
    tokio::select! {
        res = copy_watched(&mut recv, &mut to, &on_traffic) => {
            Ok(res?)
        },
        _ = token.cancelled() => {
            recv.stop(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

fn traffic_hook(
    watch: Option<Arc<IdleWatch>>,
    streamed: Arc<AtomicU64>,
) -> impl Fn(u64) + Send + 'static {
    move |bytes| {
        if let Some(watch) = &watch {
            watch.touch();
        }
        streamed.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Path to the secret file in the directory where the program is run.
fn secret_file_path() -> Result<PathBuf> {
    let dir = std::env::current_dir().context("could not determine current directory")?;
    Ok(dir.join(SECRET_FILE_NAME))
}

/// Read the secret key from SECRET_FILE_NAME in the current directory, if it exists.
fn read_secret_from_file() -> Result<Option<SecretKey>> {
    let path = secret_file_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let contents = fs::read_to_string(&path)
        .with_context(|| format!("failed to read secret file {}", path.display()))?;
    let secret = SecretKey::from_str(contents.trim())
        .with_context(|| format!("invalid secret in file {}", path.display()))?;
    Ok(Some(secret))
}

/// Write the secret key to SECRET_FILE_NAME in the current directory,
/// with 0600 permissions on unix.
fn write_secret_file(secret: &SecretKey) -> Result<()> {
    let path = secret_file_path()?;
    fs::write(&path, format!("{}\n", secret))
        .with_context(|| format!("failed to write secret file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!(
                "failed to set permissions on secret file {}",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// Manufacture a new secret key, printing it to stderr so the user can save it.
fn new_secret() -> SecretKey {
    let key = SecretKey::generate(rand::rngs::OsRng);
    eprintln!(
        "using secret key {}",
        data_encoding::HEXLOWER.encode(&key.to_bytes())
    );
    key
}

/// Get the secret key or generate a new one.
///
/// The `IROH_SECRET` environment variable takes priority, then a secret saved
/// in SECRET_FILE_NAME in the current directory is reused. Print the secret
/// key to stderr if it was generated, so the user can save it.
fn get_or_create_secret() -> Result<SecretKey> {
    match std::env::var("IROH_SECRET") {
        Ok(secret) => SecretKey::from_str(&secret).context("invalid secret"),
        Err(_) => match read_secret_from_file()? {
            Some(secret) => Ok(secret),
            None => Ok(new_secret()),
        },
    }
}

/// Create a new iroh endpoint.
async fn create_endpoint(
    secret_key: SecretKey,
    common: &CommonArgs,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
    let mut dns_addrs: Vec<SocketAddr> = common
        .dns_servers
        .iter()
        .map(|ip| SocketAddr::new(*ip, 53))
        .collect();
    if dns_addrs.is_empty() {
        dns_addrs = android_dns_servers();
    }
    if !dns_addrs.is_empty() {
        tracing::debug!(?dns_addrs, "using DNS servers");
    }

    let mut builder = Endpoint::builder().secret_key(secret_key).alpns(alpns);
    if !dns_addrs.is_empty() {
        builder = builder.dns_resolver(dns_resolver_from(&dns_addrs));
    }
    if let Some(relay) = &common.relay {
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(relay.clone())));
    } else {
        builder = builder.relay_mode(RelayMode::Custom(DEFAULT_RELAY_MAP.clone()));
    }
    if let Some(addr) = common.ipv4_addr {
        builder = builder.bind_addr_v4(addr);
    }
    if let Some(addr) = common.ipv6_addr {
        builder = builder.bind_addr_v6(addr);
    }
    let endpoint = builder.bind().await.context("failed to bind endpoint")?;
    Ok(endpoint)
}

/// Build a [`DnsResolver`] configured with the given UDP nameservers.
///
/// `iroh` 0.35 only exposes a single-nameserver constructor, so we build a
/// hickory resolver with several nameservers and convert it via the public
/// `From<TokioResolver>` impl.
fn dns_resolver_from(addrs: &[SocketAddr]) -> DnsResolver {
    let mut config = hickory_resolver::config::ResolverConfig::new();
    for addr in addrs {
        config.add_name_server(hickory_resolver::config::NameServerConfig::new(
            *addr,
            hickory_resolver::proto::xfer::Protocol::Udp,
        ));
    }
    DnsResolver::from(
        hickory_resolver::TokioResolver::builder_with_config(
            config,
            hickory_resolver::name_server::TokioConnectionProvider::default(),
        )
        .build(),
    )
}

/// Android does not expose its resolver through `/etc/resolv.conf` to ordinary apps.
/// Ask the system property service for the DNS servers instead.
#[cfg(target_os = "android")]
fn android_dns_servers() -> Vec<SocketAddr> {
    (1..=4)
        .filter_map(|index| {
            let property = std::process::Command::new("/system/bin/getprop")
                .arg(format!("net.dns{index}"))
                .output()
                .ok()?;
            let ip = String::from_utf8(property.stdout)
                .ok()?
                .trim()
                .parse()
                .ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

#[cfg(not(target_os = "android"))]
fn android_dns_servers() -> Vec<SocketAddr> {
    Vec::new()
}

fn cancel_token<T>(token: CancellationToken) -> impl Fn(T) -> T {
    move |x| {
        token.cancel();
        x
    }
}

fn shutdown_token() -> CancellationToken {
    static SHUTDOWN: OnceLock<CancellationToken> = OnceLock::new();
    SHUTDOWN
        .get_or_init(|| {
            let token = CancellationToken::new();
            let cancel = token.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    cancel.cancel();
                }
            });
            token
        })
        .clone()
}

#[derive(Clone, Copy)]
enum Direction {
    ToEndpoint,
    FromEndpoint,
}

impl Direction {
    fn name(self) -> &'static str {
        match self {
            Self::ToEndpoint => "to endpoint",
            Self::FromEndpoint => "from endpoint",
        }
    }
}

struct Connection<LR, LW> {
    local_read: LR,
    local_write: LW,
    endpoint_recv: RecvStream,
    endpoint_send: SendStream,
    idle: Option<Duration>,
    lease: Option<Lease>,
    owned: Option<QuicConnection>,
    token: CancellationToken,
    watch: Option<Arc<IdleWatch>>,
}

impl<LR, LW> Connection<LR, LW>
where
    LR: AsyncRead + Send + Sync + Unpin + 'static,
    LW: AsyncWrite + Send + Sync + Unpin + 'static,
{
    fn new(
        local_read: LR,
        local_write: LW,
        endpoint_recv: RecvStream,
        endpoint_send: SendStream,
        idle: Option<Duration>,
        lease: Option<Lease>,
        owned: Option<QuicConnection>,
    ) -> Self {
        Self {
            local_read,
            local_write,
            endpoint_recv,
            endpoint_send,
            idle,
            lease,
            owned,
            token: CancellationToken::new(),
            watch: idle.map(|_| Arc::new(IdleWatch::new())),
        }
    }

    async fn forward(self) -> Result<()> {
        let Self {
            local_read,
            local_write,
            endpoint_recv,
            endpoint_send,
            idle,
            lease,
            owned,
            token,
            watch,
        } = self;
        let streamed = Arc::new(AtomicU64::new(0));
        let started = Instant::now();
        let mut to_endpoint = tokio::spawn({
            let (token, watch, streamed) = (token.clone(), watch.clone(), streamed.clone());
            async move {
                copy_to_noq(
                    local_read,
                    endpoint_send,
                    token.clone(),
                    traffic_hook(watch, streamed),
                )
                .await
                .map_err(cancel_token(token))
            }
        });
        let mut from_endpoint = tokio::spawn({
            let (token, watch, streamed) = (token.clone(), watch.clone(), streamed.clone());
            async move {
                copy_from_noq(
                    endpoint_recv,
                    local_write,
                    token.clone(),
                    traffic_hook(watch, streamed),
                )
                .await
                .map_err(cancel_token(token))
            }
        });
        let mut watchdog = match (idle, watch) {
            (Some(idle), Some(watch)) => Some(tokio::spawn(watch_idle(watch, idle, token.clone()))),
            _ => None,
        };
        let shutdown = shutdown_token();
        let finished = tokio::select! {
            res = &mut to_endpoint => Some((Direction::ToEndpoint, res)),
            res = &mut from_endpoint => Some((Direction::FromEndpoint, res)),
            _ = shutdown.cancelled() => None,
        };
        let result = match finished {
            None => Ok(()),
            Some((direction, res)) => match res {
                Err(cause) => {
                    Err(cause).with_context(|| format!("forward {} task failed", direction.name()))
                }
                Ok(Err(cause)) => {
                    Err(cause).with_context(|| format!("forward {} failed", direction.name()))
                }
                Ok(Ok(copied)) => {
                    tracing::debug!("forward {} finished after {copied} bytes", direction.name());
                    let (handle, other) = match direction {
                        Direction::ToEndpoint => (&mut from_endpoint, Direction::FromEndpoint),
                        Direction::FromEndpoint => (&mut to_endpoint, Direction::ToEndpoint),
                    };
                    tokio::select! {
                        res = handle => match res {
                            Ok(Ok(copied)) => {
                                tracing::debug!(
                                    "forward {} finished after {copied} bytes",
                                    other.name()
                                );
                                Ok(())
                            }
                            Ok(Err(cause)) => Err(cause)
                                .with_context(|| format!("forward {} failed", other.name())),
                            Err(cause) => Err(cause)
                                .with_context(|| format!("forward {} task failed", other.name())),
                        },
                        _ = shutdown.cancelled() => Ok(()),
                    }
                }
            },
        };
        token.cancel();
        to_endpoint.abort();
        from_endpoint.abort();
        if let Some(watchdog) = watchdog.take() {
            watchdog.abort();
        }
        if let Some(lease) = lease.as_ref() {
            lease.finish_stream(streamed.load(Ordering::Relaxed), started.elapsed());
        }
        if result.is_err() {
            if let Some(quic) = owned {
                quic.close(0u32.into(), b"forward failed");
            }
        }
        result
    }
}

/// Wait for the endpoint to figure out its home relay, with a timeout.
async fn wait_online(endpoint: &Endpoint) {
    let mut home_relay = endpoint.home_relay();
    if (timeout(ONLINE_TIMEOUT, home_relay.initialized()).await).is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }
}

/// The address to advertise in a ticket.
///
/// When `no_direct` is set, direct addresses are omitted so only relay dialing
/// happens.
fn endpoint_addr(endpoint: &Endpoint, no_direct: bool) -> NodeAddr {
    let mut addr = NodeAddr::new(endpoint.node_id());
    addr.relay_url = endpoint.home_relay().get().ok().flatten();
    if !no_direct {
        if let Ok(Some(addrs)) = endpoint.direct_addresses().get() {
            addr.direct_addresses = addrs.into_iter().map(|direct| direct.addr).collect();
        }
    }
    addr
}

async fn listen_stdio(args: ListenArgs) -> Result<()> {
    let idle = args.common.idle_timeout();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    // wait for the endpoint to figure out its home relay and addresses before making a ticket
    wait_online(&endpoint).await;
    let addr = endpoint_addr(&endpoint, args.common.no_direct);
    let short = create_short_ticket(&addr);
    let ticket = NodeTicket::new(addr);

    // print the ticket on stderr so it doesn't interfere with the data itself
    //
    // note that the tests rely on the ticket being the last thing printed
    eprintln!(
        "Listening. To connect, use:
dumbpipe connect {ticket}"
    );
    if args.common.verbose > 0 {
        eprintln!(
            "or:
dumbpipe connect {short}"
        );
    }

    let (s, mut r) = Server::accept_one(&endpoint).await?;
    if !args.common.is_custom_alpn() {
        let mut buf = [0u8; dumbpipe::HANDSHAKE.len()];
        r.read_exact(&mut buf)
            .await
            .context("failed to read handshake")?;
        ensure!(buf == dumbpipe::HANDSHAKE, "invalid handshake");
    }
    if args.recv_only {
        tracing::info!("forwarding stdout to the peer (ignoring stdin)");
        Connection::new(tokio::io::empty(), tokio::io::stdout(), r, s, idle, None, None)
            .forward()
            .await?;
    } else {
        tracing::info!("forwarding stdin/stdout to the peer");
        Connection::new(tokio::io::stdin(), tokio::io::stdout(), r, s, idle, None, None)
            .forward()
            .await?;
    }
    endpoint.close().await;
    Ok(())
}

async fn connect_stdio(args: ConnectArgs) -> Result<()> {
    let idle = args.common.idle_timeout();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![]).await?;
    let addr = dial_addr(&args.ticket, args.common.no_direct);
    let remote_endpoint_id = addr.node_id;
    // connect to the remote, try only once
    let connection = endpoint
        .connect(addr.clone(), &args.common.alpn()?)
        .await
        .context("failed to connect")?;
    tracing::info!("connected to {}", remote_endpoint_id);
    // open a bidi stream, try only once
    let (mut s, r) = connection
        .open_bi()
        .await
        .context("failed to open bidi stream")?;
    tracing::info!("opened bidi stream to {}", remote_endpoint_id);
    // send the handshake unless we are using a custom alpn
    // when using a custom alpn, everything is up to the user
    if !args.common.is_custom_alpn() {
        // the connecting side must write first. we don't know if there will be something
        // on stdin, so just write a handshake.
        s.write_all(&dumbpipe::HANDSHAKE)
            .await
            .context("failed to write handshake")?;
    }
    if args.recv_only {
        tracing::info!(
            "forwarding stdout to {} (ignoring stdin)",
            remote_endpoint_id
        );
        Connection::new(tokio::io::empty(), tokio::io::stdout(), r, s, idle, None, None)
            .forward()
            .await?;
    } else {
        tracing::info!("forwarding stdin/stdout to {}", remote_endpoint_id);
        Connection::new(tokio::io::stdin(), tokio::io::stdout(), r, s, idle, None, None)
            .forward()
            .await?;
    }
    tokio::io::stdout()
        .flush()
        .await
        .context("failed to flush stdout")?;
    endpoint.close().await;
    Ok(())
}

/// Listen on a tcp port and forward incoming connections to an endpoint.
async fn connect_tcp(args: ConnectTcpArgs) -> Result<()> {
    let addrs = args
        .addr
        .to_socket_addrs()
        .with_context(|| format!("invalid host string {}", args.addr))?;
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![])
        .await
        .context("unable to bind endpoint")?;
    // Wait for our own endpoint to be ready before trying to connect.
    wait_online(&endpoint).await;

    // Bind every resolved address (e.g. both ::1 and 127.0.0.1 for "localhost")
    // instead of only the first, so the tunnel is reachable over IPv4 and IPv6.
    let mut tcp_listeners = Vec::new();
    for addr in addrs {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!("tcp listening on {}", addr);
                tcp_listeners.push(listener);
            }
            Err(cause) => tracing::warn!("error binding tcp socket to {}: {}", addr, cause),
        }
    }
    if tcp_listeners.is_empty() {
        tracing::error!(
            "error binding tcp socket to {}: no address bound",
            args.addr
        );
        return Ok(());
    }
    async fn handle_tcp_accept(
        next: io::Result<(tokio::net::TcpStream, SocketAddr)>,
        addr: NodeAddr,
        endpoint: Endpoint,
        streams: Option<Arc<Streams>>,
        handshake: bool,
        alpn: &[u8],
        idle: Option<Duration>,
    ) -> Result<()> {
        let (tcp_stream, tcp_addr) = next.context("error accepting tcp connection")?;
        let (tcp_recv, tcp_send) = tcp_stream.into_split();
        tracing::info!("got tcp connection from {}", tcp_addr);
        let remote_endpoint_id = addr.node_id;
        let (mut endpoint_send, endpoint_recv, lease) = match &streams {
            Some(streams) => {
                let (send, recv, lease) = streams
                    .open()
                    .await
                    .with_context(|| format!("error opening a stream to {remote_endpoint_id}"))?;
                (send, recv, Some(lease))
            }
            None => {
                let connection = endpoint
                    .connect(addr, alpn)
                    .await
                    .with_context(|| format!("error connecting to {remote_endpoint_id}"))?;
                let (send, recv) = connection.open_bi().await.with_context(|| {
                    format!("error opening bidi stream to {remote_endpoint_id}")
                })?;
                (send, recv, None)
            }
        };
        // send the handshake unless we are using a custom alpn
        // when using a custom alpn, everything is up to the user
        if handshake {
            // the connecting side must write first. we don't know if there will be something
            // on stdin, so just write a handshake.
            endpoint_send
                .write_all(&dumbpipe::HANDSHAKE)
                .await
                .context("failed to write handshake")?;
        }
        Connection::new(
            tcp_recv,
            tcp_send,
            endpoint_recv,
            endpoint_send,
            idle,
            lease,
            None,
        )
        .forward()
        .await?;
        Ok(())
    }
    let addr = dial_addr(&args.ticket, args.common.no_direct);
    let handshake = !args.common.is_custom_alpn();
    let alpn = args.common.alpn()?;
    let idle = args.common.idle_timeout();
    let streams = match args.mux.plan() {
        Some(plan) => Some(Arc::new(
            Streams::warm(&endpoint, addr.clone(), alpn.clone(), plan).await,
        )),
        None => None,
    };
    for listener in tcp_listeners {
        let endpoint = endpoint.clone();
        let addr = addr.clone();
        let alpn = alpn.clone();
        let streams = streams.clone();
        tokio::spawn(async move {
            loop {
                let next = listener.accept().await;
                let endpoint = endpoint.clone();
                let addr = addr.clone();
                let alpn = alpn.clone();
                let streams = streams.clone();
                tokio::spawn(async move {
                    if let Err(cause) =
                        handle_tcp_accept(next, addr, endpoint, streams, handshake, &alpn, idle)
                            .await
                    {
                        // log error at warn level
                        //
                        // we should know about it, but it's not fatal
                        tracing::warn!("error handling connection: {cause:#}");
                    }
                });
            }
        });
    }

    // wait for ctrl-c before shutting down
    shutdown_token().cancelled().await;
    eprintln!("got ctrl-c, exiting");
    endpoint.close().await;
    Ok(())
}

/// Listen on an endpoint and forward incoming connections to a tcp socket.
async fn listen_tcp(args: ListenTcpArgs) -> Result<()> {
    let addrs = match args.host.to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => bail!("invalid host string {}: {}", args.host, e),
    };
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    // wait for the endpoint to figure out its address before making a ticket
    wait_online(&endpoint).await;
    let addr = endpoint_addr(&endpoint, args.common.no_direct);
    let short = create_short_ticket(&addr);
    let ticket = NodeTicket::new(addr);

    // print the ticket on stderr so it doesn't interfere with the data itself
    //
    // note that the tests rely on the ticket being the last thing printed
    eprintln!("Forwarding incoming requests to '{}'.", args.host);
    eprintln!("To connect, use e.g.:");
    eprintln!("dumbpipe connect-tcp {ticket}");
    if args.common.verbose > 0 {
        eprintln!(
            "or:
dumbpipe connect-tcp {short}"
        );
    }
    tracing::info!("endpoint id is {}", ticket.node_addr().node_id);
    tracing::info!(
        "relay url is {:?}",
        ticket
            .node_addr()
            .relay_url
            .as_ref()
            .map_or("None".to_string(), |url| url.as_str().to_string())
    );

    let handshake = !args.common.is_custom_alpn();
    let idle = args.common.idle_timeout();
    let conn_idle = args.common.conn_idle();
    let shutdown = shutdown_token();
    let serving = Server::serve(&endpoint, conn_idle, move |s, r| {
        let addrs = addrs.clone();
        async move {
            if let Err(cause) = forward_endpoint_stream(s, r, addrs, handshake, idle).await {
                tracing::warn!("error handling stream: {cause:#}");
            }
        }
    });
    select! {
        res = serving => res?,
        _ = shutdown.cancelled() => eprintln!("got ctrl-c, exiting"),
    }
    endpoint.close().await;
    Ok(())
}

async fn forward_endpoint_stream(
    s: SendStream,
    mut r: RecvStream,
    addrs: Vec<std::net::SocketAddr>,
    handshake: bool,
    idle: Option<Duration>,
) -> Result<()> {
    if handshake {
        let mut buf = [0u8; dumbpipe::HANDSHAKE.len()];
        r.read_exact(&mut buf)
            .await
            .context("failed to read handshake")?;
        ensure!(buf == dumbpipe::HANDSHAKE, "invalid handshake");
    }
    let connection = tokio::net::TcpStream::connect(addrs.as_slice())
        .await
        .with_context(|| format!("error connecting to {addrs:?}"))?;
    let (read, write) = connection.into_split();
    Connection::new(read, write, r, s, idle, None, None)
        .forward()
        .await?;
    Ok(())
}

/// Creates a ticket that only includes the node id and relay url, dropping
/// direct addresses.
fn create_short_ticket(addr: &NodeAddr) -> NodeTicket {
    let mut short = addr.clone();
    short.direct_addresses.clear();
    NodeTicket::new(short)
}

/// The address to dial from a ticket, dropping direct addresses when the
/// `--no-direct` flag is set so only relay dialing happens.
fn dial_addr(ticket: &NodeTicket, no_direct: bool) -> NodeAddr {
    let mut addr = ticket.node_addr().clone();
    if no_direct {
        addr.direct_addresses.clear();
    }
    addr
}

#[cfg(unix)]
/// Listen on an endpoint and forward incoming connections to a Unix socket.
async fn listen_unix(args: ListenUnixArgs) -> Result<()> {
    let socket_path = args.socket_path.clone();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    // wait for the endpoint to figure out its address before making a ticket
    wait_online(&endpoint).await;
    let addr = endpoint_addr(&endpoint, args.common.no_direct);
    let short = create_short_ticket(&addr);
    let ticket = NodeTicket::new(addr);

    // print the ticket on stderr so it doesn't interfere with the data itself
    //
    // note that the tests rely on the ticket being the last thing printed
    eprintln!(
        "Forwarding incoming requests to '{}'.",
        socket_path.display()
    );
    eprintln!("To connect, use e.g.:");
    eprintln!("dumbpipe connect-unix --socket-path /path/to/client.sock {ticket}");
    eprintln!("dumbpipe connect-tcp --addr 127.0.0.1:8080 {ticket}");
    if args.common.verbose > 0 {
        eprintln!("or:\ndumbpipe connect-unix --socket-path /path/to/client.sock {short}");
        eprintln!("dumbpipe connect-tcp --addr 127.0.0.1:8080 {short}");
    }
    tracing::info!("endpoint id is {}", ticket.node_addr().node_id);
    tracing::info!(
        "relay url is {:?}",
        ticket
            .node_addr()
            .relay_url
            .as_ref()
            .map_or("None".to_string(), |url| url.as_str().to_string())
    );

    let handshake = !args.common.is_custom_alpn();
    let idle = args.common.idle_timeout();
    let conn_idle = args.common.conn_idle();
    let shutdown = shutdown_token();
    let serving = Server::serve(&endpoint, conn_idle, move |s, r| {
        let socket_path = socket_path.clone();
        async move {
            if let Err(cause) = forward_unix_stream(s, r, socket_path, handshake, idle).await {
                tracing::warn!("error handling stream: {cause:#}");
            }
        }
    });
    select! {
        res = serving => res?,
        _ = shutdown.cancelled() => eprintln!("got ctrl-c, exiting"),
    }
    endpoint.close().await;
    Ok(())
}

#[cfg(unix)]
async fn forward_unix_stream(
    s: SendStream,
    mut r: RecvStream,
    socket_path: PathBuf,
    handshake: bool,
    idle: Option<Duration>,
) -> Result<()> {
    if handshake {
        let mut buf = [0u8; dumbpipe::HANDSHAKE.len()];
        r.read_exact(&mut buf)
            .await
            .context("failed to read handshake")?;
        ensure!(buf == dumbpipe::HANDSHAKE, "invalid handshake");
    }
    let connection = UnixStream::connect(&socket_path)
        .await
        .with_context(|| format!("error connecting to {socket_path:?}"))?;
    let (read, write) = connection.into_split();
    Connection::new(read, write, r, s, idle, None, None)
        .forward()
        .await?;
    Ok(())
}

#[cfg(unix)]
/// A RAII guard to clean up a Unix socket file.
struct UnixSocketGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::error!("failed to remove socket file {:?}: {}", self.path, e);
            }
        }
    }
}

#[cfg(unix)]
/// Listen on a Unix socket and forward connections to an endpoint.
async fn connect_unix(args: ConnectUnixArgs) -> Result<()> {
    let socket_path = args.socket_path.clone();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![])
        .await
        .context("unable to bind endpoint")?;
    tracing::info!("unix listening on {:?}", socket_path);

    // Wait for our own endpoint to be ready before trying to connect.
    wait_online(&endpoint).await;

    // Remove existing socket file if it exists
    if let Err(e) = tokio::fs::remove_file(&socket_path).await {
        if e.kind() != io::ErrorKind::NotFound {
            bail!("failed to remove existing socket file: {}", e);
        }
    }

    let addr = dial_addr(&args.ticket, args.common.no_direct);
    tracing::info!("connecting to remote endpoint: {:?}", addr);
    let alpn = args.common.alpn()?;
    let streams = Streams::warm(
        &endpoint,
        addr.clone(),
        alpn,
        args.mux.plan().context("mux pool is disabled")?,
    )
    .await;
    tracing::info!("warm pool ready for {addr:?}");

    let unix_listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("failed to bind Unix socket at {socket_path:?}"))?;
    tracing::info!("bound local unix socket: {:?}", socket_path);

    let _guard = UnixSocketGuard {
        path: socket_path.clone(),
    };

    async fn handle_unix_accept(
        next: io::Result<(UnixStream, tokio::net::unix::SocketAddr)>,
        streams: Arc<Streams>,
        handshake: bool,
        idle: Option<Duration>,
    ) -> Result<()> {
        tracing::trace!("handling new local connection");
        let (unix_stream, unix_addr) = next.context("error accepting unix connection")?;
        let (unix_recv, unix_send) = unix_stream.into_split();
        tracing::trace!("got unix connection from {:?}", unix_addr);

        let (mut endpoint_send, endpoint_recv, lease) =
            streams.open().await.context("error opening bidi stream")?;

        // send the handshake unless we are using a custom alpn
        // when using a custom alpn, everything is up to the user
        if handshake {
            endpoint_send
                .write_all(&dumbpipe::HANDSHAKE)
                .await
                .context("failed to write handshake")?;
        }

        Connection::new(
            unix_recv,
            unix_send,
            endpoint_recv,
            endpoint_send,
            idle,
            Some(lease),
            None,
        )
        .forward()
        .await?;
        Ok(())
    }

    let streams = Arc::new(streams);
    tracing::info!("entering accept loop");
    loop {
        // also wait for ctrl-c here so we can use it before accepting a connection
        let shutdown = shutdown_token();
        let next = tokio::select! {
            stream = unix_listener.accept() => stream,
            _ = shutdown.cancelled() => {
                eprintln!("got ctrl-c, exiting");
                break;
            }
        };
        tracing::trace!("accepted a local connection");
        let streams = streams.clone();
        let handshake = !args.common.is_custom_alpn();
        let idle = args.common.idle_timeout();
        tokio::spawn(async move {
            if let Err(cause) = handle_unix_accept(next, streams, handshake, idle).await {
                // log error at warn level
                //
                // we should know about it, but it's not fatal
                tracing::warn!("error handling connection: {cause:#}");
            }
        });
    }

    endpoint.close().await;
    Ok(())
}

async fn generate_ticket() -> Result<()> {
    let secret_key = get_or_create_secret()?;
    let public_key = secret_key.public();
    let addr = NodeAddr::new(public_key);
    let ticket = NodeTicket::new(addr);
    println!("{}", ticket);
    Ok(())
}

async fn save_ticket() -> Result<()> {
    let secret_key = new_secret();
    write_secret_file(&secret_key)?;
    let public_key = secret_key.public();
    let addr = NodeAddr::new(public_key);
    let ticket = NodeTicket::new(addr);
    println!("{}", ticket);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::builder()
        .file_name("/tmp/dpt/dhat-dumbpipe.json")
        .trim_backtraces(None)
        .build();
    #[cfg(feature = "dhat-heap")]
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let s = dhat::HeapStats::get();
            println!("HEAP total_bytes={} curr_bytes={} curr_blocks={}", s.total_bytes, s.curr_bytes, s.curr_blocks);
        }
    });
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let res = match args.command {
        Commands::GenerateTicket => generate_ticket().await,
        Commands::SaveTicket => save_ticket().await,
        Commands::Listen(args) => listen_stdio(args).await,
        Commands::ListenTcp(args) => listen_tcp(args).await,
        Commands::ListenUdp(args) => listen_udp(args).await,
        Commands::ListenNet(args) => listen_net(args).await,
        Commands::Connect(args) => connect_stdio(args).await,
        Commands::ConnectTcp(args) => connect_tcp(args).await,
        #[cfg(unix)]
        Commands::ListenUnix(args) => listen_unix(args).await,
        #[cfg(unix)]
        Commands::ConnectUnix(args) => connect_unix(args).await,
        Commands::ConnectUdp(args) => connect_udp(args).await,
        Commands::ConnectNet(args) => connect_net(args).await,
    };
    match res {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1)
        }
    }
}

/// Listen on a magicsocket and forward incoming connections to a UDP socket.
async fn listen_udp(args: ListenUdpArgs) -> Result<()> {
    let backend = match args.host.to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => bail!("invalid host string {}: {}", args.host, e),
    };
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    wait_online(&endpoint).await;
    let node_addr = endpoint.node_addr().await?;
    let mut short = node_addr.clone();
    let ticket = NodeTicket::new(node_addr);
    short.direct_addresses.clear();
    let short = NodeTicket::new(short);

    eprintln!("Forwarding incoming datagrams to UDP '{}'.", args.host);
    eprintln!("To connect, use e.g.:");
    eprintln!("dumbpipe connect-udp --addr 0.0.0.0:0 {ticket}");
    if args.common.verbose > 0 {
        eprintln!(
            "or:
dumbpipe connect-udp --addr 0.0.0.0:0 {short}"
        );
    }

    let ttl = Duration::from_secs(args.peer_ttl);
    let shutdown = shutdown_token();
    let serving = Datagrams::serve(&endpoint, move |link| {
        let backend = backend.clone();
        async move {
            if let Err(cause) = serve_datagram_peers(link, backend, ttl).await {
                tracing::warn!("error serving datagrams: {cause:#}");
            }
        }
    });
    select! {
        res = serving => res?,
        _ = shutdown.cancelled() => eprintln!("got ctrl-c, exiting"),
    }
    endpoint.close().await;
    Ok(())
}

/// One local UDP socket per client peer, because replies from the backend can
/// only be told apart by the port they arrive on. The socket is thin state: no
/// stream, no connection, and it is reaped after `ttl` of silence.
/// A client peer's local UDP socket and the task draining replies from it.
struct DatagramPeer {
    socket: Arc<tokio::net::UdpSocket>,
    task: tokio::task::AbortHandle,
}

async fn serve_datagram_peers(
    link: Datagrams,
    backend: Vec<SocketAddr>,
    ttl: Duration,
) -> Result<()> {
    type Peers = Arc<tokio::sync::Mutex<HashMap<SocketAddr, DatagramPeer>>>;
    let peers: Peers = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let result = loop {
        let frame = match link.recv().await {
            Ok(frame) => frame,
            Err(cause) => break Err(cause),
        };
        let existing = {
            let peers = peers.lock().await;
            peers.get(&frame.peer).map(|peer| peer.socket.clone())
        };
        let socket = match existing {
            Some(socket) => socket,
            None => {
                let socket = Arc::new(
                    tokio::net::UdpSocket::bind("0.0.0.0:0")
                        .await
                        .context("bind udp socket")?,
                );
                socket
                    .connect(backend.as_slice())
                    .await
                    .context("udp connect")?;
                tracing::info!(
                    "new datagram peer {} on {:?}",
                    frame.peer,
                    socket.local_addr()
                );
                let task = spawn_datagram_replies(
                    link.clone(),
                    frame.peer,
                    socket.clone(),
                    peers.clone(),
                    ttl,
                );
                peers.lock().await.insert(
                    frame.peer,
                    DatagramPeer {
                        socket: socket.clone(),
                        task,
                    },
                );
                socket
            }
        };
        if let Err(cause) = socket.send(&frame.payload).await {
            tracing::debug!("error sending to backend for {}: {cause}", frame.peer);
        } else {
            tracing::debug!(
                "forwarded {} bytes to backend for {}",
                frame.payload.len(),
                frame.peer
            );
        }
    };
    // Nothing may outlive the connection: abort every reply task instead of
    // letting them hold their sockets and buffers until the peer TTL expires.
    let drained: Vec<DatagramPeer> = peers.lock().await.drain().map(|(_, peer)| peer).collect();
    for peer in drained {
        peer.task.abort();
    }
    result
}

fn spawn_datagram_replies(
    link: Datagrams,
    peer: SocketAddr,
    socket: Arc<tokio::net::UdpSocket>,
    peers: Arc<tokio::sync::Mutex<HashMap<SocketAddr, DatagramPeer>>>,
    ttl: Duration,
) -> tokio::task::AbortHandle {
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match timeout(ttl, socket.recv(&mut buf)).await {
                Ok(Ok(len)) => {
                    let sent = link.send(peer, &buf[..len]);
                    tracing::debug!("reply {len} bytes to {peer}: {sent}");
                }
                Ok(Err(cause)) => {
                    tracing::debug!("udp socket for {peer} failed: {cause}");
                    break;
                }
                Err(_) => break,
            }
        }
        peers.lock().await.remove(&peer);
        tracing::info!("datagram peer {peer} expired");
    });
    handle.abort_handle()
}

async fn connect_udp(args: ConnectUdpArgs) -> Result<()> {
    let addrs = args
        .addr
        .to_socket_addrs()
        .context(format!("invalid host string {}", args.addr))?;
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    let socket = Arc::new(
        tokio::net::UdpSocket::bind(addrs.as_slice())
            .await
            .context("bind udp socket")?,
    );
    let local_addr = socket
        .local_addr()
        .context("failed to get local udp address")?;
    eprintln!("UDP listening on {}", local_addr);

    let addr = args.ticket.node_addr().clone();
    let remote_node_id = addr.node_id;
    let link = Datagrams::dial(&endpoint, addr, args.common.alpn()?)
        .await
        .with_context(|| format!("connect to {remote_node_id}"))?;
    tracing::info!(
        "datagram link to {remote_node_id} ready, {} byte payloads",
        link.limit()
    );

    let mut buf = vec![0u8; 65536];
    let shutdown = shutdown_token();
    loop {
        select! {
            res = socket.recv_from(&mut buf) => {
                let (len, peer) = res.context("recv udp")?;
                let sent = link.send(peer, &buf[..len]);
                tracing::debug!("local {len} bytes from {peer} forwarded: {sent}");
            }
            res = link.recv() => {
                let frame = res?;
                tracing::debug!("frame {} bytes for {} arrived", frame.payload.len(), frame.peer);
                socket
                    .send_to(&frame.payload, frame.peer)
                    .await
                    .with_context(|| format!("send udp to {}", frame.peer))?;
            }
            _ = shutdown.cancelled() => break,
        }
    }
    endpoint.close().await;
    Ok(())
}

/// Forward TCP and UDP to one peer: same endpoint, same ticket, same pool.
async fn connect_net(args: ConnectNetArgs) -> Result<()> {
    let (tcp_host, udp_host) = args.addresses()?;
    let tcp_addrs = tcp_host
        .to_socket_addrs()
        .with_context(|| format!("invalid tcp host string {tcp_host}"))?
        .collect::<Vec<_>>();
    let udp_addrs = udp_host
        .to_socket_addrs()
        .with_context(|| format!("invalid udp host string {udp_host}"))?
        .collect::<Vec<_>>();
    let secret_key = get_or_create_secret()?;
    let alpn = args.common.alpn()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![alpn.clone()])
        .await
        .context("unable to bind endpoint")?;
    wait_online(&endpoint).await;

    let addr = dial_addr(&args.ticket, args.common.no_direct);
    let remote_node_id = addr.node_id;
    let handshake = !args.common.is_custom_alpn();
    let idle = args.common.idle_timeout();

    let mut listeners = Vec::new();
    for addr in tcp_addrs {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!("tcp listening on {}", addr);
                listeners.push(listener);
            }
            Err(cause) => tracing::warn!("error binding tcp socket to {}: {}", addr, cause),
        }
    }
    if listeners.is_empty() {
        bail!("no tcp address bound for {tcp_host}");
    }
    eprintln!(
        "TCP listening on {}",
        listeners[0].local_addr().context("tcp local address")?
    );

    let socket = Arc::new(
        tokio::net::UdpSocket::bind(udp_addrs.as_slice())
            .await
            .context("bind udp socket")?,
    );
    eprintln!(
        "UDP listening on {}",
        socket.local_addr().context("udp local address")?
    );

    let streams = match args.mux.plan() {
        Some(plan) => Some(Arc::new(
            Streams::warm(&endpoint, addr.clone(), alpn.clone(), plan).await,
        )),
        None => None,
    };

    let link = Datagrams::dial(&endpoint, addr.clone(), alpn.clone())
        .await
        .with_context(|| format!("connect datagrams to {remote_node_id}"))?;
    tracing::info!(
        "datagram link to {remote_node_id} ready, {} byte payloads",
        link.limit()
    );
    tokio::spawn(forward_local_datagrams(link, socket));

    for listener in listeners {
        let endpoint = endpoint.clone();
        let addr = addr.clone();
        let alpn = alpn.clone();
        let streams = streams.clone();
        tokio::spawn(async move {
            loop {
                let next = listener.accept().await;
                let endpoint = endpoint.clone();
                let addr = addr.clone();
                let alpn = alpn.clone();
                let streams = streams.clone();
                tokio::spawn(async move {
                    if let Err(cause) =
                        open_tcp_channel(next, addr, endpoint, streams, handshake, &alpn, idle)
                            .await
                    {
                        tracing::warn!("error handling connection: {cause:#}");
                    }
                });
            }
        });
    }

    shutdown_token().cancelled().await;
    eprintln!("got ctrl-c, exiting");
    endpoint.close().await;
    Ok(())
}

/// One accepted local TCP connection, carried by a pooled or a fresh stream.
async fn open_tcp_channel(
    next: io::Result<(tokio::net::TcpStream, SocketAddr)>,
    addr: NodeAddr,
    endpoint: Endpoint,
    streams: Option<Arc<Streams>>,
    handshake: bool,
    alpn: &[u8],
    idle: Option<Duration>,
) -> Result<()> {
    let (tcp_stream, tcp_addr) = next.context("error accepting tcp connection")?;
    let (tcp_recv, tcp_send) = tcp_stream.into_split();
    tracing::info!("got tcp connection from {}", tcp_addr);
    let remote_endpoint_id = addr.node_id;
    let (mut endpoint_send, endpoint_recv, lease, owned) = match &streams {
        Some(streams) => {
            let (send, recv, lease) = streams
                .open()
                .await
                .with_context(|| format!("error opening a stream to {remote_endpoint_id}"))?;
            (send, recv, Some(lease), None)
        }
        None => {
            let connection = endpoint
                .connect(addr, alpn)
                .await
                .with_context(|| format!("error connecting to {remote_endpoint_id}"))?;
            let (send, recv) = connection
                .open_bi()
                .await
                .with_context(|| format!("error opening bidi stream to {remote_endpoint_id}"))?;
            (send, recv, None, Some(connection))
        }
    };
    if handshake {
        endpoint_send
            .write_all(&dumbpipe::HANDSHAKE)
            .await
            .context("failed to write handshake")?;
    }
    Connection::new(
        tcp_recv,
        tcp_send,
        endpoint_recv,
        endpoint_send,
        idle,
        lease,
        owned,
    )
    .forward()
    .await?;
    Ok(())
}

/// Local UDP socket <-> datagram link. Datagrams carry the peer address, so
/// several local sockets share one link without extra state.
async fn forward_local_datagrams(link: Datagrams, socket: Arc<tokio::net::UdpSocket>) {
    let mut buf = vec![0u8; 65536];
    loop {
        select! {
            res = socket.recv_from(&mut buf) => match res {
                Ok((len, peer)) => {
                    let sent = link.send(peer, &buf[..len]);
                    tracing::debug!("local {len} bytes from {peer} forwarded: {sent}");
                }
                Err(cause) => {
                    tracing::debug!("local udp socket failed: {cause}");
                    break;
                }
            },
            res = link.recv() => match res {
                Ok(frame) => {
                    if let Err(cause) = socket.send_to(&frame.payload, frame.peer).await {
                        tracing::debug!("error sending udp to {}: {cause}", frame.peer);
                    }
                }
                Err(cause) => {
                    tracing::debug!("datagram link closed: {cause:#}");
                    break;
                }
            },
        }
    }
}

/// Listen on one endpoint and forward TCP and datagrams at once.
async fn listen_net(args: ListenNetArgs) -> Result<()> {
    let (tcp_host, udp_host) = args.addresses()?;
    let tcp_addrs = match tcp_host.to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => bail!("invalid tcp host string {tcp_host}: {e}"),
    };
    let udp_addrs = match udp_host.to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => bail!("invalid udp host string {udp_host}: {e}"),
    };
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    wait_online(&endpoint).await;
    let addr = endpoint_addr(&endpoint, args.common.no_direct);
    let short = create_short_ticket(&addr);
    let ticket = NodeTicket::new(addr);

    eprintln!("Forwarding tcp and datagrams to '{tcp_host}'.");
    eprintln!("To connect, use e.g.:");
    eprintln!("dumbpipe connect-net --addr 127.0.0.1:1080 {ticket}");
    if args.common.verbose > 0 {
        eprintln!(
            "or:
dumbpipe connect-net --addr 127.0.0.1:1080 {short}"
        );
    }

    let handshake = !args.common.is_custom_alpn();
    let idle = args.common.idle_timeout();
    let ttl = Duration::from_secs(args.peer_ttl);
    let shutdown = shutdown_token();
    let conn_idle = args.common.conn_idle();

    // One accept loop: a connection may carry streams, datagrams, or both, so
    // it is served as a whole instead of racing a second accept loop for it.
    loop {
        let incoming = select! {
            incoming = endpoint.accept() => incoming,
            _ = shutdown.cancelled() => {
                eprintln!("got ctrl-c, exiting");
                break;
            }
        };
        let Some(incoming) = incoming else { break };
        let tcp_addrs = tcp_addrs.clone();
        let udp_addrs = udp_addrs.clone();
        tokio::spawn(async move {
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(cause) => {
                    tracing::warn!("error accepting connection: {cause:#}");
                    return;
                }
            };
            let remote = connection.remote_node_id();
            tracing::info!("got connection from {remote:?}");
            ConnectionWatchdog::spawn(connection.clone(), conn_idle);
            match Datagrams::from_connection(connection.clone()) {
                Ok(link) => {
                    let closed = connection.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            res = serve_datagram_peers(link, udp_addrs, ttl) => {
                                if let Err(cause) = res {
                                    tracing::warn!("error serving datagrams: {cause:#}");
                                }
                            }
                            _ = closed.closed() => {
                                tracing::debug!("connection closed, datagram peers stopped");
                            }
                        }
                    });
                }
                Err(cause) => tracing::debug!("no datagrams on this connection: {cause:#}"),
            }
            loop {
                let (s, r) = match connection.accept_bi().await {
                    Ok(stream) => stream,
                    Err(cause) => {
                        tracing::debug!("connection closed: {cause}");
                        break;
                    }
                };
                let addrs = tcp_addrs.clone();
                tokio::spawn(async move {
                    if let Err(cause) = forward_endpoint_stream(s, r, addrs, handshake, idle).await
                    {
                        tracing::warn!("error handling tcp stream: {cause:#}");
                    }
                });
            }
        });
    }
    endpoint.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_alpn() {
        assert_eq!(parse_alpn("utf8:foo").unwrap(), b"foo");
        assert_eq!(parse_alpn("666f6f").unwrap(), b"foo");
    }

    #[test]
    fn net_takes_one_address_or_two() {
        use clap::CommandFactory;
        Args::command().debug_assert();
        let secret = SecretKey::generate(rand::rngs::OsRng);
        let ticket = NodeTicket::new(NodeAddr::new(secret.public())).to_string();

        let parsed = Args::try_parse_from([
            "dumbpipe",
            "connect-net",
            "--addr",
            "127.0.0.1:1085",
            &ticket,
        ])
        .unwrap();
        let Commands::ConnectNet(args) = parsed.command else {
            panic!("not connect-net");
        };
        assert_eq!(
            args.addresses().unwrap(),
            ("127.0.0.1:1085".into(), "127.0.0.1:1085".into())
        );

        let parsed = Args::try_parse_from([
            "dumbpipe",
            "connect-net",
            "--tcp-addr",
            "127.0.0.1:1",
            "--udp-addr",
            "127.0.0.1:2",
            &ticket,
        ])
        .unwrap();
        let Commands::ConnectNet(args) = parsed.command else {
            panic!("not connect-net");
        };
        assert_eq!(
            args.addresses().unwrap(),
            ("127.0.0.1:1".into(), "127.0.0.1:2".into())
        );

        assert!(
            Args::try_parse_from([
                "dumbpipe",
                "connect-net",
                "--tcp-addr",
                "127.0.0.1:1",
                &ticket
            ])
            .is_err(),
            "a lone --tcp-addr is rejected"
        );
        assert!(
            Args::try_parse_from([
                "dumbpipe",
                "connect-net",
                "--addr",
                "127.0.0.1:3",
                "--tcp-addr",
                "127.0.0.1:1",
                &ticket,
            ])
            .is_err(),
            "--addr and --tcp-addr are mutually exclusive"
        );
    }

    #[test]
    fn keepalive_defaults_to_ten_and_zero_disables() {
        use clap::CommandFactory;
        Args::command().debug_assert();
        let secret = SecretKey::generate(rand::rngs::OsRng);
        let ticket = NodeTicket::new(NodeAddr::new(secret.public())).to_string();
        let keepalive = |extra: &[&str]| {
            let mut line = vec!["dumbpipe", "connect-tcp", "--addr", "127.0.0.1:1"];
            line.extend_from_slice(extra);
            line.push(&ticket);
            let Commands::ConnectTcp(args) = Args::try_parse_from(line).unwrap().command else {
                panic!("not connect-tcp");
            };
            args.mux.plan().unwrap().keepalive
        };
        assert_eq!(keepalive(&[]), Some(Duration::from_secs(10)));
        assert_eq!(keepalive(&["--keepalive", "0"]), None);
        assert_eq!(
            keepalive(&["--keepalive", "7"]),
            Some(Duration::from_secs(7))
        );
    }

    #[test]
    fn conn_idle_defaults_to_thirty_and_zero_disables() {
        use clap::CommandFactory;
        Args::command().debug_assert();
        let secret = SecretKey::generate(rand::rngs::OsRng);
        let ticket = NodeTicket::new(NodeAddr::new(secret.public())).to_string();
        let conn_idle = |extra: &[&str]| {
            let mut line = vec!["dumbpipe", "listen-net", "--host", "127.0.0.1:1"];
            line.extend_from_slice(extra);
            let Commands::ListenNet(args) = Args::try_parse_from(line).unwrap().command else {
                panic!("not listen-net");
            };
            args.common.conn_idle()
        };
        assert_eq!(conn_idle(&[]), Some(Duration::from_secs(30)));
        assert_eq!(conn_idle(&["--conn-idle", "0"]), None);
        assert_eq!(
            conn_idle(&["--conn-idle", "5"]),
            Some(Duration::from_secs(5))
        );
        let _ = ticket;
    }

    #[test]
    fn idle_timeout_is_optional() {
        let mut args = CommonArgs {
            ipv4_addr: None,
            ipv6_addr: None,
            custom_alpn: None,
            relay: None,
            dns_servers: Vec::new(),
            no_direct: false,
            verbose: 0,
            idle_timeout: 0,
            conn_idle: 0,
        };
        assert_eq!(args.idle_timeout(), None);
        assert_eq!(args.conn_idle(), None);
        args.conn_idle = 11;
        assert_eq!(args.conn_idle(), Some(Duration::from_secs(11)));
        args.idle_timeout = 7;
        assert_eq!(args.idle_timeout(), Some(Duration::from_secs(7)));
    }

    #[tokio::test]
    async fn copy_watched_calls_the_hook() {
        use std::sync::atomic::AtomicUsize;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        let producer = tokio::spawn(async move {
            writer.write_all(b"hello").await.unwrap();
        });
        let hits = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let seen = bytes.clone();
        let hook = move |read: u64| {
            counter.fetch_add(1, Ordering::Relaxed);
            seen.fetch_add(read as usize, Ordering::Relaxed);
        };
        let mut sink = tokio::io::sink();
        let copied = copy_watched(&mut reader, &mut sink, &hook).await.unwrap();
        producer.await.unwrap();
        assert_eq!(copied, 5);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(bytes.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn watch_idle_cancels_silent_connection() {
        let watch = Arc::new(IdleWatch::new());
        let token = CancellationToken::new();
        let watchdog = tokio::spawn(watch_idle(watch, Duration::from_millis(100), token.clone()));
        tokio::time::timeout(Duration::from_secs(2), token.cancelled())
            .await
            .expect("idle connection was not cancelled");
        watchdog.await.unwrap();
    }

    #[tokio::test]
    async fn watch_idle_keeps_active_connection() {
        let watch = Arc::new(IdleWatch::new());
        let token = CancellationToken::new();
        let watchdog = tokio::spawn(watch_idle(
            watch.clone(),
            Duration::from_millis(100),
            token.clone(),
        ));
        for _ in 0..15 {
            watch.touch();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!token.is_cancelled(), "active connection was cancelled");
        }
        token.cancel();
        watchdog.await.unwrap();
    }
}
