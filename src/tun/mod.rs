//! The local UDP-over-TCP shim ("obfuscation layer").
//!
//! Surge's WireGuard peer points at a loopback UDP port owned by this module.
//! Every datagram is wrapped in a u16 big-endian length prefix and sent over a
//! single TCP connection to a Mullvad relay's tcp2udp listener (ports 443, 80,
//! 5001). Downlink frames are unwrapped and routed back to the UDP peer that
//! owns the WireGuard session index.
//!
//! Redesign relative to the Python `Udp2Tcp` (audit D4-D8):
//! - The UDP pump never touches TCP. It enqueues into a bounded channel; when
//!   the channel is full the datagram is dropped, which is UDP semantics, and
//!   counted. The Python loop called `sendall` inline with no timeout, so a
//!   relay that stopped reading froze the whole tunnel (D4).
//! - A dedicated writer thread owns the TCP write half and uses a write
//!   timeout. A timed-out write leaves a half-written frame, so the connection
//!   is always torn down, never reused.
//! - Reconnection happens on the supervisor thread, off the packet path (D5:
//!   Python redialled inline, blocking up to 24 s). Ports rotate exactly as
//!   before; dial failures back off 0.2 s -> 5 s.
//! - A reader thread per connection uses a read timeout so shutdown is prompt;
//!   a generation counter keeps stale readers from routing packets.
//! - Zero-length frames are rejected, not forwarded (D6).
//! - TCP keepalive is tuned to 60 s idle instead of the OS default of hours
//!   (D7). All counters are atomics (D8).
//!
//! Known limitation (D12, inherent to the technique): one TCP connection carries
//! all datagrams, so TCP head-of-line blocking applies to loss-tolerant traffic.

pub mod framing;
pub mod peers;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::{log, Error, Result};
use peers::PeerTable;

/// How often the timed loops wake up to check the stop flag.
const TICK: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub relay: IpAddr,
    /// Tried in order; the successful port becomes the next starting point.
    pub tcp_ports: Vec<u16>,
    pub connect_timeout: Duration,
    pub write_timeout: Duration,
    /// Close an idle TCP connection after this long without downlink traffic.
    /// `Duration::ZERO` disables. The redial then waits for the next datagram.
    pub idle_reconnect: Duration,
    /// Bounded uplink queue. Full queue = drop the datagram (UDP semantics).
    pub queue_capacity: usize,
    pub verbose: bool,
}

impl Config {
    pub fn new(listen: SocketAddr, relay: IpAddr, tcp_ports: Vec<u16>) -> Result<Self> {
        if tcp_ports.is_empty() {
            return Err(Error::user("at least one TCP port is required"));
        }
        Ok(Self {
            listen,
            relay,
            tcp_ports,
            connect_timeout: Duration::from_secs(8),
            write_timeout: Duration::from_secs(8),
            idle_reconnect: Duration::ZERO,
            queue_capacity: 256,
            verbose: true,
        })
    }
}

#[derive(Default)]
pub struct Stats {
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub reconnects: AtomicU64,
    pub failures: AtomicU64,
    pub dropped: AtomicU64,
    pub bad_frames: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub up: u64,
    pub down: u64,
    pub reconnects: u64,
    pub failures: u64,
    pub dropped: u64,
    pub bad_frames: u64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            bad_frames: self.bad_frames.load(Ordering::Relaxed),
        }
    }
}

struct Shared {
    stop: AtomicBool,
    stats: Stats,
    peers: Mutex<PeerTable>,
    udp: UdpSocket,
    /// Set by the reader when its connection ends; the writer acts on it.
    conn_dead: AtomicBool,
    generation: AtomicU64,
    /// Milliseconds since `started` of the last downlink frame.
    last_rx_ms: AtomicU64,
    started: Instant,
    verbose: bool,
}

impl Shared {
    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
    fn say(&self, msg: impl std::fmt::Display) {
        if self.verbose {
            log::info(format!("[udp2tcp] {msg}"));
        }
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Stops a shim whose `Handle` is owned by `serve()` on another thread.
#[derive(Clone)]
pub struct Stopper(Arc<Shared>);

impl Stopper {
    pub fn stop(&self) {
        self.0.stop.store(true, Ordering::SeqCst);
    }
}

/// A running shim. Dropping the handle stops it and joins its threads.
pub struct Handle {
    shared: Arc<Shared>,
    local: SocketAddr,
    pump: Option<JoinHandle<()>>,
    supervisor: Option<JoinHandle<()>>,
}

impl Handle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn stats(&self) -> StatsSnapshot {
        self.shared.stats.snapshot()
    }

    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
    }

    /// A clone that can stop a thread which owns the `Handle` (see `serve`).
    pub fn stopper(&self) -> Stopper {
        Stopper(Arc::clone(&self.shared))
    }

    /// Stop and wait for the threads. Bounded by the loop tick plus any dial
    /// already in flight (at most `connect_timeout`).
    pub fn wait(mut self) -> Result<()> {
        self.stop();
        self.join_threads()
    }

    /// Serve in the foreground until `stop()` is called or a worker dies.
    ///
    /// `wait()` *stops* the shim - `bridge` called it one instruction after
    /// the socket was bound, so the process logged "listening", exited 0, and
    /// launchd's KeepAlive respawned it every 10 s while nothing was ever
    /// bound. That is the `last exit code = 0` / `job state = exited` the user
    /// saw, and why Surge and `verify` were refused on udp/51820 (field
    /// report, 2026-12-24 10:10).
    pub fn serve(mut self) -> Result<()> {
        loop {
            if self.shared.stopped() {
                return self.join_threads();
            }
            let dead = [self.pump.as_ref(), self.supervisor.as_ref()]
                .into_iter()
                .flatten()
                .any(|h| h.is_finished());
            if dead {
                self.stop();
                let _ = self.join_threads();
                return Err(Error::context("a shim thread exited on its own"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn join_threads(&mut self) -> Result<()> {
        for h in [self.pump.take(), self.supervisor.take()]
            .into_iter()
            .flatten()
        {
            h.join()
                .map_err(|_| Error::context("shim thread panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.stop();
        let _ = self.join_threads();
    }
}

/// Bind the UDP socket and start the pump + supervisor threads.
pub fn start(config: Config) -> Result<Handle> {
    if config.tcp_ports.is_empty() {
        return Err(Error::user("at least one TCP port is required"));
    }
    if config.queue_capacity == 0 {
        return Err(Error::user("queue capacity must be at least 1"));
    }
    let domain = if config.listen.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&config.listen.into())?;
    let udp: UdpSocket = sock.into();
    udp.set_read_timeout(Some(TICK))?;
    let local = udp.local_addr()?;

    let (tx, rx) = sync_channel::<Vec<u8>>(config.queue_capacity);
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        stats: Stats::default(),
        peers: Mutex::new(PeerTable::new()),
        udp,
        conn_dead: AtomicBool::new(false),
        generation: AtomicU64::new(0),
        last_rx_ms: AtomicU64::new(0),
        started: Instant::now(),
        verbose: config.verbose,
    });
    shared.say(format!(
        "listening on udp://{local} -> tcp://{}:{}",
        config.relay,
        config
            .tcp_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("/")
    ));

    let pump = {
        let shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("udp2tcp-pump".into())
            .spawn(move || pump_loop(shared, tx))?
    };
    let supervisor = {
        let shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("udp2tcp-sup".into())
            .spawn(move || supervisor_loop(shared, config, rx))?
    };
    Ok(Handle {
        shared,
        local,
        pump: Some(pump),
        supervisor: Some(supervisor),
    })
}

/// UDP -> bounded channel. Never blocks on TCP; drops when the queue is full.
fn pump_loop(shared: Arc<Shared>, tx: std::sync::mpsc::SyncSender<Vec<u8>>) {
    let mut buf = [0u8; 65536];
    while !shared.stopped() {
        let (n, addr) = match shared.udp.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => {
                if !shared.stopped() {
                    shared.say(format!("UDP receive failed: {e}"));
                }
                break;
            }
        };
        if n == 0 {
            continue; // empty datagrams are meaningless for WireGuard
        }
        let data = &buf[..n];
        lock(&shared.peers).learn(data, addr);
        match tx.try_send(data.to_vec()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                shared.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => break,
        }
    }
}

/// Owns the connection lifecycle: dial, spawn reader, write frames, tear down,
/// redial. All blocking TCP work happens here, never on the UDP path.
fn supervisor_loop(shared: Arc<Shared>, config: Config, rx: Receiver<Vec<u8>>) {
    let mut port_idx = 0usize;
    let mut backoff = Duration::from_millis(200);
    let mut frame_buf = Vec::with_capacity(2 + framing::MAX_FRAME);
    // After an idle close we wait for the next datagram before redialling,
    // like the Python "redial on next packet" behaviour.
    let mut lazy_dial = false;
    let mut pending: Option<Vec<u8>> = None;

    while !shared.stopped() {
        if lazy_dial && pending.is_none() {
            match rx.recv_timeout(TICK) {
                Ok(p) => pending = Some(p),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        let stream = match dial(&config, &mut port_idx, &shared) {
            Ok(s) => s,
            Err(e) => {
                shared.stats.failures.fetch_add(1, Ordering::Relaxed);
                shared.say(format!("{e}"));
                sleep_interruptible(&shared, backoff);
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        backoff = Duration::from_millis(200);
        lazy_dial = false;
        if let Err(e) = tune_tcp(&stream, &config) {
            shared.say(format!("socket setup failed: {e}"));
            let _ = stream.shutdown(std::net::Shutdown::Both);
            continue;
        }
        let port = stream.peer_addr().map(|a| a.port()).unwrap_or(0);
        shared.say(format!("TCP up -> {}:{port}", config.relay));

        let gen = shared.generation.fetch_add(1, Ordering::SeqCst) + 1;
        shared.conn_dead.store(false, Ordering::SeqCst);
        shared
            .last_rx_ms
            .store(shared.elapsed_ms(), Ordering::SeqCst);
        let reader = match stream.try_clone() {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(TICK));
                let shared2 = Arc::clone(&shared);
                std::thread::Builder::new()
                    .name(format!("udp2tcp-rd{gen}"))
                    .spawn(move || reader_loop(s, gen, shared2))
                    .ok()
            }
            Err(_) => None,
        };

        // Writer loop.
        let mut idle_close = false;
        if let Some(p) = pending.take() {
            if write_frame(&stream, &p, &mut frame_buf, &shared).is_err() {
                // fall through to teardown; the datagram is lost like any
                // datagram during a connection failure
            }
        }
        while !shared.stopped() && !shared.conn_dead.load(Ordering::SeqCst) {
            if !config.idle_reconnect.is_zero() {
                let idle_ms = shared.elapsed_ms() - shared.last_rx_ms.load(Ordering::SeqCst);
                if idle_ms > config.idle_reconnect.as_millis() as u64 {
                    shared.say("idle timeout; closing TCP until the next packet");
                    idle_close = true;
                    break;
                }
            }
            match rx.recv_timeout(TICK) {
                Ok(payload) => {
                    if write_frame(&stream, &payload, &mut frame_buf, &shared).is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    shared.stop.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }

        let _ = stream.shutdown(std::net::Shutdown::Both);
        if let Some(h) = reader {
            let _ = h.join();
        }
        shared.stats.reconnects.fetch_add(1, Ordering::Relaxed);
        lazy_dial = idle_close;
    }
    shared.say("stopped");
}

/// Write one length-prefixed datagram. Any failure (including a write timeout,
/// which leaves a partial frame on the wire) kills the connection.
fn write_frame(
    stream: &TcpStream,
    payload: &[u8],
    frame_buf: &mut Vec<u8>,
    shared: &Shared,
) -> Result<()> {
    if let Err(e) = framing::encode(payload, frame_buf) {
        shared.stats.dropped.fetch_add(1, Ordering::Relaxed);
        shared.say(format!("uplink datagram rejected: {e}"));
        return Ok(()); // bad datagram, healthy connection: keep going
    }
    let mut w = stream; // Write is implemented for &TcpStream
    match w.write_all(frame_buf) {
        Ok(()) => {
            shared.stats.up.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Err(e) => {
            shared.say(format!("send failed: {e}"));
            Err(Error::with_source("TCP write failed", e))
        }
    }
}

fn dial(config: &Config, port_idx: &mut usize, shared: &Shared) -> Result<TcpStream> {
    let mut last: Option<std::io::Error> = None;
    for attempt in 0..config.tcp_ports.len() {
        if shared.stopped() {
            return Err(Error::user("stopped"));
        }
        let i = (*port_idx + attempt) % config.tcp_ports.len();
        let addr = SocketAddr::new(config.relay, config.tcp_ports[i]);
        match TcpStream::connect_timeout(&addr, config.connect_timeout) {
            Ok(s) => {
                *port_idx = i;
                return Ok(s);
            }
            Err(e) => {
                shared.say(format!("TCP {addr} failed: {e}"));
                last = Some(e);
            }
        }
    }
    Err(Error::user(format!(
        "all TCP ports failed ({})",
        last.map(|e| e.to_string())
            .unwrap_or_else(|| "no ports".into())
    )))
}

fn tune_tcp(stream: &TcpStream, config: &Config) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    let s = socket2::SockRef::from(stream);
    s.set_keepalive(true)?;
    // Probe after 60 s idle instead of the OS default (macOS: 2 h). WireGuard
    // keepalives usually keep the path busy; this covers a silent NAT drop.
    let _ = s.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(Duration::from_secs(60)));
    Ok(())
}

/// TCP -> UDP. Exits on EOF, error, stop, or a newer generation.
fn reader_loop(mut stream: TcpStream, gen: u64, shared: Arc<Shared>) {
    let mut dec = framing::Decoder::new();
    let mut buf = [0u8; 16384];
    'reads: while !shared.stopped() && gen == shared.generation.load(Ordering::SeqCst) {
        let n = match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(_) => break,
        };
        dec.push(&buf[..n]);
        while let Some(frame) = dec.next_frame() {
            if gen != shared.generation.load(Ordering::SeqCst) {
                break 'reads;
            }
            let payload = match frame {
                Ok(p) => p,
                Err(_) => {
                    shared.stats.bad_frames.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            shared
                .last_rx_ms
                .store(shared.elapsed_ms(), Ordering::SeqCst);
            let addr = lock(&shared.peers).route(&payload);
            if let Some(addr) = addr {
                if shared.udp.send_to(&payload, addr).is_ok() {
                    shared.stats.down.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    if gen == shared.generation.load(Ordering::SeqCst) {
        shared.conn_dead.store(true, Ordering::SeqCst);
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn sleep_interruptible(shared: &Shared, total: Duration) {
    let step = Duration::from_millis(50);
    let mut left = total;
    while left > Duration::ZERO && !shared.stopped() {
        std::thread::sleep(step.min(left));
        left = left.saturating_sub(step);
    }
}
