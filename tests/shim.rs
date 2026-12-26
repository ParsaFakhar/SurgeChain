//! Loopback integration tests for the UDP-over-TCP shim: a fake tcp2udp
//! server on 127.0.0.1 exercises framing, partial reads, coalesced writes,
//! session routing, reconnection, idle close, overflow drops and shutdown.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use surgechain::tun::{self, Config};

fn read_frame(s: &mut TcpStream) -> Vec<u8> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).unwrap();
    let n = u16::from_be_bytes(hdr) as usize;
    let mut p = vec![0u8; n];
    s.read_exact(&mut p).unwrap();
    p
}

fn frame_bytes(p: &[u8]) -> Vec<u8> {
    let mut w = Vec::with_capacity(2 + p.len());
    w.extend_from_slice(&(p.len() as u16).to_be_bytes());
    w.extend_from_slice(p);
    w
}

fn write_frame(s: &mut TcpStream, p: &[u8]) {
    s.write_all(&frame_bytes(p)).unwrap();
}

fn client() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

fn cfg(relay: SocketAddr) -> Config {
    let mut c = Config::new(
        "127.0.0.1:0".parse().unwrap(),
        relay.ip(),
        vec![relay.port()],
    )
    .unwrap();
    c.connect_timeout = Duration::from_secs(2);
    c.write_timeout = Duration::from_secs(2);
    c.queue_capacity = 64;
    c.verbose = false;
    c
}

fn recv_payload(s: &UdpSocket) -> Vec<u8> {
    let mut buf = [0u8; 65536];
    let (n, _) = s.recv_from(&mut buf).unwrap();
    buf[..n].to_vec()
}

fn wait_for<F: Fn() -> bool>(deadline_ms: u64, f: F) -> bool {
    let start = Instant::now();
    while start.elapsed().as_millis() < deadline_ms as u128 {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    f()
}

#[test]
fn datagrams_roundtrip_through_the_shim() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let got = read_frame(&mut s);
        write_frame(&mut s, b"reply-from-relay");
        std::thread::sleep(Duration::from_millis(300));
        got
    });
    let shim = tun::start(cfg(addr)).unwrap();
    let c = client();
    c.send_to(b"hello-wireguard", shim.local_addr()).unwrap();
    assert_eq!(recv_payload(&c), b"reply-from-relay");
    assert!(
        wait_for(5000, || {
            let st = shim.stats();
            st.up >= 1 && st.down >= 1
        }),
        "{:?}",
        shim.stats()
    );
    shim.wait().unwrap();
    assert_eq!(server.join().unwrap(), b"hello-wireguard");
}

#[test]
fn split_and_coalesced_tcp_writes_reassemble_into_datagrams() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = read_frame(&mut s); // trigger
                                    // One frame delivered in three dribbled writes.
        let wire = frame_bytes(b"aaa");
        s.write_all(&wire[..1]).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        s.write_all(&wire[1..3]).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        s.write_all(&wire[3..]).unwrap();
        // Two frames coalesced into a single write.
        let mut two = frame_bytes(b"bbb");
        two.extend_from_slice(&frame_bytes(b"ccc"));
        s.write_all(&two).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    });
    let shim = tun::start(cfg(addr)).unwrap();
    let c = client();
    c.send_to(b"trigger", shim.local_addr()).unwrap();
    assert_eq!(recv_payload(&c), b"aaa");
    assert_eq!(recv_payload(&c), b"bbb");
    assert_eq!(recv_payload(&c), b"ccc");
    shim.wait().unwrap();
    server.join().unwrap();
}

#[test]
fn downlink_routes_by_session_index_not_last_sender() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut init_a = vec![0u8; 148];
    init_a[0] = 1;
    init_a[4..8].copy_from_slice(&111u32.to_le_bytes());
    let mut init_b = vec![0u8; 148];
    init_b[0] = 1;
    init_b[4..8].copy_from_slice(&222u32.to_le_bytes());
    let ia = init_a.clone();
    let ib = init_b.clone();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        assert_eq!(read_frame(&mut s), ia);
        assert_eq!(read_frame(&mut s), ib);
        let mut resp = vec![0u8; 92]; // type 2: receiver at 8..12
        resp[0] = 2;
        resp[8..12].copy_from_slice(&111u32.to_le_bytes());
        write_frame(&mut s, &resp);
        let mut tr = vec![0u8; 32]; // type 4: receiver at 4..8
        tr[0] = 4;
        tr[4..8].copy_from_slice(&222u32.to_le_bytes());
        write_frame(&mut s, &tr);
        let mut unknown = vec![0u8; 32];
        unknown[0] = 4;
        unknown[4..8].copy_from_slice(&999u32.to_le_bytes());
        write_frame(&mut s, &unknown);
        std::thread::sleep(Duration::from_millis(300));
    });
    let shim = tun::start(cfg(addr)).unwrap();
    let a = client();
    let b = client();
    a.send_to(&init_a, shim.local_addr()).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    b.send_to(&init_b, shim.local_addr()).unwrap();
    let got_a = recv_payload(&a);
    assert_eq!(got_a[0], 2, "response for index 111 must reach client A");
    let got_b1 = recv_payload(&b);
    assert_eq!(&got_b1[4..8], &222u32.to_le_bytes());
    let got_b2 = recv_payload(&b);
    assert_eq!(
        &got_b2[4..8],
        &999u32.to_le_bytes(),
        "unknown index falls back to last sender"
    );
    shim.wait().unwrap();
    server.join().unwrap();
}

#[test]
fn a_dropped_tcp_connection_is_redialled_transparently() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let first = read_frame(&mut s1);
        drop(s1); // relay closes the connection
        let (mut s2, _) = listener.accept().unwrap();
        let second = read_frame(&mut s2);
        write_frame(&mut s2, b"back-on-conn2");
        std::thread::sleep(Duration::from_millis(200));
        (first, second)
    });
    let shim = tun::start(cfg(addr)).unwrap();
    let c = client();
    c.send_to(b"first", shim.local_addr()).unwrap();
    assert!(
        wait_for(5000, || shim.stats().reconnects >= 1),
        "shim must notice the close and redial: {:?}",
        shim.stats()
    );
    c.send_to(b"second", shim.local_addr()).unwrap();
    assert_eq!(recv_payload(&c), b"back-on-conn2");
    shim.wait().unwrap();
    let (first, second) = server.join().unwrap();
    assert_eq!(first, b"first");
    assert_eq!(second, b"second");
}

#[test]
fn zero_length_frames_are_rejected_and_the_connection_survives() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = read_frame(&mut s);
        s.write_all(&[0u8, 0u8]).unwrap(); // zero-length frame
        write_frame(&mut s, b"valid");
        let again = read_frame(&mut s);
        write_frame(&mut s, b"still-alive");
        std::thread::sleep(Duration::from_millis(200));
        again
    });
    let shim = tun::start(cfg(addr)).unwrap();
    let c = client();
    c.send_to(b"trigger", shim.local_addr()).unwrap();
    assert_eq!(
        recv_payload(&c),
        b"valid",
        "the zero frame must not be forwarded"
    );
    c.send_to(b"again", shim.local_addr()).unwrap();
    assert_eq!(recv_payload(&c), b"still-alive");
    assert_eq!(shim.stats().bad_frames, 1);
    shim.wait().unwrap();
    assert_eq!(server.join().unwrap(), b"again");
}

#[test]
fn idle_close_waits_for_the_next_packet_before_redialling() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_frame(&mut s1);
        write_frame(&mut s1, b"r1");
        let mut b = [0u8; 1];
        assert_eq!(
            s1.read(&mut b).unwrap(),
            0,
            "shim must close the idle connection"
        );
        drop(s1);
        let (mut s2, _) = listener.accept().unwrap();
        let p = read_frame(&mut s2);
        write_frame(&mut s2, b"r2");
        std::thread::sleep(Duration::from_millis(200));
        p
    });
    let mut config = cfg(addr);
    config.idle_reconnect = Duration::from_millis(300);
    let shim = tun::start(config).unwrap();
    let c = client();
    c.send_to(b"t1", shim.local_addr()).unwrap();
    assert_eq!(recv_payload(&c), b"r1");
    assert!(
        wait_for(5000, || shim.stats().reconnects >= 1),
        "idle close must happen"
    );
    std::thread::sleep(Duration::from_millis(200));
    c.send_to(b"after-idle", shim.local_addr()).unwrap();
    assert_eq!(recv_payload(&c), b"r2");
    shim.wait().unwrap();
    assert_eq!(server.join().unwrap(), b"after-idle");
}

#[test]
fn a_stalled_relay_drops_datagrams_instead_of_blocking_the_pump() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        // Accept with a deadline: under heavy test parallelism the shim's dial
        // can be delayed by scheduling, and a bare accept() would hang the
        // join below forever if the shim was already stopped.
        let deadline = Instant::now() + Duration::from_secs(8);
        let conn = loop {
            match listener.accept() {
                Ok((s, _)) => break Some(s),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() > deadline {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        if let Some(_s) = conn {
            // Never read: the TCP window closes and the writer stalls.
            std::thread::sleep(Duration::from_secs(4));
        }
    });
    let mut config = cfg(addr);
    config.queue_capacity = 4;
    config.write_timeout = Duration::from_millis(300);
    let shim = tun::start(config).unwrap();
    let c = client();
    let big = vec![0x5au8; 60000];
    // Space the sends so the kernel UDP path keeps up: a tight flood dies in
    // the socket buffers (sendto errors) before it ever reaches the bounded
    // queue. The volume must exceed the kernel's autotuned TCP send buffer
    // (tcp_wmem[2], commonly 4 MB — a 2.4 MB flood was absorbed whole on such
    // a kernel and nothing dropped), so ~24 MB guarantees the writer stalls,
    // the queue fills, and the pump drops the rest.
    for _ in 0..400 {
        let _ = c.send_to(&big, shim.local_addr());
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        wait_for(5000, || shim.stats().dropped > 0),
        "full queue must drop, not block: {:?}",
        shim.stats()
    );
    let t = Instant::now();
    shim.wait().unwrap();
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "shutdown must stay prompt"
    );
    server.join().unwrap();
}

#[test]
fn stop_is_prompt_and_releases_the_udp_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (_s, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_secs(1));
    });
    let shim = tun::start(cfg(addr)).unwrap();
    let local = shim.local_addr();
    let c = client();
    c.send_to(b"warmup", local).unwrap();
    assert!(wait_for(5000, || shim.stats().up >= 1));
    let t = Instant::now();
    shim.wait().unwrap();
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "stop took {:?}",
        t.elapsed()
    );
    UdpSocket::bind(local).expect("UDP port must be reusable after stop");
    server.join().unwrap();
}

#[test]
fn serve_serves_until_stopped_instead_of_returning_at_once() {
    // Regression: `bridge` used `Handle::wait()`, which sets the stop flag and
    // joins - so the daemon bound udp/51820, logged "listening", and exited 0.
    // launchd's KeepAlive respawned it every 10 s and nothing was ever bound
    // (field report 2026-12-24: `last exit code = 0`, `job state = exited`).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shim = tun::start(cfg(addr)).unwrap();
    let stopper = shim.stopper();
    let serving = std::thread::spawn(move || shim.serve());

    std::thread::sleep(Duration::from_millis(400));
    assert!(
        !serving.is_finished(),
        "serve() returned without being stopped - the shim would flap"
    );
    stopper.stop();
    serving.join().unwrap().unwrap();
}
