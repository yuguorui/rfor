//! Unprivileged loopback end-to-end tests for `rfor` (runs in standard `cargo test`).
//!
//! Verifies SOCKS5 `TCPConnect` (domain routing to upstream SOCKS5 proxy, embedded
//! TLS HTTPS origin, default `DIRECT` server-first TCP, and `DROP` rejection) as well
//! as SOCKS5 `UDPAssociate` datagram relay without requiring root, Docker, or VMs.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use fast_socks5::client::{Config as SocksConfig, Socks5Datagram, Socks5Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::common;
use crate::common::probes::{https_get, RforProcess};
use crate::common::servers::{spawn_tls_https_listener, tls_server_config};

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn local_socks5_tcp_and_udp_end_to_end() {
    // 1. Start in-process HTTP, embedded TLS HTTPS, server-first TCP, and UDP echo origins.
    let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ne2e-ok\n",
                    )
                    .await;
            });
        }
    });

    let tls_std_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tls_addr = tls_std_listener.local_addr().unwrap();
    let _tls_thread = spawn_tls_https_listener(
        tls_std_listener,
        tls_server_config().expect("embedded DER TLS cert/key valid"),
    );

    let tls_status = tokio::task::spawn_blocking(move || {
        https_get(tls_addr, "one.one.one.one", "/", Duration::from_secs(5))
    })
    .await
    .unwrap()
    .expect("generated TLS HTTPS handshake succeeded");
    assert_eq!(tls_status, 200);

    let sf_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let sf_addr = sf_listener.local_addr().unwrap();
    let sf_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = sf_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = s.write_all(b"banner-first\n").await;
                let _ = s.shutdown().await;
            });
        }
    });

    let udp_origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp_addr = udp_origin.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = udp_origin.recv_from(&mut buf).await else {
                break;
            };
            let mut reply = b"pong:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_origin.send_to(&reply, peer).await;
        }
    });

    // 2. Spawn upstream SOCKS5 rfor and frontend SOCKS5 rfor via shared RforProcess.
    let work_dir = std::env::temp_dir().join(format!("rfor-local-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).unwrap();

    let upstream_port = free_tcp_port();
    let frontend_port = free_tcp_port();

    let upstream_conf = work_dir.join("upstream.yaml");
    fs::write(
        &upstream_conf,
        format!(
            r#"debug: true
socks5-listen: "127.0.0.1:{upstream_port}"
udp-enabled: true
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#
        ),
    )
    .unwrap();

    let frontend_conf = work_dir.join("frontend.yaml");
    fs::write(
        &frontend_conf,
        format!(
            r#"debug: true
socks5-listen: "127.0.0.1:{frontend_port}"
udp-enabled: true
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
  - name: PROXY
    url: socks5://127.0.0.1:{upstream_port}
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - IP-CIDR,127.0.0.1/32,PROXY
  - IP-CIDR,127.0.0.2/32,DIRECT
  - DOMAIN,drop.example.test,DROP
"#
        ),
    )
    .unwrap();

    let rfor_bin_buf = option_env!("CARGO_BIN_EXE_rfor")
        .map(PathBuf::from)
        .unwrap_or_else(|| common::repo_root().join("target/debug/rfor"));
    let rfor_bin = rfor_bin_buf.as_path();
    let mut upstream = RforProcess::spawn(
        rfor_bin,
        &upstream_conf,
        &work_dir,
        work_dir.join("upstream.log"),
        None,
    )
    .unwrap();
    upstream
        .wait_for_log(
            &format!("socks5 listen: 127.0.0.1:{upstream_port}"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let mut frontend = RforProcess::spawn(
        rfor_bin,
        &frontend_conf,
        &work_dir,
        work_dir.join("frontend.log"),
        None,
    )
    .unwrap();
    frontend
        .wait_for_log(
            &format!("socks5 listen: 127.0.0.1:{frontend_port}"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let frontend_addr: SocketAddr = format!("127.0.0.1:{frontend_port}").parse().unwrap();

    // 3a. TCPConnect to 127.0.0.1:<http_port> -> chained through upstream SOCKS5 PROXY.
    let mut stream = Socks5Stream::connect(
        frontend_addr,
        http_addr.ip().to_string(),
        http_addr.port(),
        SocksConfig::default(),
    )
    .await
    .expect("SOCKS5 connect to HTTP origin");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.ends_with("e2e-ok\n"), "unexpected HTTP reply: {resp}");
    frontend
        .wait_for_log("-> Outbound(PROXY)", Duration::from_secs(5))
        .await
        .unwrap();
    upstream
        .wait_for_log("-> Outbound(DIRECT)", Duration::from_secs(5))
        .await
        .unwrap();

    // 3b. TCPConnect server-first banner flow.
    let mut sf_stream = Socks5Stream::connect(
        frontend_addr,
        sf_addr.ip().to_string(),
        sf_addr.port(),
        SocksConfig::default(),
    )
    .await
    .expect("SOCKS5 connect to server-first origin");
    let mut banner = [0u8; 64];
    let n = sf_stream.read(&mut banner).await.unwrap();
    assert_eq!(&banner[..n], b"banner-first\n");

    // 3c. TCPConnect matching DROP domain rule closes immediately without data.
    let mut drop_stream = Socks5Stream::connect(
        frontend_addr,
        "drop.example.test".to_string(),
        80,
        SocksConfig::default(),
    )
    .await
    .expect("SOCKS5 handshake before DROP");
    let _ = drop_stream.write_all(b"ping").await;
    let mut drop_buf = [0u8; 16];
    let drop_n = drop_stream.read(&mut drop_buf).await.unwrap_or(0);
    assert_eq!(drop_n, 0, "DROP outbound must not return payload");
    frontend
        .wait_for_log(
            "drop.example.test:80 -> Outbound(DROP)",
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    // 3d. UDPAssociate round-trip (frontend -> upstream SOCKS5 UDP -> UDP echo origin).
    let backing = tokio::net::TcpStream::connect(frontend_addr).await.unwrap();
    let socks_udp = Socks5Datagram::bind(backing, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("SOCKS5 UDPAssociate bind");
    socks_udp
        .send_to(b"hello-rust-e2e", udp_addr)
        .await
        .expect("SOCKS5 UDP send_to");
    let mut rx = [0u8; 128];
    let (len, _) = tokio::time::timeout(Duration::from_secs(3), socks_udp.recv_from(&mut rx))
        .await
        .expect("SOCKS5 UDP recv timeout")
        .expect("SOCKS5 UDP recv failed");
    assert_eq!(&rx[..len], b"pong:hello-rust-e2e");

    let _ = frontend.stop_sigterm(Duration::from_secs(3)).await;
    let _ = upstream.stop_sigterm(Duration::from_secs(3)).await;
    http_task.abort();
    sf_task.abort();
    udp_task.abort();
    let _ = fs::remove_dir_all(&work_dir);
}
