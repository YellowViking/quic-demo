//! QUIC in one file: a server and a client in the same process, talking over
//! loopback UDP. The client opens three streams on one connection at the same
//! time; the server upper-cases whatever arrives on each stream.
//!
//! Run with: cargo run

use std::{sync::Arc, time::Instant};

use anyhow::Result;
use quinn::{ClientConfig, Connection, Endpoint, Incoming, ServerConfig, StreamId};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

#[tokio::main]
async fn main() -> Result<()> {
    // QUIC has no unencrypted mode: TLS 1.3 is part of the handshake, so even
    // a local demo needs a certificate. Generate a self-signed one.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

    // --- Server: one UDP socket, any number of connections ---
    let server_config = ServerConfig::with_single_cert(vec![cert_der.clone()], key_der.into())?;
    let server = Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;
    let server_addr = server.local_addr()?;
    tokio::spawn(run_server(server.clone()));

    // --- Client: trusts only our self-signed certificate ---
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der)?;
    let mut client = Endpoint::client("127.0.0.1:0".parse()?)?;
    client.set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots))?);

    // One round trip sets up both the transport and the encryption.
    let started = Instant::now();
    let conn = client.connect(server_addr, "localhost")?.await?;
    println!("connected to {server_addr} in {:?}", started.elapsed());

    // Streams are cheap: opening one sends nothing by itself, and each stream
    // is ordered independently of the others.
    let mut tasks = Vec::new();
    for msg in ["alpha", "bravo", "charlie"] {
        let conn = conn.clone();
        tasks.push(tokio::spawn(async move { request(&conn, msg).await }));
    }
    for task in tasks {
        let (stream, reply) = task.await??;
        println!("{stream}: {reply}");
    }

    println!("smoothed RTT: {:?}", conn.rtt());

    // CONNECTION_CLOSE with an application error code and reason.
    conn.close(0u32.into(), b"done");
    client.wait_idle().await;
    Ok(())
}

/// Open a bidirectional stream, send `msg`, and read the whole reply.
async fn request(conn: &Connection, msg: &'static str) -> Result<(StreamId, String)> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let id = send.id();
    send.write_all(msg.as_bytes()).await?;
    send.finish()?; // sets the FIN bit: "no more data on this stream"
    let reply = recv.read_to_end(64 * 1024).await?;
    Ok((id, String::from_utf8(reply)?))
}

async fn run_server(endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            if let Err(e) = handle_connection(incoming).await {
                eprintln!("connection failed: {e}");
            }
        });
    }
}

async fn handle_connection(incoming: Incoming) -> Result<()> {
    let conn = incoming.await?; // completes the handshake
    loop {
        // Each stream the client opens shows up here.
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(stream) => stream,
            Err(quinn::ConnectionError::ApplicationClosed(_)) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        // One task per stream, so a slow stream never holds up another.
        tokio::spawn(async move {
            let body = recv.read_to_end(64 * 1024).await?;
            send.write_all(&body.to_ascii_uppercase()).await?;
            send.finish()?;
            anyhow::Ok(())
        });
    }
}
