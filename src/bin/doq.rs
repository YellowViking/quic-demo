//! DNS over QUIC (RFC 9250): look up A records through a public DoQ resolver.
//! All names are resolved concurrently on one connection, one stream per query.
//!
//! Run with: cargo run --bin doq -- example.com rust-lang.org

use std::{net::Ipv4Addr, sync::Arc};

use anyhow::{bail, Context, Result};
use quinn::{crypto::rustls::QuicClientConfig, ClientConfig, Connection, Endpoint};

/// A public resolver that speaks DoQ. DoQ uses UDP port 853.
const RESOLVER: &str = "dns.adguard-dns.com";

#[tokio::main]
async fn main() -> Result<()> {
    let mut names: Vec<String> = std::env::args().skip(1).collect();
    if names.is_empty() {
        names = vec!["example.com".into(), "rust-lang.org".into()];
    }

    // Trust the usual web CAs, and offer the "doq" ALPN token. The resolver
    // rejects the handshake without it.
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"doq".to_vec()];

    // Finding the resolver's own address still uses the system resolver.
    let addr = tokio::net::lookup_host((RESOLVER, 853))
        .await?
        .find(|a| a.is_ipv4())
        .context("resolver has no IPv4 address")?;

    let mut endpoint = Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?)));
    let conn = endpoint.connect(addr, RESOLVER)?.await?;

    let mut tasks = Vec::new();
    for name in names {
        let conn = conn.clone();
        tasks.push(tokio::spawn(async move {
            let result = resolve(&conn, &name).await;
            (name, result)
        }));
    }
    for task in tasks {
        match task.await? {
            (name, Ok(addrs)) => println!("{name}: {addrs:?}"),
            (name, Err(e)) => println!("{name}: error: {e}"),
        }
    }

    conn.close(0u32.into(), b""); // 0 is DOQ_NO_ERROR
    endpoint.wait_idle().await;
    Ok(())
}

/// One query = one bidirectional stream: send, FIN, read the reply to its FIN.
async fn resolve(conn: &Connection, name: &str) -> Result<Vec<Ipv4Addr>> {
    let query = build_query(name)?;
    // DoQ frames each message with a 2-byte length, like DNS over TCP.
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);

    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&framed).await?;
    send.finish()?;

    let reply = recv.read_to_end(2 + 65_535).await?;
    let len_bytes = reply.get(..2).context("reply too short")?;
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    parse_a_records(reply.get(2..2 + len).context("reply truncated")?)
}

/// A minimal DNS query for the A record of `name`.
fn build_query(name: &str) -> Result<Vec<u8>> {
    let mut q = vec![
        0, 0, // message ID: must be 0 in DoQ, the stream identifies the query
        0x01, 0x00, // flags: recursion desired
        0, 1, // one question
        0, 0, 0, 0, 0, 0, // no answer, authority or additional records
    ];
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid name: {name}");
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // end of name, type A, class IN
    Ok(q)
}

fn parse_a_records(msg: &[u8]) -> Result<Vec<Ipv4Addr>> {
    let u16_at = |i: usize| -> Result<usize> {
        let b = msg.get(i..i + 2).context("message truncated")?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    };
    let rcode = msg.get(3).context("message truncated")? & 0x0f;
    if rcode != 0 {
        bail!("resolver returned RCODE {rcode}");
    }
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);

    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(msg, pos)? + 4; // type + class
    }
    let mut addrs = Vec::new();
    for _ in 0..answers {
        pos = skip_name(msg, pos)?;
        // type(2) class(2) ttl(4) rdlength(2) rdata
        let (rtype, rdlen) = (u16_at(pos)?, u16_at(pos + 8)?);
        let rdata = msg.get(pos + 10..pos + 10 + rdlen).context("record truncated")?;
        if rtype == 1 && rdlen == 4 {
            addrs.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        }
        pos += 10 + rdlen;
    }
    Ok(addrs)
}

/// Step over a possibly compressed domain name and return the next offset.
fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        let len = *msg.get(pos).context("name truncated")? as usize;
        if len & 0xc0 == 0xc0 {
            return Ok(pos + 2); // compression pointer ends the name
        }
        pos += 1 + len;
        if len == 0 {
            return Ok(pos);
        }
    }
}
