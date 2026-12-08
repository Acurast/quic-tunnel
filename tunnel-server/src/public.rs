use anyhow::Result;
use log::{debug, error, warn};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tunnel_common::{H2Recv, H2Send, IO};

use crate::alpn::handle_acme;
use crate::util::{extract_sni_alpn, normalize_host};
use crate::{Agent, AgentMap, PendingAlpnMap, ServerChallenge, SniPassthrough};

/// Single public listener on port 443. Peeks the TLS ClientHello and dispatches
/// passthrough hostnames to their target (except the server's own ACME
/// challenge), ACME TLS-ALPN-01 challenges to [`handle_acme`] and everything else
/// to the tunnel agent registered for the SNI, proxying raw bytes in every case.
pub(crate) async fn run_public_listener(
    listener: TcpListener,
    agents: AgentMap,
    pending_alpn: PendingAlpnMap,
    server_challenge: ServerChallenge,
    passthrough: Arc<Vec<SniPassthrough>>,
) -> Result<()> {
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!("PUB: accept failed: {e}");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let agents = agents.clone();
        let pending_alpn = pending_alpn.clone();
        let server_challenge = server_challenge.clone();
        let passthrough = passthrough.clone();
        tokio::spawn(async move {
            let (host, is_acme) =
                match tokio::time::timeout(PEEK_TIMEOUT, peek_sni_alpn(&stream)).await {
                    Ok(Some(v)) => v,
                    Ok(None) => {
                        warn!("PUB: no SNI in ClientHello from {}", remote);
                        return None;
                    }
                    Err(_) => {
                        warn!(
                            "PUB: timed out after {:?} waiting for a ClientHello from {}",
                            PEEK_TIMEOUT, remote
                        );
                        return None;
                    }
                };
            let host = normalize_host(&host);
            let own_challenge = is_acme
                && server_challenge
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|(domain, _)| *domain == host);
            if !own_challenge && let Some(target) = passthrough_target(&passthrough, &host) {
                return handle_passthrough(stream, &host, remote, target).await;
            }
            if is_acme {
                debug!("PUB: ACME challenge from {} for {}", remote, host);
                return handle_acme(stream, &host, pending_alpn, server_challenge).await;
            }
            handle_public(stream, &host, remote, agents).await
        });
    }
}

/// Buffer for sniffing the ClientHello: grown only when the parser wants more
/// than was peeked. TLS caps a handshake record at 16 KiB.
const PEEK_BUF_INIT: usize = 4096;
const PEEK_BUF_MAX: usize = 16 * 1024;
/// Pause after a failed `accept`, so a persistent error cannot spin the loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// Total budget for a peer to deliver a complete ClientHello.
const PEEK_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for the agent to accept a tunnel stream. An agent whose socket is
/// still open but whose peer is gone answers neither, and without this the user
/// connection waits on it forever.
pub(crate) const TUNNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const PEEK_POLL_MIN: Duration = Duration::from_millis(1);
const PEEK_POLL_MAX: Duration = Duration::from_millis(50);

/// Sniff SNI/ALPN from the ClientHello without consuming it, returning
/// `(sni_host, is_acme_tls_alpn)`.
async fn peek_sni_alpn(stream: &TcpStream) -> Option<(String, bool)> {
    let mut buf = vec![0u8; PEEK_BUF_INIT];
    let mut seen = 0usize;
    let mut backoff = PEEK_POLL_MIN;
    loop {
        let n = stream.peek(&mut buf).await.ok()?;
        if n == 0 {
            // Peer closed before sending a hello.
            return None;
        }
        if n > seen {
            if let Some((host, is_acme)) = extract_sni_alpn(&buf[..n]) {
                return Some((host.to_owned(), is_acme));
            }
            seen = n;
            backoff = PEEK_POLL_MIN;
            if n >= buf.len() {
                // The record needs more than we asked the socket for: grow, then
                // re-peek at once rather than waiting for new bytes.
                if buf.len() >= PEEK_BUF_MAX {
                    // A full buffer that still does not parse is not a hello we route.
                    return None;
                }
                buf.resize((buf.len() * 2).min(PEEK_BUF_MAX), 0);
                seen = 0;
                continue;
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(PEEK_POLL_MAX);
    }
}

/// The target configured for `host`; both sides are normalized.
fn passthrough_target(passthrough: &[SniPassthrough], host: &str) -> Option<SocketAddr> {
    passthrough
        .iter()
        .find(|p| p.hostname == host)
        .map(|p| p.target)
}

/// Proxy a public connection, ClientHello included, to the passthrough `target`.
async fn handle_passthrough(
    mut user_stream: TcpStream,
    host: &str,
    remote: SocketAddr,
    target: SocketAddr,
) -> Option<()> {
    let mut upstream =
        match tokio::time::timeout(TUNNEL_OPEN_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                warn!("PUB: passthrough for {} to {} failed: {}", host, target, e);
                return None;
            }
            Err(_) => {
                warn!(
                    "PUB: passthrough for {} to {} timed out after {:?}",
                    host, target, TUNNEL_OPEN_TIMEOUT
                );
                return None;
            }
        };
    let _ = upstream.set_nodelay(true);
    debug!("PUB: passthrough {} -> {} ({})", remote, target, host);
    if let Err(e) = tokio::io::copy_bidirectional(&mut user_stream, &mut upstream).await {
        debug!("PUB: passthrough closed {} -> {}: {}", remote, target, e);
    }
    Some(())
}

/// Proxy a public user connection to the tunnel agent registered for `host`.
async fn handle_public(
    mut user_stream: TcpStream,
    host: &str,
    remote: std::net::SocketAddr,
    agents: AgentMap,
) -> Option<()> {
    debug!("PUB: {} -> {}", remote, host);

    let agent = {
        let pool = agents.get(host)?;
        if pool.is_empty() {
            warn!("PUB: no agent registered for {} (from {})", host, remote);
            return None;
        }
        pool.next_agent()?
    };

    let mut tunnel = match agent {
        Agent::Quic(conn) => {
            debug!("PUB: opening QUIC stream to {}", host);
            let (send, recv) = match tokio::time::timeout(TUNNEL_OPEN_TIMEOUT, conn.open_bi()).await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    error!("PUB: failed to open QUIC stream for {}: {}", host, e);
                    return None;
                }
                Err(_) => {
                    warn!(
                        "PUB: opening a QUIC stream for {} timed out after {:?}",
                        host, TUNNEL_OPEN_TIMEOUT
                    );
                    return None;
                }
            };
            IO::new(recv, send)
        }
        Agent::H2(mut sender) => {
            debug!("PUB: opening H2 stream to {}", host);
            let req = http::Request::builder().uri("/").body(()).unwrap();
            let (response, send_stream) = match sender.send_request(req, false) {
                Ok(r) => r,
                Err(e) => {
                    error!("PUB: failed to open H2 stream for {}: {}", host, e);
                    return None;
                }
            };
            let body = match tokio::time::timeout(TUNNEL_OPEN_TIMEOUT, response).await {
                Ok(Ok(r)) => r.into_body(),
                Ok(Err(e)) => {
                    error!("PUB: H2 stream for {} failed: {}", host, e);
                    return None;
                }
                Err(_) => {
                    warn!(
                        "PUB: opening an H2 stream for {} timed out after {:?}",
                        host, TUNNEL_OPEN_TIMEOUT
                    );
                    return None;
                }
            };
            IO::new(H2Recv::new(body), H2Send(send_stream))
        }
    };

    debug!("PUB: tunnel established {} -> {}", remote, host);
    if let Err(e) = tokio::io::copy_bidirectional(&mut user_stream, &mut tunnel).await {
        debug!("PUB: tunnel closed {} -> {}: {}", remote, host, e);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passthrough(hostname: &str) -> Vec<SniPassthrough> {
        vec![SniPassthrough {
            hostname: hostname.into(),
            target: "127.0.0.1:3443".parse().unwrap(),
        }]
    }

    #[test]
    fn passthrough_matches_the_hostname_only() {
        let config = passthrough("relay.example.com");

        assert!(passthrough_target(&config, "relay.example.com").is_some());
        assert!(passthrough_target(&config, &normalize_host("Relay.Example.COM.")).is_some());
        assert!(passthrough_target(&config, "abc.relay.example.com").is_none());
        assert!(passthrough_target(&config, "example.com").is_none());
        assert!(passthrough_target(&[], "relay.example.com").is_none());
    }
}
