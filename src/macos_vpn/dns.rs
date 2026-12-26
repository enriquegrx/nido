//! Do not ask the system resolver while the lock is on. Send a single DNS
//! question on an interface-bound TCP socket to the selected VPN's resolver.
//! Accept only direct answers for that exact hostname. No search suffixes,
//! multicast DNS, extra records, aliases or fallback resolvers.
use super::Tunnel;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) fn scoped(config: &str, name: &str, index: u32) -> Option<IpAddr> {
    let scope = format!("{index} ({name})");
    config.split("resolver #").skip(1).find_map(|block| {
        let field = |key: &str| {
            block.lines().find_map(|line| {
                let (k, v) = line.trim().split_once(':')?;
                (k.trim() == key).then(|| v.trim())
            })
        };
        if field("if_index")? != scope {
            return None;
        }
        let ip: IpAddr = field("nameserver[0]")?.parse().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()).then_some(ip)
    })
}

pub(super) async fn lookup(tunnel: &Tunnel, name: &str) -> io::Result<Vec<IpAddr>> {
    let dns = tunnel.dns.ok_or(io::ErrorKind::NotConnected)?;
    for (v4, kind) in [(true, 1), (false, 28)] {
        if !tunnel.sources.iter().any(|ip| ip.is_ipv4() == v4) {
            continue;
        }
        let q = question(name, kind).ok_or(io::ErrorKind::InvalidInput)?;
        let mut stream = tunnel.dial(SocketAddr::new(dns, 53)).await?;
        stream.write_u16(q.len() as u16).await?;
        stream.write_all(&q).await?;
        let mut data = vec![0; usize::from(stream.read_u16().await?)];
        stream.read_exact(&mut data).await?;
        let ips = answers(&q, &data).ok_or(io::ErrorKind::InvalidData)?;
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    Ok(Vec::new())
}

fn question(name: &str, kind: u8) -> Option<Vec<u8>> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let (_, suffix) = name.rsplit_once('.')?;
    if name.len() > 253 || matches!(suffix, "local" | "localhost" | "onion") {
        return None;
    }
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    getrandom::fill(&mut q[..2]).ok()?;
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, kind, 0, 1]);
    Some(q)
}

fn answers(query: &[u8], data: &[u8]) -> Option<Vec<IpAddr>> {
    if data.get(..2)? != &query[..2]
        || data.get(2)? & 0xfa != 0x80 // response, standard query, not truncated
        || data.get(3)? & 0x0f != 0
        || data.get(4..6)? != [0, 1]
        || data.get(12..query.len())? != &query[12..]
    {
        return None;
    }
    let owner = &query[12..query.len() - 4];
    let kind = &query[query.len() - 4..];
    let mut cursor = &data[query.len()..];
    let mut ips = Vec::new();
    for _ in 0..u16::from_be_bytes([data[6], data[7]]) {
        cursor = cursor
            .strip_prefix(&[0xc0, 0x0c])
            .or_else(|| cursor.strip_prefix(owner))?;
        let rr = cursor.get(..10)?;
        let length = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let value = cursor.get(10..10 + length)?;
        if &rr[..4] == kind {
            let ip = match (kind[1], length) {
                (1, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?)),
                (28, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(value).ok()?)),
                _ => return None,
            };
            if !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && ip == ip.to_canonical()
            {
                ips.push(ip);
            }
        }
        cursor = &cursor[10 + length..];
    }
    Some(ips)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_use_unscoped_or_other_interface_resolvers() {
        let config = "resolver #1\n nameserver[0] : 192.0.2.4\n if_index : 9 (en0)\n\
                      resolver #2\n nameserver[0] : 10.2.0.1\n if_index : 12 (utun8)\n";
        assert_eq!(
            scoped(config, "utun8", 12),
            Some("10.2.0.1".parse().unwrap())
        );
        assert_eq!(scoped(config, "utun8", 13), None);
        assert_eq!(scoped(config, "utun9", 12), None);
        assert_eq!(
            scoped("resolver #1\n nameserver[0] : 10.2.0.1", "utun8", 12),
            None
        );
    }

    #[test]
    fn special_names_never_become_dns_questions() {
        for name in [
            "localhost",
            "my-node.LOCAL.",
            "test.ONION",
            "name",
            "a..b",
            "foo.localhost",
        ] {
            assert!(question(name, 1).is_none());
        }
    }

    #[test]
    fn only_complete_matching_answers_are_accepted() {
        let q = question("x49.seed.example", 1).unwrap();
        let mut reply = q.clone();
        reply[2] = 0x81;
        reply[7] = 1;
        reply.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
        assert_eq!(
            answers(&q, &reply),
            Some(vec!["192.0.2.1".parse().unwrap()])
        );
        for len in 0..reply.len() {
            assert!(answers(&q, &reply[..len]).is_none());
        }
        for pos in [0, 1, 3, 5, 12, q.len() + 1] {
            let mut malformed = reply.clone();
            malformed[pos] ^= 1;
            assert!(answers(&q, &malformed).is_none());
        }
    }
}
