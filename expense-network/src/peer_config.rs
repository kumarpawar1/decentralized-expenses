// SPDX-License-Identifier: AGPL-3.0-or-later
//! Authenticated local peer pin configuration. Never replicate this file or
//! automatically trust addresses received over the network.
use super::*;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use iroh::{EndpointAddr, RelayUrl, TransportAddr};
use std::{
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
};

const MAGIC: &[u8] = b"expense-peer-config/v1\0";
const MAX_ADDRESSES: usize = 8;
const MAX_ADDRESS_BYTES: usize = 512;
const MAX_FILE_BYTES: usize = 512 * 1024;

/// Independently trusted context, not read from the encrypted file. Use a
/// dedicated high-entropy configuration key different from the journal key.
#[derive(Clone, Copy)]
pub struct PeerConfigContext {
    pub group: Id,
    pub local_member: Id,
    pub local_endpoint: EndpointId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Io,
    Format,
    Authentication,
    Randomness,
    InvalidTarget,
}

type ConfigResult<T> = std::result::Result<T, ConfigError>;

fn aad(context: PeerConfigContext) -> ConfigResult<Vec<u8>> {
    if context.group == [0; 32] || context.local_member == [0; 32] {
        return Err(ConfigError::InvalidTarget);
    }
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&context.group);
    bytes.extend_from_slice(&context.local_member);
    bytes.extend_from_slice(context.local_endpoint.as_bytes());
    Ok(bytes)
}

fn validate(targets: &[PeerTarget], context: PeerConfigContext) -> ConfigResult<()> {
    if targets.len() > MAX_SCHEDULED_PEERS {
        return Err(ConfigError::InvalidTarget);
    }
    PeerScheduler::new(targets.to_vec()).map_err(|_| ConfigError::InvalidTarget)?;
    if targets.iter().any(|t| {
        t.member == context.local_member
            || t.address.id == context.local_endpoint
            || t.address.addrs.len() > MAX_ADDRESSES
    }) {
        return Err(ConfigError::InvalidTarget);
    }
    Ok(())
}

fn route_text(addr: &TransportAddr) -> ConfigResult<(u8, String)> {
    match addr {
        TransportAddr::Ip(ip) => {
            // Text roundtrip preserves numeric IPv6 scope, but not flowinfo.
            if matches!(ip, SocketAddr::V6(v6) if v6.flowinfo() != 0) || ip.port() == 0 {
                return Err(ConfigError::InvalidTarget);
            }
            Ok((1, ip.to_string()))
        }
        TransportAddr::Relay(url) => {
            // Only credential-free HTTPS relay hints; user must explicitly
            // provision them. No discovery, account or relay activation here.
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.host_str().is_none()
            {
                return Err(ConfigError::InvalidTarget);
            }
            Ok((2, url.to_string()))
        }
        _ => Err(ConfigError::InvalidTarget),
    }
}

fn encode(targets: &[PeerTarget], context: PeerConfigContext) -> ConfigResult<Vec<u8>> {
    validate(targets, context)?;
    let mut bytes = vec![targets.len() as u8];
    for target in targets {
        bytes.extend_from_slice(target.address.id.as_bytes());
        bytes.extend_from_slice(&target.member);
        bytes.push(target.address.addrs.len() as u8);
        for addr in &target.address.addrs {
            let (kind, text) = route_text(addr)?;
            if text.is_empty() || text.len() > MAX_ADDRESS_BYTES {
                return Err(ConfigError::InvalidTarget);
            }
            bytes.push(kind);
            bytes.extend_from_slice(&(text.len() as u16).to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
        }
    }
    Ok(bytes)
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> ConfigResult<&'a [u8]> {
    let (head, tail) = bytes.split_at_checked(n).ok_or(ConfigError::Format)?;
    *bytes = tail;
    Ok(head)
}

fn decode(mut bytes: &[u8], context: PeerConfigContext) -> ConfigResult<Vec<PeerTarget>> {
    let count = take(&mut bytes, 1)?[0] as usize;
    if count > MAX_SCHEDULED_PEERS {
        return Err(ConfigError::Format);
    }
    let mut targets = Vec::with_capacity(count);
    for _ in 0..count {
        let id: Id = take(&mut bytes, 32)?
            .try_into()
            .map_err(|_| ConfigError::Format)?;
        let id = EndpointId::from_bytes(&id).map_err(|_| ConfigError::Format)?;
        let member = take(&mut bytes, 32)?
            .try_into()
            .map_err(|_| ConfigError::Format)?;
        let count = take(&mut bytes, 1)?[0] as usize;
        if count > MAX_ADDRESSES {
            return Err(ConfigError::Format);
        }
        let mut address = EndpointAddr::new(id);
        for _ in 0..count {
            let kind = take(&mut bytes, 1)?[0];
            let len = u16::from_be_bytes(
                take(&mut bytes, 2)?
                    .try_into()
                    .map_err(|_| ConfigError::Format)?,
            ) as usize;
            if len == 0 || len > MAX_ADDRESS_BYTES {
                return Err(ConfigError::Format);
            }
            let text =
                std::str::from_utf8(take(&mut bytes, len)?).map_err(|_| ConfigError::Format)?;
            let addr = match kind {
                1 => TransportAddr::Ip(
                    text.parse::<SocketAddr>()
                        .map_err(|_| ConfigError::Format)?,
                ),
                2 => {
                    TransportAddr::Relay(text.parse::<RelayUrl>().map_err(|_| ConfigError::Format)?)
                }
                _ => return Err(ConfigError::Format),
            };
            if route_text(&addr)? != (kind, text.to_string()) || !address.addrs.insert(addr) {
                return Err(ConfigError::Format);
            }
        }
        targets.push(PeerTarget { address, member });
    }
    if !bytes.is_empty() {
        return Err(ConfigError::Format);
    }
    validate(&targets, context)?;
    Ok(targets)
}

/// Atomically replace the local peer configuration in an app-private,
/// trusted directory. Keys are not stored in this file. One trusted writer
/// must own the path; no rollback protection or multi-writer coordination.
/// A directory fsync failure after replacement may leave the new file present.
pub fn save_peer_config(
    path: &Path,
    key: &[u8; 32],
    context: PeerConfigContext,
    targets: &[PeerTarget],
) -> ConfigResult<()> {
    if *key == [0; 32] {
        return Err(ConfigError::InvalidTarget);
    }
    let plaintext = encode(targets, context)?;
    let aad = aad(context)?;
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| ConfigError::Randomness)?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ConfigError::Authentication)?;
    if MAGIC.len() + nonce.len() + ciphertext.len() > MAX_FILE_BYTES {
        return Err(ConfigError::Format);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| ConfigError::Io)?;
    temp.write_all(MAGIC)
        .and_then(|_| temp.write_all(&nonce))
        .and_then(|_| temp.write_all(&ciphertext))
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|_| ConfigError::Io)?;
    temp.persist(path).map_err(|_| ConfigError::Io)?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| ConfigError::Io)?;
    Ok(())
}

/// Strictly bounded read, authenticated under the independently pinned
/// context. Never fall back to an empty peer list on corruption.
pub fn load_peer_config(
    path: &Path,
    key: &[u8; 32],
    context: PeerConfigContext,
) -> ConfigResult<Vec<PeerTarget>> {
    if *key == [0; 32] {
        return Err(ConfigError::InvalidTarget);
    }
    let mut wire = Vec::new();
    File::open(path)
        .map_err(|_| ConfigError::Io)?
        .take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut wire)
        .map_err(|_| ConfigError::Io)?;
    if wire.len() > MAX_FILE_BYTES {
        return Err(ConfigError::Format);
    }
    let wire = wire.strip_prefix(MAGIC).ok_or(ConfigError::Format)?;
    if wire.len() < 24 + 16 {
        return Err(ConfigError::Format);
    }
    let (nonce, ciphertext) = wire.split_at(24);
    let aad = aad(context)?;
    let plaintext = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| ConfigError::Authentication)?;
    decode(&plaintext, context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    fn id(seed: u8) -> EndpointId {
        SecretKey::from_bytes(&[seed; 32]).public()
    }
    fn context() -> PeerConfigContext {
        PeerConfigContext {
            group: [1; 32],
            local_member: [2; 32],
            local_endpoint: id(3),
        }
    }
    fn target(seed: u8) -> PeerTarget {
        PeerTarget {
            address: EndpointAddr::new(id(seed))
                .with_ip_addr("127.0.0.1:32123".parse().unwrap())
                .with_ip_addr("[fe80::1%3]:32124".parse().unwrap())
                .with_relay_url("https://relay.example.invalid/".parse().unwrap()),
            member: [seed; 32],
        }
    }
    const KEY: [u8; 32] = [42; 32];
    fn assert_targets(actual: &[PeerTarget], expected: &[PeerTarget]) {
        assert_eq!(actual.len(), expected.len());
        for (a, b) in actual.iter().zip(expected) {
            assert_eq!(a.address, b.address);
            assert_eq!(a.member, b.member);
        }
    }

    #[test]
    fn persisted_configuration_roundtrips_and_atomic_replacement_uses_new_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer-config.bin");
        let targets = vec![target(4), target(5)];
        save_peer_config(&path, &KEY, context(), &targets).unwrap();
        let first = std::fs::read(&path).unwrap();
        assert!(!first
            .windows(b"relay.example.invalid".len())
            .any(|s| s == b"relay.example.invalid"));
        assert_targets(&load_peer_config(&path, &KEY, context()).unwrap(), &targets);
        assert!(PeerScheduler::new(load_peer_config(&path, &KEY, context()).unwrap()).is_ok());
        save_peer_config(&path, &KEY, context(), &targets).unwrap();
        assert_ne!(first, std::fs::read(&path).unwrap());
        // Explicit replacement, not silent fallback on malformed load.
        save_peer_config(&path, &KEY, context(), &targets[..1]).unwrap();
        assert_targets(
            &load_peer_config(&path, &KEY, context()).unwrap(),
            &targets[..1],
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }

    #[test]
    fn wrong_key_group_member_endpoint_and_ciphertext_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer-config.bin");
        save_peer_config(&path, &KEY, context(), &[target(4)]).unwrap();
        assert!(matches!(
            load_peer_config(&path, &[99; 32], context()),
            Err(ConfigError::Authentication)
        ));
        for ctx in [
            PeerConfigContext {
                group: [99; 32],
                ..context()
            },
            PeerConfigContext {
                local_member: [99; 32],
                ..context()
            },
            PeerConfigContext {
                local_endpoint: id(99),
                ..context()
            },
        ] {
            assert!(matches!(
                load_peer_config(&path, &KEY, ctx),
                Err(ConfigError::Authentication)
            ));
        }
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            load_peer_config(&path, &KEY, context()),
            Err(ConfigError::Authentication)
        ));
        std::fs::write(&path, MAGIC).unwrap();
        assert!(matches!(
            load_peer_config(&path, &KEY, context()),
            Err(ConfigError::Format)
        ));
        std::fs::write(&path, vec![0; MAX_FILE_BYTES + 1]).unwrap();
        assert!(matches!(
            load_peer_config(&path, &KEY, context()),
            Err(ConfigError::Format)
        ));
    }

    #[test]
    fn invalid_replacement_preserves_previous_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer-config.bin");
        let valid = target(4);
        save_peer_config(&path, &KEY, context(), std::slice::from_ref(&valid)).unwrap();
        let original = std::fs::read(&path).unwrap();
        let mut invalid = target(5);
        invalid.address = invalid
            .address
            .with_relay_url("http://relay.example.invalid".parse().unwrap());
        for bad in [
            vec![valid.clone(), valid.clone()],
            vec![target(2)],
            vec![target(3)],
            vec![invalid],
            vec![valid.clone(); MAX_SCHEDULED_PEERS + 1],
        ] {
            assert_eq!(
                save_peer_config(&path, &KEY, context(), &bad),
                Err(ConfigError::InvalidTarget)
            );
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        assert_targets(&load_peer_config(&path, &KEY, context()).unwrap(), &[valid]);
    }
}
