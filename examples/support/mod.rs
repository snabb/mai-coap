use mai_coap::{
    crypto::SoftwareCrypto,
    edhoc::{Identity, TrustedPeer},
    security::PeerId,
};
use std::{error::Error, fs, io::Read};
use zeroize::Zeroizing;

/// Loads the own credential and key and the peer's credential. With `psk` in place of the
/// key, both files are PSK credentials (EDHOC method 4) and no identity is needed.
pub fn credentials(
    ccs: &str,
    key: &str,
    peer: &str,
) -> Result<(Option<Identity>, TrustedPeer), Box<dyn Error>> {
    if key == "psk" {
        #[cfg(feature = "edhoc-psk")]
        return Ok((
            None,
            TrustedPeer::psk(PeerId(1), &read_secret(ccs)?, &read_secret(peer)?)?,
        ));
        #[cfg(not(feature = "edhoc-psk"))]
        return Err("psk credentials need the edhoc-psk feature".into());
    }
    let private = Zeroizing::new(
        <[u8; 32]>::try_from(read_secret(key)?.as_slice())
            .map_err(|_| "private key must contain 32 raw bytes")?,
    );
    let mut crypto = SoftwareCrypto::new(rand::rng());
    let own = Identity::new(&fs::read(ccs)?, *private, &mut crypto)?;
    let peer = TrustedPeer::new(PeerId(1), &fs::read(peer)?)?;
    Ok((Some(own), peer))
}

/// Reads key material, refusing a file other users can access. Wiped on drop.
fn read_secret(path: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    let file = fs::File::open(path)?;
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&file.metadata()?) & 0o077 != 0 {
        return Err(format!("{path} is accessible by other users").into());
    }
    // Longer than any accepted key or PSK credential; preallocated so reading leaves
    // no unwiped reallocation copies.
    const MAX: usize = 256;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX + 1));
    file.take(MAX as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX {
        return Err(format!("{path} is longer than {MAX} bytes").into());
    }
    Ok(bytes)
}
