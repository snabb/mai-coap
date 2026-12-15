//! Lakers integration for suite-2 EDHOC (RFC 9528, RFC 9668): method 3, and with
//! `edhoc-psk` method 4 (draft-ietf-lake-edhoc-psk-11).
//! State is stored separately from the shared provider, allowing bounded sessions
//! without self-references or duplicated hardware/RNG instances.
use crate::{
    Error, Packet,
    oscore::{BoundedContext, Context},
    security::{CryptoProvider, PeerId},
};
use core::cell::Cell;
use zeroize::{Zeroize, Zeroizing};
#[cfg(any(feature = "server", feature = "client"))]
pub mod endpoint;
mod validation;

/// COSE_Key encoding used when constructing an EDHOC CCS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CcsEncoding {
    /// Encode the public key with only its x-coordinate.
    CompactX,
    /// Encode both P-256 public coordinates as byte strings.
    FullXY,
}

/// EDHOC authentication method. A peer's registered credential selects it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Method {
    /// Method 3: static Diffie-Hellman keys on both sides.
    StaticDh,
    /// Method 4: an external pre-shared key (draft-ietf-lake-edhoc-psk-11).
    /// Authentication and key secrecy do not depend on P-256; forward secrecy
    /// and identity protection still do.
    #[cfg(feature = "edhoc-psk")]
    Psk,
}
impl Method {
    fn lakers(self) -> lakers::EDHOCMethod {
        match self {
            Self::StaticDh => lakers::EDHOCMethod::StatStat,
            #[cfg(feature = "edhoc-psk")]
            Self::Psk => lakers::EDHOCMethod::PSK,
        }
    }
}

// Retain validated, immutable CCS bytes; reconstruct Lakers' parsed fields only
// while checking an identifier or processing a handshake. Share the parser frame
// across registration and handshake paths.
#[inline(never)]
fn parse_credential(ccs: &[u8]) -> Result<lakers::Credential, Error> {
    validation::credential(ccs)?;
    let credential = lakers::Credential::parse_ccs(ccs).map_err(|_| Error::Edhoc)?;
    if credential.bytes.as_slice() != ccs
        || !matches!(credential.key, lakers::CredentialKey::EC2Compact(_))
    {
        return Err(Error::Edhoc);
    }
    Ok(credential)
}

/// Parses a byte-exact CCS carrying a symmetric COSE_Key with a `kid`.
#[cfg(feature = "edhoc-psk")]
#[inline(never)]
fn parse_psk_credential(ccs: &[u8]) -> Result<Sensitive<lakers::Credential>, Error> {
    validation::credential(ccs)?;
    let credential =
        Sensitive(lakers::Credential::parse_ccs_symmetric(ccs).map_err(|_| Error::Edhoc)?);
    validation::credential_subject(ccs)?;
    if credential.bytes.as_slice() != ccs
        || credential
            .kid
            .as_ref()
            .is_none_or(|k| k.as_slice().is_empty())
    {
        return Err(Error::Edhoc);
    }
    Ok(credential)
}

/// Encodes the PSK credential `{2: subject, 8: {1: {1: 4, 2: kid, -1: psk}}}` into
/// `output` and returns its length, for provisioning both peers with byte-exact
/// copies. The bytes contain the key; wipe them after use.
///
/// Rejects an empty subject, a `kid` empty or over 16 bytes, a key outside 16–32 bytes, and an
/// output or credential over 192 bytes.
#[cfg(feature = "edhoc-psk")]
pub fn psk_credential(
    subject: &str,
    kid: &[u8],
    psk: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    let credential = Sensitive(validation::encode_psk_ccs(subject, kid, psk)?);
    let bytes = credential.as_slice();
    output
        .get_mut(..bytes.len())
        .ok_or(Error::Capacity)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}

/// Application-provided byte-exact CCS credential and static private key (EDH-4).
pub struct Identity {
    credential: lakers::BufferCred,
    private: Zeroizing<[u8; 32]>,
}
impl Identity {
    /// Parses the byte-exact CCS and rejects a private key that does not match it.
    pub fn new(
        ccs: &[u8],
        private: [u8; 32],
        provider: &mut impl CryptoProvider,
    ) -> Result<Self, Error> {
        let private = Zeroizing::new(private);
        let public = provider.p256_public_key(&private)?;
        Self::from_derived_public(ccs, private, &public)
    }

    fn from_derived_public(
        ccs: &[u8],
        private: Zeroizing<[u8; 32]>,
        public: &[u8; 65],
    ) -> Result<Self, Error> {
        let credential = parse_credential(ccs)?;
        let lakers::CredentialKey::EC2Compact(public_x) = &credential.key else {
            return Err(Error::Edhoc);
        };
        if public[0] != 4
            || public.get(1..33) != Some(public_x.as_slice())
            || validation::credential_y(ccs)?.is_some_and(|y| public[33..] != y)
        {
            return Err(Error::Edhoc);
        }
        Ok(Self {
            credential: credential.bytes,
            private,
        })
    }

    /// Builds a CCS from a private key and its derived public point.
    pub fn from_private_key(
        private: [u8; 32],
        kid: &[u8],
        encoding: CcsEncoding,
        provider: &mut impl CryptoProvider,
    ) -> Result<Self, Error> {
        let private = Zeroizing::new(private);
        let public = provider.p256_public_key(&private)?;
        let ccs = validation::encode_ccs(kid, &public, encoding)?;
        Self::from_derived_public(&ccs, private, &public)
    }

    /// Returns the byte-exact CCS used by this identity.
    pub fn credential_bytes(&self) -> &[u8] {
        self.credential.as_slice()
    }
}
impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}
/// Registered trust anchor carrying the application's identity and policy data key.
///
/// Its credential selects the [`Method`]: a peer registered with a PSK never
/// authenticates through method 3, and a CCS peer never through method 4.
#[derive(Clone)]
pub struct TrustedPeer {
    /// Application-selected credential identity.
    pub id: PeerId,
    // A PSK peer stores its local CCS followed by its remote CCS.
    credential: lakers::BufferCred,
    // Nonzero only for a PSK peer: the local CCS length.
    #[cfg(feature = "edhoc-psk")]
    split: u8,
}
// PSK credentials embed the key, so every snapshot is wiped.
#[cfg(feature = "edhoc-psk")]
impl Drop for TrustedPeer {
    fn drop(&mut self) {
        self.credential.wipe();
    }
}
impl TrustedPeer {
    /// Registers a byte-exact CCS credential; arbitrary presented credentials are not trusted.
    pub fn new(id: PeerId, ccs: &[u8]) -> Result<Self, Error> {
        let credential = parse_credential(ccs)?;
        Ok(Self {
            id,
            credential: credential.bytes,
            #[cfg(feature = "edhoc-psk")]
            split: 0,
        })
    }

    /// Registers a PSK peer from two byte-exact CCSs carrying the same symmetric
    /// COSE_Key and `kid`: this endpoint's and the peer's. They become CRED_I and
    /// CRED_R according to the handshake role, so both peers register the same
    /// pair with local and remote exchanged.
    ///
    /// Rejects credentials without a nonempty text `sub` claim and a pair with the same
    /// subject (draft-ietf-lake-edhoc-psk §3.1.2, §3.1.3), an empty `kid`, keys outside
    /// 16–32 bytes and a pair longer than 192 bytes in total.
    #[cfg(feature = "edhoc-psk")]
    pub fn psk(id: PeerId, local: &[u8], remote: &[u8]) -> Result<Self, Error> {
        let local_credential = parse_psk_credential(local)?;
        let remote_credential = parse_psk_credential(remote)?;
        let (
            lakers::CredentialKey::Symmetric(local_key),
            lakers::CredentialKey::Symmetric(remote_key),
        ) = (&local_credential.key, &remote_credential.key)
        else {
            return Err(Error::Edhoc);
        };
        if validation::credential_subject(local)? == validation::credential_subject(remote)?
            || local_credential.kid != remote_credential.kid
            || !same_key(local_key.as_slice(), remote_key.as_slice())
        {
            return Err(Error::Edhoc);
        }
        let split = u8::try_from(local.len()).map_err(|_| Error::Capacity)?;
        let mut credential =
            lakers::BufferCred::new_from_slice(local).map_err(|_| Error::Capacity)?;
        if credential.extend_from_slice(remote).is_err() {
            credential.wipe();
            return Err(Error::Capacity);
        }
        Ok(Self {
            id,
            credential,
            split,
        })
    }

    /// Builds a PSK peer with deterministic CCSs
    /// `{2: subject, 8: {1: {1: 4, 2: kid, -1: psk}}}`. Distinct subjects keep
    /// CRED_I and CRED_R distinct; the peer uses the same values exchanged.
    #[cfg(feature = "edhoc-psk")]
    pub fn from_psk(
        id: PeerId,
        kid: &[u8],
        psk: &[u8],
        local_subject: &str,
        remote_subject: &str,
    ) -> Result<Self, Error> {
        let local = Sensitive(validation::encode_psk_ccs(local_subject, kid, psk)?);
        let remote = Sensitive(validation::encode_psk_ccs(remote_subject, kid, psk)?);
        Self::psk(id, local.as_slice(), remote.as_slice())
    }

    #[cfg(any(feature = "server", feature = "client"))]
    /// Copies the peer out of long-lived storage and wipes the stored credential.
    pub(crate) fn take(&mut self) -> Self {
        let copy = self.clone();
        self.credential.wipe();
        copy
    }

    /// The authentication method this credential selects.
    pub fn method(&self) -> Method {
        #[cfg(feature = "edhoc-psk")]
        if self.split != 0 {
            return Method::Psk;
        }
        Method::StaticDh
    }

    /// Returns the byte-exact CCS of a method-3 peer. PSK credentials carry the
    /// key and are not exposed.
    pub fn credential_bytes(&self) -> Option<&[u8]> {
        (self.method() == Method::StaticDh).then_some(self.credential.as_slice())
    }

    /// Local and remote PSK credential bytes.
    #[cfg(feature = "edhoc-psk")]
    fn psk_bytes(&self) -> Result<(&[u8], &[u8]), Error> {
        let (local, remote) = self
            .credential
            .as_slice()
            .split_at_checked(usize::from(self.split))
            .ok_or(Error::Edhoc)?;
        if local.is_empty() {
            return Err(Error::Edhoc);
        }
        Ok((local, remote))
    }

    /// Local and remote PSK credentials, reparsed from the retained bytes.
    #[cfg(feature = "edhoc-psk")]
    fn psk_credentials(
        &self,
    ) -> Result<(Sensitive<lakers::Credential>, Sensitive<lakers::Credential>), Error> {
        let (local, remote) = self.psk_bytes()?;
        Ok((parse_psk_credential(local)?, parse_psk_credential(remote)?))
    }

    /// Builds a trusted CCS from an uncompressed P-256 public point.
    pub fn from_public_key(
        id: PeerId,
        kid: &[u8],
        public: &[u8; 65],
        encoding: CcsEncoding,
        provider: &mut impl CryptoProvider,
    ) -> Result<Self, Error> {
        if public[0] != 4 {
            return Err(Error::Edhoc);
        }
        provider.p256_validate(public)?;
        let ccs = validation::encode_ccs(kid, public, encoding)?;
        Self::new(id, &ccs)
    }

    // Method 3 only: PSK credentials have no CCS byte accessor.
    fn resolve(&self, id: &lakers::IdCred) -> Result<lakers::Credential, Error> {
        let credential = parse_credential(self.credential_bytes().ok_or(Error::Edhoc)?)?;
        let checked = lakers::credential_check_or_fetch(Some(credential), id.clone())
            .map_err(|_| Error::Edhoc)?;
        if checked.bytes != self.credential {
            return Err(Error::Edhoc);
        }
        Ok(checked)
    }
    // ID_CRED_PSK is a reference to the shared `kid`; Lakers refuses by-value PSKs.
    #[cfg(feature = "edhoc-psk")]
    fn psk_matches(&self, id: &lakers::IdCred) -> bool {
        let Ok(remote) = self
            .psk_bytes()
            .and_then(|(_, remote)| parse_psk_credential(remote))
        else {
            return false;
        };
        id.reference_only() == Ok(true)
            && remote
                .by_kid()
                .is_ok_and(|kid| kid.as_full_value() == id.as_full_value())
    }
}
impl core::fmt::Debug for TrustedPeer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrustedPeer")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Borrowed EDHOC credential identifier, preserving its complete CBOR value,
/// together with the method of the handshake that presented it.
#[derive(Clone, Copy)]
pub struct CredentialId<'a> {
    id: &'a lakers::IdCred,
    method: Method,
}
impl CredentialId<'_> {
    /// Full ID_CRED map, suitable for application-specific indexed lookup.
    pub fn as_bytes(&self) -> &[u8] {
        self.id.as_full_value()
    }
    /// The presenting handshake's method; only peers registered for it can match.
    pub fn method(&self) -> Method {
        self.method
    }
    /// Whether a registered credential matches this identifier and method.
    pub fn matches(&self, peer: &TrustedPeer) -> bool {
        if peer.method() != self.method {
            return false;
        }
        match self.method {
            Method::StaticDh => peer.resolve(self.id).is_ok(),
            #[cfg(feature = "edhoc-psk")]
            Method::Psk => peer.psk_matches(self.id),
        }
    }
}
/// Nonblocking credential lookup. Returned credentials are handshake snapshots.
/// A `kid` is scoped by the store's application namespace, not globally unique.
/// Ambiguous incoming identifiers must be rejected. Store updates affect future
/// authentication; established contexts retain their identity until retired.
pub trait CredentialStore {
    /// Finds the expected outgoing peer by its stable application identity.
    fn get(&self, peer: PeerId) -> Option<TrustedPeer>;
    /// Resolves an incoming ID_CRED within the store's trust namespace.
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer>;
}
impl<S: CredentialStore + ?Sized> CredentialStore for &S {
    fn get(&self, peer: PeerId) -> Option<TrustedPeer> {
        (**self).get(peer)
    }
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer> {
        (**self).find(id)
    }
}
impl<S: CredentialStore + ?Sized> CredentialStore for &mut S {
    fn get(&self, peer: PeerId) -> Option<TrustedPeer> {
        (**self).get(peer)
    }
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer> {
        (**self).find(id)
    }
}
impl CredentialStore for [TrustedPeer] {
    fn get(&self, peer: PeerId) -> Option<TrustedPeer> {
        self.iter().find(|p| p.id == peer).cloned()
    }
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer> {
        let mut matches = self.iter().filter(|peer| id.matches(peer));
        let peer = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(peer.clone())
    }
}
impl<const CREDENTIALS: usize> CredentialStore for [TrustedPeer; CREDENTIALS] {
    fn get(&self, peer: PeerId) -> Option<TrustedPeer> {
        CredentialStore::get(self.as_slice(), peer)
    }
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer> {
        self.as_slice().find(id)
    }
}
impl<const CREDENTIALS: usize> CredentialStore for heapless::Vec<TrustedPeer, CREDENTIALS> {
    fn get(&self, peer: PeerId) -> Option<TrustedPeer> {
        CredentialStore::get(self.as_slice(), peer)
    }
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer> {
        CredentialStore::find(self.as_slice(), id)
    }
}
/// Bounded in-memory store; applications may instead implement `CredentialStore`.
pub struct TrustedPeers<const CREDENTIALS: usize = 16>(heapless::Vec<TrustedPeer, CREDENTIALS>);
impl<const CREDENTIALS: usize> Default for TrustedPeers<CREDENTIALS> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const CREDENTIALS: usize> TrustedPeers<CREDENTIALS> {
    /// Creates an empty credential store.
    pub const fn new() -> Self {
        Self(heapless::Vec::new())
    }
    /// Inserts or replaces a peer's credential for subsequent authentication.
    pub fn insert(&mut self, peer: TrustedPeer) -> Result<(), Error> {
        if let Some(previous) = self.0.iter_mut().find(|p| p.id == peer.id) {
            *previous = peer;
            Ok(())
        } else {
            self.0.push(peer).map_err(|_| Error::Capacity)
        }
    }
    /// Removes trust for subsequent authentication; established contexts are unchanged.
    pub fn remove(&mut self, peer: PeerId) {
        crate::oscore::retain_wiped(&mut self.0, |p| p.id != peer);
    }
}
impl<const CREDENTIALS: usize> CredentialStore for TrustedPeers<CREDENTIALS> {
    fn get(&self, peer: PeerId) -> Option<TrustedPeer> {
        CredentialStore::get(&self.0, peer)
    }
    fn find(&self, id: CredentialId<'_>) -> Option<TrustedPeer> {
        CredentialStore::find(&self.0, id)
    }
}

struct ParsedPeer {
    id: PeerId,
    credential: lakers::Credential,
}
// Release lookup and reconstruction scratch before entering verification.
#[inline(never)]
fn find_credential(
    store: &(impl CredentialStore + ?Sized),
    id: &lakers::IdCred,
) -> Result<ParsedPeer, Error> {
    let peer = store
        .find(CredentialId {
            id,
            method: Method::StaticDh,
        })
        .ok_or(Error::Edhoc)?;
    let credential = parse_credential(peer.credential_bytes().ok_or(Error::Edhoc)?)?;
    Ok(ParsedPeer {
        id: peer.id,
        credential,
    })
}

#[cfg(feature = "edhoc-psk")]
struct PskPeer {
    id: PeerId,
    local: Sensitive<lakers::Credential>,
    remote: Sensitive<lakers::Credential>,
}
#[cfg(feature = "edhoc-psk")]
#[inline(never)]
fn find_psk_credential(
    store: &(impl CredentialStore + ?Sized),
    id: &lakers::IdCred,
) -> Result<PskPeer, Error> {
    let peer = store
        .find(CredentialId {
            id,
            method: Method::Psk,
        })
        .ok_or(Error::Edhoc)?;
    let (local, remote) = peer.psk_credentials()?;
    Ok(PskPeer {
        id: peer.id,
        local,
        remote,
    })
}
// Registration-time comparison; constant time keeps it safe to reuse.
#[cfg(feature = "edhoc-psk")]
fn same_key(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// Exported material for a fresh volatile OSCORE epoch; secrets zeroize on drop.
pub struct KeyMaterial {
    secret: Zeroizing<[u8; 16]>,
    salt: Zeroizing<[u8; 8]>,
    sender: heapless::Vec<u8, 7>,
    recipient: heapless::Vec<u8, 7>,
    peer: PeerId,
}
impl KeyMaterial {
    /// Derives the context, then discards the EDHOC exporter secrets.
    pub fn into_context(self, provider: &mut impl CryptoProvider) -> Result<Context, Error> {
        self.into_bounded_context(provider)
    }

    /// Derives an EDHOC context with explicit ID Context storage capacity.
    /// EDHOC supplies no OSCORE ID Context, so zero capacity is sufficient.
    pub fn into_bounded_context<const ID_CONTEXT_BYTES: usize>(
        self,
        provider: &mut impl CryptoProvider,
    ) -> Result<BoundedContext<ID_CONTEXT_BYTES>, Error> {
        BoundedContext::derive(
            provider,
            &self.secret[..],
            Some(&self.salt[..]),
            &self.sender,
            &self.recipient,
            None,
            self.peer,
        )
    }
}
impl core::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Initiator waiting for message_2, without owning its crypto provider.
pub struct Initiator {
    state: Sensitive<lakers::WaitM2>,
    connection: lakers::ConnId,
}
impl Initiator {
    #[cfg(any(feature = "server", feature = "client"))]
    /// Copies the handshake out of long-lived storage and wipes it there.
    pub(crate) fn take(&mut self) -> Self {
        Self {
            state: self.state.take(),
            connection: self.connection,
        }
    }
    /// Local connection identifier reserved during this handshake.
    pub fn connection_id(&self) -> &[u8] {
        self.connection.as_slice()
    }
    /// Starts `method` with suite 2. Preferred suite numbers may precede 2, preserving
    /// the RFC 9529 negotiation trace without claiming support for those suites.
    /// The expected peer's [`TrustedPeer::method`] selects the method.
    pub fn start<const MESSAGE_BYTES: usize>(
        provider: &mut impl CryptoProvider,
        method: Method,
        connection_id: &[u8],
        preferences: &[u8],
    ) -> Result<(Self, Packet<MESSAGE_BYTES>), Error> {
        let connection = lakers::ConnId::from_slice(connection_id).ok_or(Error::Malformed)?;
        if connection_id.len() > 7 || preferences.last() != Some(&2) {
            return Err(Error::Malformed);
        }
        let fault = Cell::new(false);
        let mut crypto = Bridge::with_preferences(provider, &fault, preferences);
        let suites =
            lakers::EdhocBuffer::new_from_slice(preferences).map_err(|_| Error::Capacity)?;
        let (mut x, g_x) = crypto.p256_key_pair_checked()?;
        let start = Sensitive(lakers::InitiatorStart {
            suites_i: suites,
            method: method.lakers(),
            x,
            g_x,
        });
        x.zeroize();
        let result =
            lakers::i_prepare_message_1(&start, &mut crypto, connection, &lakers::EadItems::new());
        let (state, message) = result.map_err(|_| Error::Edhoc)?;
        let state = Sensitive(state);
        drop(start);
        check(&fault)?;
        Ok((
            Self { state, connection },
            Packet::copy_from(message.as_slice())?,
        ))
    }
    /// Verifies message_2 and returns message_3 and a fresh OSCORE key epoch.
    /// No message_4 is used; a protected application response confirms the keys.
    ///
    /// Method 3 requires `identity` and authenticates the responder here. Method 4
    /// ignores `identity` and `by_value`: its message_2 carries no MAC, so the
    /// responder is authenticated only by the first OSCORE response verified with
    /// the returned keys (draft-ietf-lake-edhoc-psk §8). Keep the keys volatile
    /// until then.
    // The single endpoint call site reuses message scratch across this transition.
    // Multiple application call sites may trade more flash for the smaller frame.
    #[inline(always)]
    pub fn finish<const MESSAGE_BYTES: usize>(
        self,
        provider: &mut impl CryptoProvider,
        identity: Option<&Identity>,
        expected: &TrustedPeer,
        message_2: &[u8],
        by_value: bool,
    ) -> Result<(Packet<MESSAGE_BYTES>, KeyMaterial), Error> {
        self.finish_with(provider, identity, expected, message_2, by_value, None)
    }
    /// Test seam: [`Initiator::finish`] sending the encoded EAD items `ead_3`; for
    /// method 4, `by_value` sends ID_CRED_PSK by value, which peers must reject.
    #[cfg(any(test, feature = "_test-support"))]
    #[doc(hidden)]
    pub fn finish_with_ead<const MESSAGE_BYTES: usize>(
        self,
        provider: &mut impl CryptoProvider,
        identity: Option<&Identity>,
        expected: &TrustedPeer,
        message_2: &[u8],
        by_value: bool,
        ead_3: &[u8],
    ) -> Result<(Packet<MESSAGE_BYTES>, KeyMaterial), Error> {
        let ead = lakers::parse_eads(ead_3).map_err(|_| Error::Malformed)?;
        self.finish_with(
            provider,
            identity,
            expected,
            message_2,
            by_value,
            Some(&ead),
        )
    }
    #[inline(always)]
    fn finish_with<const MESSAGE_BYTES: usize>(
        self,
        provider: &mut impl CryptoProvider,
        identity: Option<&Identity>,
        expected: &TrustedPeer,
        message_2: &[u8],
        by_value: bool,
        ead_3: Option<&lakers::EadItems>,
    ) -> Result<(Packet<MESSAGE_BYTES>, KeyMaterial), Error> {
        let message =
            lakers::BufferMessage2::new_from_slice(message_2).map_err(|_| Error::Malformed)?;
        let fault = Cell::new(false);
        let mut crypto = Bridge::new(provider, &fault);
        let (processing, remote, details, ead) =
            lakers::i_parse_message_2(&self.state, &mut crypto, &message)
                .map_err(|_| Error::Edhoc)?;
        let processing = Sensitive(processing);
        check(&fault)?;
        ead.processed_critical_items().map_err(|_| Error::Edhoc)?;
        if remote.as_slice() == self.connection.as_slice() {
            return Err(Error::Edhoc);
        }
        let message_3 = match details {
            lakers::ParsedMessage2Details::StatStat { id_cred_r } => {
                validation::plaintext_2(processing.plaintext_2.as_slice())?;
                let identity = identity.ok_or(Error::Edhoc)?;
                let credential = expected.resolve(&id_cred_r)?;
                mac_context_fits(Some(&remote), &id_cred_r, &credential, &ead)?;
                let state = lakers::i_verify_message_2(
                    &processing,
                    &mut crypto,
                    credential,
                    lakers::InitiatorIdentity::StatStat {
                        i: *identity.private,
                    },
                )
                .map_err(|_| Error::Edhoc)?;
                let state = Sensitive(state);
                drop(processing);
                check(&fault)?;
                prepare_message_3(
                    &state,
                    &mut crypto,
                    &fault,
                    parse_credential(identity.credential_bytes())?,
                    transfer(by_value),
                    ead_3,
                )?
            }
            #[cfg(feature = "edhoc-psk")]
            lakers::ParsedMessage2Details::Psk {} => {
                validation::plaintext_2_psk(processing.plaintext_2.as_slice())?;
                let (local, remote) = expected.psk_credentials()?;
                let state = lakers::i_verify_message_2(
                    &processing,
                    &mut crypto,
                    (*remote).clone(),
                    lakers::InitiatorIdentity::Psk,
                )
                .map_err(|_| Error::Edhoc)?;
                let state = Sensitive(state);
                drop(processing);
                check(&fault)?;
                // ID_CRED_PSK identifies the key and is never sent by value; only the
                // `finish_with_ead` test seam passes `ead_3` and may override that.
                #[cfg(not(any(test, feature = "_test-support")))]
                let transfer = lakers::CredentialTransfer::ByReference;
                #[cfg(any(test, feature = "_test-support"))]
                let transfer = match ead_3 {
                    Some(_) => transfer(by_value),
                    None => lakers::CredentialTransfer::ByReference,
                };
                prepare_message_3(
                    &state,
                    &mut crypto,
                    &fault,
                    (*local).clone(),
                    transfer,
                    ead_3,
                )?
            }
            #[allow(unreachable_patterns, reason = "method 4 is feature-gated")]
            _ => return Err(Error::Edhoc),
        };
        let (wait, message_3) = message_3;
        let mut completed =
            Sensitive(lakers::i_complete_without_message_4(&wait).map_err(|_| Error::Edhoc)?);
        drop(wait);
        let material = export(
            &mut completed,
            &mut crypto,
            &fault,
            remote.as_slice(),
            self.connection.as_slice(),
            expected.id,
        )?;
        Ok((Packet::copy_from(message_3.as_slice())?, material))
    }
}
fn prepare_message_3<P: CryptoProvider>(
    state: &lakers::ProcessedM2,
    crypto: &mut Bridge<'_, P>,
    fault: &Cell<bool>,
    credential: lakers::Credential,
    transfer: lakers::CredentialTransfer,
    ead_3: Option<&lakers::EadItems>,
) -> Result<(Sensitive<lakers::WaitM4>, lakers::BufferMessage3), Error> {
    let empty;
    let ead_3 = match ead_3 {
        Some(ead) => ead,
        None => {
            empty = lakers::EadItems::new();
            &empty
        }
    };
    if matches!(credential.key, lakers::CredentialKey::Symmetric(_)) {
        th_4_ead_fits(ead_3)?;
    } else {
        mac_context_fits(None, &id_cred(&credential, transfer)?, &credential, ead_3)?;
    }
    let (wait, message_3, prk) =
        lakers::i_prepare_message_3(state, crypto, credential, transfer, ead_3)
            .map_err(|_| Error::Edhoc)?;
    let wait = Sensitive(wait);
    let _prk = Zeroizing::new(prk);
    check(fault)?;
    Ok((wait, message_3))
}

/// Responder waiting for message_3, with secrets zeroized when the session expires.
pub struct Responder {
    state: Sensitive<ResponderState>,
    local: lakers::ConnId,
    remote: lakers::ConnId,
}
// Reconstruct before the completion call so its crypto frame does not reserve
// both retained and method-generic representations.
struct ExpandedResponder {
    state: Sensitive<lakers::WaitM3>,
    local: lakers::ConnId,
    remote: lakers::ConnId,
}
// Lakers' method-generic state also reserves a PSK credential. Neither method
// needs it between messages; expand through its public API while processing message_3.
#[derive(Clone)]
struct ResponderState {
    y: [u8; 32],
    prk_3e2m: [u8; 32],
    th_3: [u8; 32],
    #[cfg(feature = "edhoc-psk")]
    psk: bool,
}
impl ResponderState {
    fn retain(state: &lakers::WaitM3) -> Result<Sensitive<Self>, Error> {
        #[cfg(feature = "edhoc-psk")]
        let psk = matches!(
            state.method_specifics,
            lakers::WaitM3MethodSpecifics::Psk { .. }
        );
        #[cfg(not(feature = "edhoc-psk"))]
        if !matches!(
            state.method_specifics,
            lakers::WaitM3MethodSpecifics::StatStat {}
        ) {
            return Err(Error::Edhoc);
        }
        Ok(Sensitive(Self {
            y: state.y,
            prk_3e2m: state.prk_3e2m,
            th_3: state.th_3,
            #[cfg(feature = "edhoc-psk")]
            psk,
        }))
    }
    fn expand(&self) -> Sensitive<lakers::WaitM3> {
        #[cfg(feature = "edhoc-psk")]
        let method_specifics = if self.psk {
            lakers::WaitM3MethodSpecifics::Psk {
                cred_r: psk_placeholder(),
            }
        } else {
            lakers::WaitM3MethodSpecifics::StatStat {}
        };
        #[cfg(not(feature = "edhoc-psk"))]
        let method_specifics = lakers::WaitM3MethodSpecifics::StatStat {};
        Sensitive(lakers::WaitM3 {
            method_specifics,
            y: self.y,
            prk_3e2m: self.prk_3e2m,
            th_3: self.th_3,
        })
    }
}
impl Responder {
    #[cfg(any(feature = "server", feature = "client"))]
    /// Copies the handshake out of long-lived storage and wipes it there.
    pub(crate) fn take(&mut self) -> Self {
        Self {
            state: self.state.take(),
            local: self.local,
            remote: self.remote,
        }
    }
    /// Processes message_1 using Lakers, returning message_2 and bounded session state.
    /// Method 3 requires `identity`; method 4 (with `edhoc-psk`) ignores it and `by_value`.
    pub fn start<const MESSAGE_BYTES: usize>(
        provider: &mut impl CryptoProvider,
        identity: Option<&Identity>,
        connection_id: &[u8],
        message_1: &[u8],
        by_value: bool,
    ) -> Result<(Self, Packet<MESSAGE_BYTES>), Error> {
        Self::start_with(provider, identity, connection_id, message_1, by_value, None)
    }
    /// Test seam: [`Responder::start`] sending the encoded EAD items `ead_2`.
    #[cfg(any(test, feature = "_test-support"))]
    #[doc(hidden)]
    pub fn start_with_ead<const MESSAGE_BYTES: usize>(
        provider: &mut impl CryptoProvider,
        identity: Option<&Identity>,
        connection_id: &[u8],
        message_1: &[u8],
        by_value: bool,
        ead_2: &[u8],
    ) -> Result<(Self, Packet<MESSAGE_BYTES>), Error> {
        let ead = lakers::parse_eads(ead_2).map_err(|_| Error::Malformed)?;
        Self::start_with(
            provider,
            identity,
            connection_id,
            message_1,
            by_value,
            Some(&ead),
        )
    }
    fn start_with<const MESSAGE_BYTES: usize>(
        provider: &mut impl CryptoProvider,
        identity: Option<&Identity>,
        connection_id: &[u8],
        message_1: &[u8],
        by_value: bool,
        ead_2: Option<&lakers::EadItems>,
    ) -> Result<(Self, Packet<MESSAGE_BYTES>), Error> {
        validation::message_1(message_1)?;
        let local = lakers::ConnId::from_slice(connection_id).ok_or(Error::Malformed)?;
        if connection_id.len() > 7 {
            return Err(Error::Malformed);
        }
        let message =
            lakers::BufferMessage1::new_from_slice(message_1).map_err(|_| Error::Malformed)?;
        let fault = Cell::new(false);
        let mut crypto = Bridge::new(provider, &fault);
        let (mut y, g_y) = crypto.p256_key_pair_checked()?;
        let start = Sensitive(lakers::ResponderStart { y, g_y });
        y.zeroize();
        let result = lakers::r_process_message_1(&start, &mut crypto, &message);
        let (processed, remote, ead) = result.map_err(|_| Error::Edhoc)?;
        let processed = Sensitive(processed);
        drop(start);
        check(&fault)?;
        ead.processed_critical_items().map_err(|_| Error::Edhoc)?;
        if local.as_slice() == remote.as_slice() {
            return Err(Error::Edhoc);
        }
        let empty;
        let ead_2 = match ead_2 {
            Some(ead) => ead,
            None => {
                empty = lakers::EadItems::new();
                &empty
            }
        };
        let (credential, details) = match processed.method {
            lakers::EDHOCMethod::StatStat => {
                let identity = identity.ok_or(Error::Edhoc)?;
                let credential = parse_credential(identity.credential_bytes())?;
                let id = id_cred(&credential, transfer(by_value))?;
                mac_context_fits(Some(&local), &id, &credential, ead_2)?;
                (
                    credential,
                    lakers::PrepareMessage2Details::StatStat {
                        r: &identity.private,
                        cred_transfer: transfer(by_value),
                    },
                )
            }
            // CRED_R is selected by ID_CRED_PSK in message_3; see `verify_message_3_psk`.
            #[cfg(feature = "edhoc-psk")]
            lakers::EDHOCMethod::PSK => (psk_placeholder(), lakers::PrepareMessage2Details::Psk),
            _ => return Err(Error::Edhoc),
        };
        let (state, message) =
            lakers::r_prepare_message_2(&processed, &mut crypto, credential, details, local, ead_2)
                .map_err(|_| Error::Edhoc)?;
        let state = Sensitive(state);
        drop(processed);
        check(&fault)?;
        let retained = ResponderState::retain(&state)?;
        drop(state);
        Ok((
            Self {
                state: retained,
                local,
                remote,
            },
            Packet::copy_from(message.as_slice())?,
        ))
    }
    /// Local connection identifier, used to match sequential/combined message_3.
    pub fn connection_id(&self) -> &[u8] {
        self.local.as_slice()
    }
    /// Authenticates message_3 against registered credentials, then exports keys.
    pub fn finish(
        self,
        provider: &mut impl CryptoProvider,
        trusted: &(impl CredentialStore + ?Sized),
        message_3: &[u8],
    ) -> Result<KeyMaterial, Error> {
        self.expand()
            .finish_inner(provider, trusted, message_3, false)
            .map(|(material, _)| material)
    }
    /// Authenticates message_3 and produces optional explicit key confirmation.
    /// Sequential CoAP peers may require message_4 before sending application data.
    pub fn finish_with_message_4(
        self,
        provider: &mut impl CryptoProvider,
        trusted: &(impl CredentialStore + ?Sized),
        message_3: &[u8],
    ) -> Result<(KeyMaterial, Packet<64>), Error> {
        self.expand()
            .finish_inner(provider, trusted, message_3, true)
    }
    fn expand(self) -> ExpandedResponder {
        ExpandedResponder {
            state: self.state.expand(),
            local: self.local,
            remote: self.remote,
        }
    }
}
impl ExpandedResponder {
    fn finish_inner(
        // Method 4 replaces the placeholder CRED_R in place.
        #[cfg_attr(not(feature = "edhoc-psk"), expect(unused_mut))] mut self,
        provider: &mut impl CryptoProvider,
        trusted: &(impl CredentialStore + ?Sized),
        message_3: &[u8],
        confirm: bool,
    ) -> Result<(KeyMaterial, Packet<64>), Error> {
        validation::message_3(message_3)?;
        let message =
            lakers::BufferMessage3::new_from_slice(message_3).map_err(|_| Error::Malformed)?;
        let fault = Cell::new(false);
        let mut crypto = Bridge::new(provider, &fault);
        let (processed, peer) = match self.state.method_specifics {
            lakers::WaitM3MethodSpecifics::StatStat {} => {
                verify_message_3(&self.state, &mut crypto, &fault, trusted, &message)?
            }
            #[cfg(feature = "edhoc-psk")]
            lakers::WaitM3MethodSpecifics::Psk { .. } => {
                verify_message_3_psk(&mut self.state, &mut crypto, &fault, trusted, &message)?
            }
            #[cfg(not(feature = "edhoc-psk"))]
            lakers::WaitM3MethodSpecifics::Psk { .. } => return Err(Error::Edhoc),
        };
        let (mut completed, message_4) = if confirm {
            let (completed, message) =
                lakers::r_prepare_message_4(&processed, &mut crypto, &lakers::EadItems::new())
                    .map_err(|_| Error::Edhoc)?;
            let completed = Sensitive(completed);
            check(&fault)?;
            (completed, Packet::copy_from(message.as_slice())?)
        } else {
            (
                Sensitive(
                    lakers::r_complete_without_message_4(&processed).map_err(|_| Error::Edhoc)?,
                ),
                Packet::new(),
            )
        };
        drop(processed);
        let material = export(
            &mut completed,
            &mut crypto,
            &fault,
            self.remote.as_slice(),
            self.local.as_slice(),
            peer,
        )?;
        Ok((material, message_4))
    }
}
fn verify_message_3<P: CryptoProvider>(
    state: &lakers::WaitM3,
    crypto: &mut Bridge<'_, P>,
    fault: &Cell<bool>,
    trusted: &(impl CredentialStore + ?Sized),
    message: &lakers::BufferMessage3,
) -> Result<(Sensitive<lakers::ProcessedM3>, PeerId), Error> {
    crypto.plaintext_3 = Some(validation::plaintext_3);
    let (processing, id, ead) =
        lakers::r_parse_message_3(state, crypto, message).map_err(|_| Error::Edhoc)?;
    let processing = Sensitive(processing);
    check(fault)?;
    ead.processed_critical_items().map_err(|_| Error::Edhoc)?;
    let trusted = find_credential(trusted, &id)?;
    mac_context_fits(None, &id, &trusted.credential, &ead)?;
    // Cloning instead of moving keeps the M4/M33 verification frame smaller.
    let (processed, prk) =
        lakers::r_verify_message_3(&processing, crypto, trusted.credential.clone())
            .map_err(|_| Error::Edhoc)?;
    let processed = Sensitive(processed);
    let _prk = Zeroizing::new(prk);
    drop(processing);
    check(fault)?;
    Ok((processed, trusted.id))
}
// Lakers fixes CRED_R when preparing message_2, but the responder learns which
// PSK, CRED_I and CRED_R apply only from ID_CRED_PSK in message_3 (draft §5.3.3).
// A first parse recovers ID_CRED_PSK: Lakers decrypts it with KEYSTREAM_3A,
// rejects a by-value identifier, and calls the resolver before any AEAD. The
// second parse uses the selected credentials and authenticates CIPHERTEXT_3B.
#[cfg(feature = "edhoc-psk")]
fn verify_message_3_psk<P: CryptoProvider>(
    state: &mut lakers::WaitM3,
    crypto: &mut Bridge<'_, P>,
    fault: &Cell<bool>,
    trusted: &(impl CredentialStore + ?Sized),
    message: &lakers::BufferMessage3,
) -> Result<(Sensitive<lakers::ProcessedM3>, PeerId), Error> {
    let captured = Cell::new(None);
    let identify = lakers::r_parse_message_3_with_cred_resolver(state, crypto, message, |id| {
        captured.set(Some(id.clone()));
        Err(lakers::EDHOCError::UnexpectedCredential)
    });
    if identify.is_ok() {
        return Err(Error::Edhoc);
    }
    check(fault)?;
    let id = captured.take().ok_or(Error::Edhoc)?;
    let peer = find_psk_credential(trusted, &id)?;
    let mut previous = core::mem::replace(
        &mut state.method_specifics,
        lakers::WaitM3MethodSpecifics::Psk {
            cred_r: (*peer.local).clone(),
        },
    );
    previous.wipe();
    crypto.plaintext_3 = Some(validation::plaintext_3b);
    let (processing, _, ead) =
        lakers::r_parse_message_3_with_cred_resolver(state, crypto, message, |_| {
            Ok((*peer.remote).clone())
        })
        .map_err(|_| Error::Edhoc)?;
    let processing = Sensitive(processing);
    check(fault)?;
    ead.processed_critical_items().map_err(|_| Error::Edhoc)?;
    th_4_ead_fits(&ead)?;
    let (processed, prk) = lakers::r_verify_message_3(&processing, crypto, (*peer.remote).clone())
        .map_err(|_| Error::Edhoc)?;
    let processed = Sensitive(processed);
    let _prk = Zeroizing::new(prk);
    drop(processing);
    check(fault)?;
    Ok((processed, peer.id))
}
// Stands in for CRED_R until message_3 selects it; carries no secret.
#[cfg(feature = "edhoc-psk")]
fn psk_placeholder() -> lakers::Credential {
    lakers::Credential {
        bytes: lakers::BufferCred::new(),
        key: lakers::CredentialKey::Symmetric(ZERO_PSK),
        kid: None,
        cred_type: lakers::CredentialType::CCS_PSK,
    }
}
#[cfg(feature = "edhoc-psk")]
const ZERO_PSK: lakers::BufferPsk =
    match lakers::BufferPsk::new_from_slice(&[0; lakers::MAX_PSK_LEN]) {
        Ok(psk) => psk,
        Err(_) => panic!("placeholder PSK length"),
    };
fn id_cred(
    credential: &lakers::Credential,
    transfer: lakers::CredentialTransfer,
) -> Result<lakers::IdCred, Error> {
    match transfer {
        lakers::CredentialTransfer::ByValue => credential.by_value(),
        lakers::CredentialTransfer::ByReference => credential.by_kid(),
    }
    .map_err(|_| Error::Edhoc)
}
// Lakers builds the MAC_2/MAC_3 context (RFC 9528 §5.3.2, §5.4.2) in a fixed buffer
// and unwraps the result. Its inputs include the peer's EAD and ID_CRED and the
// locally stored credential, so check the length before the MAC is computed.
fn mac_context_fits(
    connection: Option<&lakers::ConnId>,
    id_cred: &lakers::IdCred,
    credential: &lakers::Credential,
    ead: &lakers::EadItems,
) -> Result<(), Error> {
    let length = connection.map_or(0, |c| c.as_cbor().len())
        + id_cred.as_full_value().len()
        + 2
        + lakers::SHA256_DIGEST_LEN
        + credential.bytes.len()
        + encoded_ead_len(ead)?;
    if length > lakers::MAX_KDF_CONTEXT_LEN {
        return Err(Error::Edhoc);
    }
    Ok(())
}
// Lakers re-encodes method-4 EAD_3 into a MAX_EAD_LEN buffer for TH_4 and unwraps.
fn th_4_ead_fits(ead: &lakers::EadItems) -> Result<(), Error> {
    if encoded_ead_len(ead)? > lakers::MAX_EAD_LEN {
        return Err(Error::Edhoc);
    }
    Ok(())
}
// Fails for an item Lakers cannot re-encode. Keeps the scratch out of callers' frames.
#[inline(never)]
fn encoded_ead_len(ead: &lakers::EadItems) -> Result<usize, Error> {
    if ead.is_empty() {
        return Ok(0);
    }
    let mut encoded = lakers::BufferContext::new();
    ead.encode(&mut encoded).map_err(|_| Error::Edhoc)?;
    Ok(encoded.len())
}
fn transfer(by_value: bool) -> lakers::CredentialTransfer {
    if by_value {
        lakers::CredentialTransfer::ByValue
    } else {
        lakers::CredentialTransfer::ByReference
    }
}
fn check(fault: &Cell<bool>) -> Result<(), Error> {
    if fault.get() {
        Err(Error::Edhoc)
    } else {
        Ok(())
    }
}
fn export<P: CryptoProvider>(
    completed: &mut lakers::Completed,
    crypto: &mut Bridge<'_, P>,
    fault: &Cell<bool>,
    sender: &[u8],
    recipient: &[u8],
    peer: PeerId,
) -> Result<KeyMaterial, Error> {
    let mut secret = Zeroizing::new([0; 16]);
    let mut salt = Zeroizing::new([0; 8]);
    lakers::edhoc_exporter(completed, crypto, 0, &[], &mut secret[..]);
    lakers::edhoc_exporter(completed, crypto, 1, &[], &mut salt[..]);
    completed.prk_out.zeroize();
    completed.prk_exporter.zeroize();
    check(fault)?;
    Ok(KeyMaterial {
        secret,
        salt,
        sender: heapless::Vec::from_slice(sender).map_err(|_| Error::Malformed)?,
        recipient: heapless::Vec::from_slice(recipient).map_err(|_| Error::Malformed)?,
        peer,
    })
}

/// Returns the encoded length of the CBOR byte-string message_3 prefix in a combined payload.
#[cfg(any(
    feature = "server",
    feature = "client",
    all(test, feature = "software-crypto")
))]
pub(crate) fn combined_message_3_length(payload: &[u8]) -> Result<usize, Error> {
    validation::bstr_end(payload)
}
/// Splits a sequential message_3's connection-ID prefix, preserving message bytes.
#[cfg(any(
    feature = "server",
    feature = "client",
    all(test, feature = "software-crypto")
))]
pub(crate) fn sequential_message_3(payload: &[u8]) -> Result<(lakers::ConnId, &[u8]), Error> {
    let (id, position) = validation::prefix(payload)?;
    let rest = payload.get(position..).ok_or(Error::Malformed)?;
    if rest.is_empty() {
        return Err(Error::Malformed);
    }
    Ok((id, rest))
}

/// Adapter from the public provider to Lakers' infallible primitive contract.
/// EDH-12: any provider error latches failure; callers check it after every
/// transition before accepting output or installing a context.
pub(crate) struct Bridge<'a, P> {
    provider: &'a mut P,
    fault: &'a Cell<bool>,
    preferences: &'a [u8],
    // Checks authenticated message_3 plaintext before Lakers decodes it.
    plaintext_3: Option<Validator>,
}
type Validator = fn(&[u8]) -> Result<(), Error>;
impl<P> core::fmt::Debug for Bridge<'_, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}
impl<'a, P: CryptoProvider> Bridge<'a, P> {
    /// Borrows a provider and a fault latch; the caller must reject a latched session.
    pub fn new(provider: &'a mut P, fault: &'a Cell<bool>) -> Self {
        Self {
            provider,
            fault,
            preferences: &[2],
            plaintext_3: None,
        }
    }
    fn with_preferences(provider: &'a mut P, fault: &'a Cell<bool>, preferences: &'a [u8]) -> Self {
        Self {
            provider,
            fault,
            preferences,
            plaintext_3: None,
        }
    }
    fn value<T: Default>(&self, result: Result<T, Error>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => {
                self.fault.set(true);
                T::default()
            }
        }
    }
    fn p256_key_pair_checked(&mut self) -> Result<([u8; 32], [u8; 32]), Error> {
        self.provider.p256_key_pair()
    }
}
impl<P: CryptoProvider> lakers::Crypto for Bridge<'_, P> {
    type HashInProcess<'a>
        = ProviderHash<'a, P>
    where
        Self: 'a;
    fn supported_suites(&self) -> lakers::EdhocBuffer<{ lakers::MAX_SUITES_LEN }> {
        lakers::EdhocBuffer::new_from_slice(self.preferences).unwrap_or_default()
    }
    fn sha256_digest(&mut self, message: &[u8]) -> [u8; 32] {
        let result = self.provider.sha256(message);
        self.value(result)
    }
    fn sha256_start<'a>(&'a mut self) -> ProviderHash<'a, P> {
        let state = self
            .provider
            .sha256_start()
            .map_err(|_| self.fault.set(true))
            .ok();
        ProviderHash {
            state,
            fault: self.fault,
        }
    }
    fn hkdf_expand(&mut self, prk: &[u8; 32], info: &[u8], result: &mut [u8]) {
        if self.provider.hkdf_expand(prk, info, result).is_err() {
            self.fault.set(true);
            result.zeroize();
        }
    }
    fn hkdf_extract(&mut self, salt: &[u8; 32], ikm: &[u8; 32]) -> [u8; 32] {
        let result = self.provider.hkdf_extract(Some(salt), ikm);
        self.value(result)
    }
    fn hkdf_extract_psk(&mut self, salt: &[u8; 32], ikm: &lakers::BufferPsk) -> [u8; 32] {
        let result = self.provider.hkdf_extract(Some(salt), ikm.as_slice());
        self.value(result)
    }
    fn aes_ccm_encrypt<const MESSAGE_BYTES: usize, T: lakers::CcmTagLen>(
        &mut self,
        key: &[u8; 16],
        iv: &[u8; 13],
        ad: &[u8],
        plaintext: &[u8],
    ) -> lakers::EdhocBuffer<MESSAGE_BYTES> {
        let mut output = lakers::EdhocBuffer::<MESSAGE_BYTES>::new();
        let result = (|| {
            if T::LEN != 8 {
                return Err(Error::Protection);
            }
            // Plaintext must fit the output as well as leave room for its tag.
            if !plaintext
                .len()
                .checked_add(8)
                .is_some_and(|n| n <= MESSAGE_BYTES)
            {
                return Err(Error::Capacity);
            }
            let mut bytes = Zeroizing::new([0u8; MESSAGE_BYTES]);
            let body = bytes.get_mut(..plaintext.len()).ok_or(Error::Capacity)?;
            body.copy_from_slice(plaintext);
            let tag = self.provider.encrypt(key, iv, ad, body)?;
            output
                .extend_from_slice(body)
                .map_err(|_| Error::Capacity)?;
            output
                .extend_from_slice(&tag)
                .map_err(|_| Error::Capacity)?;
            Ok(())
        })();
        if result.is_err() {
            self.fault.set(true);
            return lakers::EdhocBuffer::new();
        }
        output
    }
    fn aes_ccm_decrypt<const MESSAGE_BYTES: usize, T: lakers::CcmTagLen>(
        &mut self,
        key: &[u8; 16],
        iv: &[u8; 13],
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<lakers::EdhocBuffer<MESSAGE_BYTES>, lakers::EDHOCError> {
        if T::LEN != 8 || ciphertext.len() < 8 {
            self.fault.set(true);
            return Err(lakers::EDHOCError::ParsingError);
        }
        let length = ciphertext.len() - 8;
        let mut bytes = Zeroizing::new([0u8; MESSAGE_BYTES]);
        let Some(body) = bytes.get_mut(..length) else {
            self.fault.set(true);
            return Err(lakers::EDHOCError::EncodingError);
        };
        body.copy_from_slice(&ciphertext[..length]);
        let tag = ciphertext[length..]
            .try_into()
            .map_err(|_| lakers::EDHOCError::ParsingError)?;
        if self.provider.decrypt(key, iv, ad, body, tag).is_err() {
            self.fault.set(true);
            return Err(lakers::EDHOCError::MacVerificationFailed);
        }
        if self
            .plaintext_3
            .is_some_and(|validate| validate(body).is_err())
        {
            self.fault.set(true);
            return Err(lakers::EDHOCError::ParsingError);
        }
        lakers::EdhocBuffer::new_from_slice(body).map_err(|_| lakers::EDHOCError::EncodingError)
    }
    fn p256_ecdh(&mut self, private: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
        let result = self.provider.p256_ecdh(private, public);
        self.value(result)
    }
    fn get_random_byte(&mut self) -> u8 {
        let mut byte = [0];
        self.provider.random(&mut byte);
        byte[0]
    }
    fn p256_generate_key_pair(&mut self) -> ([u8; 32], [u8; 32]) {
        let result = self.provider.p256_key_pair();
        self.value(result)
    }
}

/// Bounded streaming-hash bridge to Lakers' digest-0.10 contract.
/// Every byte is hashed by the application's provider, including hardware backends.
///
/// # Panics
/// `Digest::new`, `new_with_prefix` and `digest` have no provider and are API misuse.
/// Lakers obtains this type only through `Crypto::sha256_start`.
pub(crate) struct ProviderHash<'a, P: CryptoProvider + 'a> {
    state: Option<P::Sha256<'a>>,
    fault: &'a Cell<bool>,
}
impl<P: CryptoProvider> digest_legacy::OutputSizeUser for ProviderHash<'_, P> {
    type OutputSize = digest_legacy::consts::U32;
}
impl<P: CryptoProvider> digest_legacy::Digest for ProviderHash<'_, P> {
    fn new() -> Self {
        panic!("construct through the crypto provider")
    }
    fn new_with_prefix(_: impl AsRef<[u8]>) -> Self {
        Self::new()
    }
    fn update(&mut self, data: impl AsRef<[u8]>) {
        use crate::crypto::Sha256State;
        if let Some(state) = self.state.as_mut()
            && state.update(data.as_ref()).is_err()
        {
            self.fault.set(true);
            self.state = None;
        }
    }
    fn chain_update(mut self, data: impl AsRef<[u8]>) -> Self {
        self.update(data);
        self
    }
    fn finalize(self) -> digest_legacy::Output<Self> {
        use crate::crypto::Sha256State;
        let result = self
            .state
            .ok_or(Error::Protection)
            .and_then(Sha256State::finalize);
        match result {
            Ok(hash) => hash.into(),
            Err(_) => {
                self.fault.set(true);
                [0; 32].into()
            }
        }
    }
    fn finalize_into(self, out: &mut digest_legacy::Output<Self>) {
        *out = self.finalize();
    }
    fn finalize_reset(&mut self) -> digest_legacy::Output<Self>
    where
        Self: digest_legacy::FixedOutputReset,
    {
        digest_legacy::FixedOutputReset::finalize_fixed_reset(self)
    }
    fn finalize_into_reset(&mut self, out: &mut digest_legacy::Output<Self>)
    where
        Self: digest_legacy::FixedOutputReset,
    {
        digest_legacy::FixedOutputReset::finalize_into_reset(self, out);
    }
    fn reset(&mut self)
    where
        Self: digest_legacy::Reset,
    {
        digest_legacy::Reset::reset(self);
    }
    fn output_size() -> usize {
        32
    }
    fn digest(_: impl AsRef<[u8]>) -> digest_legacy::Output<Self> {
        panic!("hash through the crypto provider")
    }
}

// Guards cover states returned to this wrapper; Lakers owns its transition temporaries.
trait Wipe {
    fn wipe(&mut self);
}
impl<const N: usize> Wipe for [u8; N] {
    fn wipe(&mut self) {
        self.zeroize();
    }
}
impl<const N: usize> Wipe for lakers::EdhocBuffer<N> {
    #[allow(
        deprecated,
        reason = "Lakers has no mutable slice API for wiping the full buffer"
    )]
    fn wipe(&mut self) {
        self.content.zeroize();
    }
}
// Best effort: `BufferPsk` keeps its bytes private and has no zeroizing API, so
// the key is overwritten by assignment rather than with volatile writes.
#[cfg(feature = "edhoc-psk")]
impl Wipe for lakers::Credential {
    fn wipe(&mut self) {
        self.bytes.wipe();
        if matches!(self.key, lakers::CredentialKey::Symmetric(_)) {
            self.key = lakers::CredentialKey::Symmetric(ZERO_PSK);
            core::hint::black_box(&mut self.key);
        }
    }
}
#[cfg(feature = "edhoc-psk")]
impl Wipe for lakers::WaitM3MethodSpecifics {
    fn wipe(&mut self) {
        if let Self::Psk { cred_r } = self {
            cred_r.wipe();
        }
    }
}
#[cfg(feature = "edhoc-psk")]
impl Wipe for lakers::ProcessedM2MethodSpecifics {
    fn wipe(&mut self) {
        if let Self::Psk { cred_r } = self {
            cred_r.wipe();
        }
    }
}
#[cfg(feature = "edhoc-psk")]
impl Wipe for lakers::ProcessingM3MethodSpecifics {
    fn wipe(&mut self) {
        if let Self::Psk { cred_r, .. } = self {
            cred_r.wipe();
        }
    }
}
struct Sensitive<T: Wipe>(T);
#[cfg(any(feature = "server", feature = "client"))]
impl<T: Wipe + Clone> Sensitive<T> {
    /// Copies the value out of long-lived storage and wipes it there.
    fn take(&mut self) -> Self {
        let copy = Self(self.0.clone());
        self.0.wipe();
        copy
    }
}
impl<T: Wipe> core::ops::Deref for Sensitive<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T: Wipe> core::ops::DerefMut for Sensitive<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}
impl<T: Wipe> Drop for Sensitive<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}
macro_rules! wipe_fields {
    ($ty:ty, $($field:ident),+ $(,)?) => {
        impl Wipe for $ty {
            fn wipe(&mut self) { $(self.$field.wipe();)+ }
        }
    };
}
wipe_fields!(lakers::InitiatorStart, x);
wipe_fields!(lakers::ResponderStart, y);
wipe_fields!(lakers::WaitM2, x, h_message_1);
#[cfg(not(feature = "edhoc-psk"))]
wipe_fields!(lakers::WaitM3, y, prk_3e2m, th_3);
#[cfg(feature = "edhoc-psk")]
wipe_fields!(lakers::WaitM3, y, prk_3e2m, th_3, method_specifics);
wipe_fields!(ResponderState, y, prk_3e2m, th_3);
wipe_fields!(lakers::ProcessingM1, y, h_message_1);
wipe_fields!(lakers::ProcessingM2, prk_2e, x, th_2, plaintext_2);
#[cfg(not(feature = "edhoc-psk"))]
wipe_fields!(lakers::ProcessedM2, prk_3e2m, prk_4e3m, th_3);
#[cfg(feature = "edhoc-psk")]
wipe_fields!(
    lakers::ProcessedM2,
    prk_3e2m,
    prk_4e3m,
    th_3,
    method_specifics
);
#[cfg(not(feature = "edhoc-psk"))]
wipe_fields!(lakers::ProcessingM3, prk_3e2m, y, th_3, plaintext_3);
#[cfg(feature = "edhoc-psk")]
wipe_fields!(
    lakers::ProcessingM3,
    prk_3e2m,
    y,
    th_3,
    plaintext_3,
    method_specifics
);
wipe_fields!(lakers::ProcessedM3, prk_4e3m, prk_out, prk_exporter, th_4);
wipe_fields!(lakers::WaitM4, prk_4e3m, prk_out, prk_exporter, th_4);
wipe_fields!(lakers::Completed, prk_out, prk_exporter);

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;
    use rand::SeedableRng;
    use std::vec::Vec;
    fn static_id(id: &lakers::IdCred) -> CredentialId<'_> {
        CredentialId {
            id,
            method: Method::StaticDh,
        }
    }
    pub(super) fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    pub(super) const CRED_I: &str = "a2027734322d35302d33312d46462d45462d33372d33322d333908a101a5010202412b2001215820ac75e9ece3e50bfc8ed60399889522405c47bf16df96660a41298cb4307f7eb62258206e5de611388a4b8a8211334ac7d37ecb52a387d257e6db3c2a93df21ff3affc8";
    pub(super) const CRED_R: &str = "a2026b6578616d706c652e65647508a101a501020241322001215820bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f02258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072";
    pub(super) const SK_I: &str =
        "fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b";
    pub(super) const SK_R: &str =
        "72cc4761dbd4c78f758931aa589d348d1ef874a7e303ede2f140dcf3e6aa4aac";
    fn identity(ccs: &[u8], private: [u8; 32]) -> Result<Identity, Error> {
        let mut provider = SoftwareCrypto::new(rand::rngs::StdRng::from_seed([0; 32]));
        Identity::new(ccs, private, &mut provider)
    }
    pub(super) const M1: &str =
        "0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b637";
    const M2: &str = "582b419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d59862a1eef9e0e7e1886fcd";
    const M3: &str = "52e562097bc417dd5919485ac7891ffd90a9fc";
    impl<T: Wipe> Wipe for &mut T {
        fn wipe(&mut self) {
            (**self).wipe();
        }
    }
    struct Fixed {
        inner: SoftwareCrypto<rand::rngs::StdRng>,
        private: [u8; 32],
        public: [u8; 32],
        calls: usize,
        fail_at: Option<usize>,
        hash_drops: usize,
    }
    impl Fixed {
        fn gate(&mut self) -> Result<(), Error> {
            self.calls += 1;
            if self.fail_at == Some(self.calls) {
                Err(Error::Protection)
            } else {
                Ok(())
            }
        }
        fn initiator() -> Self {
            Self {
                calls: 0,
                fail_at: None,
                hash_drops: 0,
                inner: SoftwareCrypto::new(rand::rngs::StdRng::from_seed([1; 32])),
                private: hex("368ec1f69aeb659ba37d5a8d45b21bdc0299dceaa8ef235f3ca42ce3530f9525")
                    .try_into()
                    .unwrap(),
                public: hex("8af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b6")
                    .try_into()
                    .unwrap(),
            }
        }
        fn responder() -> Self {
            Self {
                calls: 0,
                fail_at: None,
                hash_drops: 0,
                inner: SoftwareCrypto::new(rand::rngs::StdRng::from_seed([2; 32])),
                private: hex("e2f4126777205e853b437d6eaca1e1f753cdcc3e2c69fa884b0a1a640977e418")
                    .try_into()
                    .unwrap(),
                public: hex("419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d5")
                    .try_into()
                    .unwrap(),
            }
        }
    }
    struct FixedHash<'a> {
        state: Option<crate::crypto::SoftwareSha256>,
        calls: &'a mut usize,
        fail_at: Option<usize>,
        drops: &'a mut usize,
    }
    impl Drop for FixedHash<'_> {
        fn drop(&mut self) {
            *self.drops += 1;
        }
    }
    impl FixedHash<'_> {
        fn gate(&mut self) -> Result<(), Error> {
            *self.calls += 1;
            if self.fail_at == Some(*self.calls) {
                Err(Error::Protection)
            } else {
                Ok(())
            }
        }
    }
    impl crate::crypto::Sha256State for FixedHash<'_> {
        fn update(&mut self, bytes: &[u8]) -> Result<(), Error> {
            self.gate()?;
            self.state.as_mut().unwrap().update(bytes)
        }
        fn finalize(mut self) -> Result<[u8; 32], Error> {
            self.gate()?;
            self.state.take().unwrap().finalize()
        }
    }
    impl CryptoProvider for Fixed {
        type Sha256<'a> = FixedHash<'a>;
        fn sha256_start(&mut self) -> Result<Self::Sha256<'_>, Error> {
            self.gate()?;
            Ok(FixedHash {
                state: Some(self.inner.sha256_start()?),
                calls: &mut self.calls,
                fail_at: self.fail_at,
                drops: &mut self.hash_drops,
            })
        }
        fn hkdf_extract(&mut self, s: Option<&[u8]>, b: &[u8]) -> Result<[u8; 32], Error> {
            self.gate()?;
            self.inner.hkdf_extract(s, b)
        }
        fn hkdf_expand(&mut self, p: &[u8; 32], i: &[u8], o: &mut [u8]) -> Result<(), Error> {
            self.gate()?;
            self.inner.hkdf_expand(p, i, o)
        }
        fn encrypt(
            &mut self,
            k: &[u8; 16],
            n: &[u8; 13],
            a: &[u8],
            b: &mut [u8],
        ) -> Result<[u8; 8], Error> {
            if let Err(error) = self.gate() {
                b.fill(0xa5);
                return Err(error);
            }
            self.inner.encrypt(k, n, a, b)
        }
        fn decrypt(
            &mut self,
            k: &[u8; 16],
            n: &[u8; 13],
            a: &[u8],
            b: &mut [u8],
            t: &[u8; 8],
        ) -> Result<(), Error> {
            if let Err(error) = self.gate() {
                b.fill(0xa5);
                return Err(error);
            }
            self.inner.decrypt(k, n, a, b, t)
        }
        fn p256_key_pair(&mut self) -> Result<([u8; 32], [u8; 32]), Error> {
            self.gate()?;
            Ok((self.private, self.public))
        }
        fn p256_public_key(&mut self, private: &[u8; 32]) -> Result<[u8; 65], Error> {
            self.gate()?;
            self.inner.p256_public_key(private)
        }
        fn p256_decompress(&mut self, x: &[u8; 32]) -> Result<[u8; 65], Error> {
            self.gate()?;
            self.inner.p256_decompress(x)
        }
        fn p256_validate(&mut self, p: &[u8]) -> Result<(), Error> {
            self.gate()?;
            self.inner.p256_validate(p)
        }
        fn p256_ecdh(&mut self, s: &[u8; 32], p: &[u8; 32]) -> Result<[u8; 32], Error> {
            self.gate()?;
            self.inner.p256_ecdh(s, p)
        }
        fn random(&mut self, o: &mut [u8]) {
            self.inner.random(o);
        }
    }
    const AEAD_KEY: [u8; 16] = [0x11; 16];
    const AEAD_NONCE: [u8; 13] = [0x22; 13];
    const AEAD_AAD: &[u8] = b"adapter boundary test";

    fn aead_wire(plaintext: &[u8]) -> Vec<u8> {
        let mut provider = Fixed::initiator();
        let mut wire = plaintext.to_vec();
        let tag = provider
            .encrypt(&AEAD_KEY, &AEAD_NONCE, AEAD_AAD, &mut wire)
            .unwrap();
        wire.extend_from_slice(&tag);
        wire
    }

    fn aead_capacity<const N: usize>() {
        for length in [0, N.saturating_sub(8), N.saturating_sub(8) + 1, N, N + 1] {
            let plaintext: Vec<_> = (0..length).map(|n| (n as u8).wrapping_mul(17)).collect();
            let original = plaintext.clone();
            let expected = aead_wire(&plaintext);
            let mut provider = Fixed::initiator();
            let fault = Cell::new(false);
            let output = lakers::Crypto::aes_ccm_encrypt::<N, lakers::CcmTagLen8>(
                &mut Bridge::new(&mut provider, &fault),
                &AEAD_KEY,
                &AEAD_NONCE,
                AEAD_AAD,
                &plaintext,
            );
            if length.checked_add(8).is_some_and(|n| n <= N) {
                assert_eq!(output.as_slice(), expected);
                assert!(!fault.get());
                assert_eq!(provider.calls, 1);
            } else {
                assert!(output.as_slice().is_empty());
                assert!(fault.get());
                assert_eq!(provider.calls, 0);
            }
            assert_eq!(plaintext, original);
        }
        for length in [0, N.saturating_sub(1), N, N + 1] {
            let plaintext: Vec<_> = (0..length).map(|n| (n as u8).wrapping_mul(17)).collect();
            let wire = aead_wire(&plaintext);
            let original = wire.clone();
            let mut provider = Fixed::initiator();
            let fault = Cell::new(false);
            let output = lakers::Crypto::aes_ccm_decrypt::<N, lakers::CcmTagLen8>(
                &mut Bridge::new(&mut provider, &fault),
                &AEAD_KEY,
                &AEAD_NONCE,
                AEAD_AAD,
                &wire,
            );
            if length <= N {
                assert_eq!(output.unwrap().as_slice(), plaintext);
                assert!(!fault.get());
                assert_eq!(provider.calls, 1);
            } else {
                assert!(output.is_err());
                assert!(fault.get());
                assert_eq!(provider.calls, 0);
            }
            assert_eq!(wire, original);
        }
    }

    #[test]
    fn edh_12_aead_output_capacity_includes_tag_only_for_encryption() {
        aead_capacity::<0>();
        aead_capacity::<7>();
        aead_capacity::<8>();
        aead_capacity::<9>();
        aead_capacity::<16>();
        aead_capacity::<192>();
        aead_capacity::<256>();
        aead_capacity::<1024>();
    }

    #[test]
    fn edh_12_aead_rejects_truncated_and_unsupported_tags_before_provider_use() {
        for length in 0..8 {
            let mut provider = Fixed::initiator();
            let fault = Cell::new(false);
            assert!(
                lakers::Crypto::aes_ccm_decrypt::<32, lakers::CcmTagLen8>(
                    &mut Bridge::new(&mut provider, &fault),
                    &AEAD_KEY,
                    &AEAD_NONCE,
                    AEAD_AAD,
                    &[0xa5; 8][..length],
                )
                .is_err()
            );
            assert!(fault.get());
            assert_eq!(provider.calls, 0);
        }
        let mut provider = Fixed::initiator();
        let fault = Cell::new(false);
        let output = lakers::Crypto::aes_ccm_encrypt::<32, lakers::CcmTagLen16>(
            &mut Bridge::new(&mut provider, &fault),
            &AEAD_KEY,
            &AEAD_NONCE,
            AEAD_AAD,
            b"plaintext",
        );
        assert!(output.as_slice().is_empty());
        assert!(fault.get());
        fault.set(false);
        assert!(
            lakers::Crypto::aes_ccm_decrypt::<32, lakers::CcmTagLen16>(
                &mut Bridge::new(&mut provider, &fault),
                &AEAD_KEY,
                &AEAD_NONCE,
                AEAD_AAD,
                &[0; 16],
            )
            .is_err()
        );
        assert!(fault.get());
        assert_eq!(provider.calls, 0);
    }

    #[test]
    fn edh_12_aead_errors_never_return_partial_output_or_accept_bad_plaintext() {
        let plaintext = b"plaintext";
        let wire = aead_wire(plaintext);
        let mut provider = Fixed::initiator();
        provider.fail_at = Some(1);
        let fault = Cell::new(false);
        let output = lakers::Crypto::aes_ccm_encrypt::<32, lakers::CcmTagLen8>(
            &mut Bridge::new(&mut provider, &fault),
            &AEAD_KEY,
            &AEAD_NONCE,
            AEAD_AAD,
            plaintext,
        );
        assert!(output.as_slice().is_empty());
        assert!(fault.get());
        provider.fail_at = None;
        fault.set(false);
        let output = lakers::Crypto::aes_ccm_encrypt::<32, lakers::CcmTagLen8>(
            &mut Bridge::new(&mut provider, &fault),
            &AEAD_KEY,
            &AEAD_NONCE,
            AEAD_AAD,
            plaintext,
        );
        assert_eq!(output.as_slice(), wire);
        assert!(!fault.get());

        for kind in 0..3 {
            let mut provider = Fixed::initiator();
            let fault = Cell::new(false);
            let mut input = wire.clone();
            match kind {
                0 => provider.fail_at = Some(1),
                1 => input[0] ^= 1,
                _ => *input.last_mut().unwrap() ^= 1,
            }
            let original = input.clone();
            assert!(
                lakers::Crypto::aes_ccm_decrypt::<32, lakers::CcmTagLen8>(
                    &mut Bridge::new(&mut provider, &fault),
                    &AEAD_KEY,
                    &AEAD_NONCE,
                    AEAD_AAD,
                    &input,
                )
                .is_err()
            );
            assert!(fault.get());
            assert_eq!(input, original);
            provider.fail_at = None;
            fault.set(false);
            let output = lakers::Crypto::aes_ccm_decrypt::<32, lakers::CcmTagLen8>(
                &mut Bridge::new(&mut provider, &fault),
                &AEAD_KEY,
                &AEAD_NONCE,
                AEAD_AAD,
                &wire,
            )
            .unwrap();
            assert_eq!(output.as_slice(), plaintext);
            assert!(!fault.get());
        }
        // Authenticated bytes still need the EDHOC MAC_3 field's eight-byte shape.
        for mac_length in [7, 8] {
            let mut plaintext = std::vec![0x01, 0x40 + mac_length];
            plaintext.resize(2 + usize::from(mac_length), 0);
            let wire = aead_wire(&plaintext);
            let mut provider = Fixed::initiator();
            let fault = Cell::new(false);
            let mut bridge = Bridge::new(&mut provider, &fault);
            bridge.plaintext_3 = Some(validation::plaintext_3);
            let output = lakers::Crypto::aes_ccm_decrypt::<32, lakers::CcmTagLen8>(
                &mut bridge,
                &AEAD_KEY,
                &AEAD_NONCE,
                AEAD_AAD,
                &wire,
            );
            if mac_length == 8 {
                assert_eq!(output.unwrap().as_slice(), plaintext);
                assert!(!fault.get());
            } else {
                assert!(output.is_err());
                assert!(fault.get());
            }
        }
    }

    #[test]
    fn edh_12_streaming_hash_errors_and_cancellation_release_state() {
        use digest_legacy::Digest;
        for fail_at in 1..=3 {
            let mut provider = Fixed::initiator();
            provider.fail_at = Some(fail_at);
            let fault = Cell::new(false);
            let mut bridge = Bridge::new(&mut provider, &fault);
            let mut hash = lakers::Crypto::sha256_start(&mut bridge);
            hash.update(b"abc");
            if fail_at == 2 {
                hash.update(b"ignored after failure");
            }
            assert_eq!(hash.finalize().as_slice(), &[0; 32]);
            assert!(fault.get());
            assert_eq!(provider.hash_drops, usize::from(fail_at != 1));
            assert_eq!(provider.calls, fail_at);
        }
        let mut provider = Fixed::initiator();
        let fault = Cell::new(false);
        {
            let mut bridge = Bridge::new(&mut provider, &fault);
            let mut hash = lakers::Crypto::sha256_start(&mut bridge);
            hash.update(b"cancelled");
        }
        assert!(!fault.get());
        assert_eq!(provider.hash_drops, 1);
        provider.sha256(b"reusable").unwrap();
        assert_eq!(provider.hash_drops, 2);
    }

    #[test]
    fn edh_2_streaming_adapter_preserves_every_byte_without_transcript_bound() {
        use digest_legacy::Digest;
        let input = [0xa5; 8193];
        let mut provider = Fixed::initiator();
        let expected = provider.sha256(&input).unwrap();
        let fault = Cell::new(false);
        let mut bridge = Bridge::new(&mut provider, &fault);
        let mut hash = lakers::Crypto::sha256_start(&mut bridge);
        for chunk in input.chunks(63) {
            hash.update(chunk);
        }
        assert_eq!(hash.finalize().as_slice(), expected);
        assert!(!fault.get());
    }

    #[test]
    fn edh_4_credential_validation_consumes_complete_map_keys() {
        let cred = hex(CRED_R);
        let cnf = cred.iter().position(|&b| b == 8).unwrap();
        for key in [b"\x42\x08\x01".as_slice(), b"\x62\x08\x01"] {
            let mut outer = std::vec![0xa2];
            outer.extend_from_slice(key);
            outer.push(0);
            outer.extend_from_slice(&cred[cnf..]);
            assert_eq!(validation::credential(&outer), Ok(()));
            assert!(identity(&outer, [1; 32]).is_err());
            assert!(TrustedPeer::new(PeerId(1), &outer).is_err());

            let mut confirmation = std::vec![0xa1, 8, 0xa2];
            confirmation.extend_from_slice(key);
            confirmation.push(0);
            confirmation.extend_from_slice(&cred[cnf + 2..]);
            assert_eq!(validation::credential(&confirmation), Ok(()));
            assert!(identity(&confirmation, [1; 32]).is_err());
            assert!(TrustedPeer::new(PeerId(1), &confirmation).is_err());
        }
        for bytes in [&[0xa1, 0x42, 8][..], &[0xa1, 8, 0xa1, 0x62, 1]] {
            assert_eq!(validation::credential(bytes), Err(Error::Malformed));
        }
    }
    #[test]
    fn edh_4_ccs_constructors_reject_extended_cose_labels() {
        let valid = hex(CRED_R);
        // The cnf COSE_Key starts with kty=2; retain a complete map/value tail.
        let offset = valid
            .windows(4)
            .position(|v| v == [0xa1, 1, 0xa5, 1])
            .unwrap()
            + 3;
        for label in [&[0x38, 0x18][..], &[0x38, 0], &[0x18, 0xff], &[0x18, 1]] {
            let mut ccs = valid[..offset].to_vec();
            ccs.extend_from_slice(label);
            ccs.extend_from_slice(&valid[offset + 1..]);
            assert!(matches!(identity(&ccs, [1; 32]), Err(Error::Malformed)));
            assert!(matches!(
                TrustedPeer::new(PeerId(1), &ccs),
                Err(Error::Malformed)
            ));
        }
        for len in 0..valid.len() {
            assert!(identity(&valid[..len], [1; 32]).is_err());
            assert!(TrustedPeer::new(PeerId(1), &valid[..len]).is_err());
        }
        assert!(identity(&valid, hex(SK_R).try_into().unwrap()).is_ok());
        assert!(TrustedPeer::new(PeerId(1), &valid).is_ok());
    }

    #[test]
    fn edh_4_generated_ccs_preserves_encoding_and_matches_key_material() {
        let private: [u8; 32] = hex(SK_R).try_into().unwrap();
        let mut provider = SoftwareCrypto::new(rand::rngs::StdRng::from_seed([3; 32]));
        let identity =
            Identity::from_private_key(private, b"example.edu", CcsEncoding::FullXY, &mut provider)
                .unwrap();
        let public = provider.p256_public_key(&private).unwrap();
        let peer = TrustedPeer::from_public_key(
            PeerId(23),
            b"example.edu",
            &public,
            CcsEncoding::FullXY,
            &mut provider,
        )
        .unwrap();
        assert_eq!(
            identity.credential_bytes(),
            peer.credential_bytes().unwrap()
        );
        assert_eq!(
            validation::credential_y(identity.credential_bytes()).unwrap(),
            Some(public[33..].try_into().unwrap())
        );
        let mut wrong_y = identity.credential_bytes().to_vec();
        *wrong_y.last_mut().unwrap() ^= 1;
        assert!(Identity::new(&wrong_y, private, &mut provider).is_err());

        let compact = Identity::from_private_key(
            private,
            b"example.edu",
            CcsEncoding::CompactX,
            &mut provider,
        )
        .unwrap();
        assert_eq!(
            validation::credential_y(compact.credential_bytes()).unwrap(),
            None
        );
        assert!(Identity::new(compact.credential_bytes(), [1; 32], &mut provider).is_err());

        let one = core::array::from_fn(|index| u8::from(index == 31));
        let negative_one: [u8; 32] =
            hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550")
                .try_into()
                .unwrap();
        let compact_one =
            Identity::from_private_key(one, b"sign", CcsEncoding::CompactX, &mut provider).unwrap();
        assert!(Identity::new(compact_one.credential_bytes(), negative_one, &mut provider).is_ok());
        let full_one =
            Identity::from_private_key(one, b"sign", CcsEncoding::FullXY, &mut provider).unwrap();
        assert!(Identity::new(full_one.credential_bytes(), negative_one, &mut provider).is_err());
    }

    #[test]
    fn edh_10_ead_limit_is_checked_in_every_supported_plaintext() {
        let mut m1 = hex(M1);
        let mut p3 = std::vec![0x01, 0x48];
        p3.extend_from_slice(&[0; 8]);
        let mut p2 = std::vec![0x27];
        p2.extend_from_slice(&p3);
        for (bytes, validate) in [
            (
                &mut m1,
                validation::message_1 as fn(&[u8]) -> Result<(), Error>,
            ),
            (&mut p2, validation::plaintext_2),
            (&mut p3, validation::plaintext_3),
        ] {
            for _ in 0..lakers::MAX_EAD_ITEMS {
                // A label with an optional byte-string value is one EAD item.
                bytes.extend_from_slice(&[0x01, 0x41, 0]);
                assert_eq!(validate(bytes), Ok(()));
            }
            bytes.push(0x20);
            assert_eq!(validate(bytes), Err(Error::Malformed));
        }
    }
    #[test]
    fn edh_3_osc_18_retained_responder_state_preserves_method_3_and_wiping() {
        let state = lakers::WaitM3 {
            method_specifics: lakers::WaitM3MethodSpecifics::StatStat {},
            y: [1; 32],
            prk_3e2m: [2; 32],
            th_3: [3; 32],
        };
        let mut retained = ResponderState::retain(&state).unwrap();
        let expanded = retained.expand();
        assert!(matches!(
            expanded.method_specifics,
            lakers::WaitM3MethodSpecifics::StatStat {}
        ));
        assert_eq!(expanded.y, state.y);
        assert_eq!(expanded.prk_3e2m, state.prk_3e2m);
        assert_eq!(expanded.th_3, state.th_3);
        drop(Sensitive(&mut *retained));
        assert_eq!(retained.y, [0; 32]);
        assert_eq!(retained.prk_3e2m, [0; 32]);
        assert_eq!(retained.th_3, [0; 32]);

        let psk = lakers::WaitM3 {
            method_specifics: lakers::WaitM3MethodSpecifics::Psk {
                cred_r: lakers::Credential::parse_ccs(&hex(CRED_R)).unwrap(),
            },
            ..state
        };
        #[cfg(not(feature = "edhoc-psk"))]
        assert!(matches!(ResponderState::retain(&psk), Err(Error::Edhoc)));
        // Method 4 retains no credential; CRED_R is selected again from message_3.
        #[cfg(feature = "edhoc-psk")]
        {
            let retained = ResponderState::retain(&psk).unwrap();
            assert!(retained.psk);
            let lakers::WaitM3MethodSpecifics::Psk { cred_r } = &retained.expand().method_specifics
            else {
                panic!("method 4 state expands as method 3");
            };
            assert!(cred_r.bytes.as_slice().is_empty());
        }
    }

    #[test]
    fn osc_18_sensitive_guards_wipe_returned_state_on_early_return() {
        fn early(state: &mut lakers::WaitM4) -> Result<(), Error> {
            let _state = Sensitive(state);
            Err(Error::Edhoc)
        }
        let mut state = lakers::WaitM4 {
            prk_4e3m: [1; 32],
            th_4: [2; 32],
            prk_out: [3; 32],
            prk_exporter: [4; 32],
        };
        assert_eq!(early(&mut state), Err(Error::Edhoc));
        assert_eq!(state.prk_4e3m, [0; 32]);
        assert_eq!(state.th_4, [0; 32]);
        assert_eq!(state.prk_out, [0; 32]);
        assert_eq!(state.prk_exporter, [0; 32]);
        let mut bytes = lakers::EdhocBuffer::<32>::new_from_slice(&[7; 32]).unwrap();
        drop(Sensitive(&mut bytes));
        assert_eq!(bytes.as_slice(), &[0; 32]);
    }
    #[test]
    fn edh_12_provider_errors_never_export_keys() {
        let identity_i = identity(&hex(CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
        let identity_r = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let trusted_i = [TrustedPeer::new(PeerId(17), &hex(CRED_I)).unwrap()];
        let trusted_r = TrustedPeer::new(PeerId(23), &hex(CRED_R)).unwrap();
        // Exercise every provider call, including exporter failures after authentication.
        let mut reference = Fixed::responder();
        let (responder, _) =
            Responder::start::<256>(&mut reference, Some(&identity_r), &[0x27], &hex(M1), false)
                .unwrap();
        let start = reference.calls;
        responder
            .finish_with_message_4(&mut reference, &trusted_i, &hex(M3))
            .unwrap();
        for fail_at in 1..=reference.calls {
            let mut crypto = Fixed::responder();
            crypto.fail_at = Some(fail_at);
            let result =
                Responder::start::<256>(&mut crypto, Some(&identity_r), &[0x27], &hex(M1), false)
                    .and_then(|(session, _)| {
                        session.finish_with_message_4(&mut crypto, &trusted_i, &hex(M3))
                    });
            assert!(
                result.is_err(),
                "responder provider call {fail_at} (start uses {start})"
            );
        }
        let mut reference = Fixed::initiator();
        let (initiator, _) =
            Initiator::start::<256>(&mut reference, Method::StaticDh, &[0x37], &[6, 2]).unwrap();
        initiator
            .finish::<256>(
                &mut reference,
                Some(&identity_i),
                &trusted_r,
                &hex(M2),
                false,
            )
            .unwrap();
        for fail_at in 1..=reference.calls {
            let mut crypto = Fixed::initiator();
            crypto.fail_at = Some(fail_at);
            let result = Initiator::start::<256>(&mut crypto, Method::StaticDh, &[0x37], &[6, 2])
                .and_then(|(session, _)| {
                    session.finish::<256>(
                        &mut crypto,
                        Some(&identity_i),
                        &trusted_r,
                        &hex(M2),
                        false,
                    )
                });
            assert!(result.is_err(), "initiator provider call {fail_at}");
        }
    }
    #[test]
    fn edh_12_lakers_rejects_malformed_message_3_without_outer_guard() {
        let identity = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let malformed: &[&[u8]] = &[
            &[],
            &[0x41],
            &[0x58],
            &[0x58, 0x20],
            &[0x59, 0x00],
            &[0x00],
            &[0x40],
            &[0x41, 0x00],
            &[0x48, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ];
        for bytes in malformed {
            let mut provider = Fixed::responder();
            let (state, _) =
                Responder::start::<256>(&mut provider, Some(&identity), &[0x27], &hex(M1), false)
                    .unwrap();
            let message = lakers::BufferMessage3::new_from_slice(bytes).unwrap();
            let fault = Cell::new(false);
            let mut crypto = Bridge::new(&mut provider, &fault);
            let state = state.state.expand();
            // Exercise the dependency fix without our framing check masking a regression.
            assert!(matches!(
                lakers::r_parse_message_3(&state, &mut crypto, &message),
                Err(lakers::EDHOCError::ParsingError)
            ));
        }
    }
    #[test]
    fn edh_12_message_3_envelope_is_checked_before_processing() {
        let identity = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let trusted = [TrustedPeer::new(PeerId(17), &hex(CRED_I)).unwrap()];
        let malformed: &[&[u8]] = &[
            &[],
            &[0x41],
            &[0x58],
            &[0x58, 24],
            &[0x59],
            &[0x00],
            &[0x58, 0],
            &[0x40, 0],
            &[0x59, 0, 0],
            &[0x5f, 0xff],
        ];
        for bytes in malformed {
            for confirm in [false, true] {
                let mut crypto = Fixed::responder();
                let (state, _) =
                    Responder::start::<256>(&mut crypto, Some(&identity), &[0x27], &hex(M1), false)
                        .unwrap();
                let result = if confirm {
                    state
                        .finish_with_message_4(&mut crypto, &trusted, bytes)
                        .map(|(keys, _)| keys)
                } else {
                    state.finish(&mut crypto, &trusted, bytes)
                };
                assert!(matches!(result, Err(Error::Malformed)), "{bytes:02x?}");
            }
        }
        for length in [0, 8, 23, 24, 100] {
            let mut bytes = Vec::new();
            if length < 24 {
                bytes.push(0x40 + length);
            } else {
                bytes.extend_from_slice(&[0x58, length]);
            }
            bytes.resize(bytes.len() + usize::from(length), 0);
            assert_eq!(validation::message_3(&bytes), Ok(()));
            let end = bytes.len();
            bytes.push(0);
            assert_eq!(validation::bstr_end(&bytes), Ok(end));
            assert_eq!(validation::message_3(&bytes), Err(Error::Malformed));
        }
    }
    #[test]
    fn edh_4_retained_credentials_preserve_exact_bytes_and_identifier_forms() {
        let original = hex(CRED_I);
        let identity = identity(&original, hex(SK_I).try_into().unwrap()).unwrap();
        let trusted = TrustedPeer::new(PeerId(17), &original).unwrap();
        assert_eq!(identity.credential_bytes(), original);
        assert_eq!(trusted.clone().credential_bytes().unwrap(), original);
        let parsed = parse_credential(&original).unwrap();
        for id in [parsed.by_kid().unwrap(), parsed.by_value().unwrap()] {
            assert!(static_id(&id).matches(&trusted));
            assert_eq!(trusted.resolve(&id).unwrap().bytes.as_slice(), original);
        }

        // Same key and kid, but a distinct subject must not match by value.
        let mut changed = original.clone();
        changed[3] ^= 1;
        let changed = TrustedPeer::new(PeerId(23), &changed).unwrap();
        let presented = parse_credential(changed.credential_bytes().unwrap()).unwrap();
        assert!(static_id(&presented.by_kid().unwrap()).matches(&trusted));
        assert!(!static_id(&presented.by_value().unwrap()).matches(&trusted));
        let peers = [trusted.clone(), changed];
        assert!(peers.find(static_id(&parsed.by_kid().unwrap())).is_none());
        assert_eq!(
            peers
                .find(static_id(&parsed.by_value().unwrap()))
                .unwrap()
                .id,
            PeerId(17)
        );
        assert_eq!(
            peers
                .find(static_id(&presented.by_value().unwrap()))
                .unwrap()
                .id,
            PeerId(23)
        );
        assert_eq!(trusted.credential_bytes().unwrap(), original);
    }

    #[test]
    fn edh_4_retained_credentials_keep_the_full_registration_bound() {
        let original = hex(CRED_R);
        assert_eq!(original[2], 0x6b);
        // Replace the 11-byte subject with a longer, still valid text claim.
        for length in [192, 193] {
            let subject_length = length - original.len() + 10;
            let mut credential = std::vec![0xa2, 0x02, 0x78, subject_length as u8];
            credential.resize(credential.len() + subject_length, b'x');
            credential.extend_from_slice(&original[14..]);
            assert_eq!(credential.len(), length);
            let peer = TrustedPeer::new(PeerId(23), &credential);
            let identity = identity(&credential, hex(SK_R).try_into().unwrap());
            if length == 192 {
                let peer = peer.unwrap();
                let identity = identity.unwrap();
                assert_eq!(peer.credential_bytes().unwrap(), credential);
                assert_eq!(identity.credential_bytes(), credential);
                let id = parse_credential(&credential).unwrap().by_kid().unwrap();
                assert_eq!(peer.resolve(&id).unwrap().bytes.as_slice(), credential);
            } else {
                assert!(peer.is_err());
                assert!(identity.is_err());
            }
        }
    }

    #[test]
    fn edh_4_credential_store_rejects_ambiguous_ids_and_replaces_by_peer() {
        let first = TrustedPeer::new(PeerId(1), &hex(CRED_I)).unwrap();
        let id = parse_credential(first.credential_bytes().unwrap())
            .unwrap()
            .by_kid()
            .unwrap();
        let mut peers = TrustedPeers::<2>::new();
        peers.insert(first).unwrap();
        assert_eq!(peers.find(static_id(&id)).unwrap().id, PeerId(1));
        peers
            .insert(TrustedPeer::new(PeerId(2), &hex(CRED_I)).unwrap())
            .unwrap();
        assert!(peers.find(static_id(&id)).is_none());
        peers
            .insert(TrustedPeer::new(PeerId(1), &hex(CRED_R)).unwrap())
            .unwrap();
        assert_eq!(peers.find(static_id(&id)).unwrap().id, PeerId(2));
        assert!(
            peers
                .insert(TrustedPeer::new(PeerId(3), &hex(CRED_R)).unwrap())
                .is_err()
        );
        peers.remove(PeerId(2));
        assert!(peers.find(static_id(&id)).is_none());
        assert!(peers.get(PeerId(1)).is_some());
    }
    #[test]
    fn edh_4_6_13_rfc_9529_method_3_suite_2_trace() {
        let identity_i = identity(&hex(CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
        let identity_r = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let trusted_i = TrustedPeer::new(PeerId(17), &hex(CRED_I)).unwrap();
        let trusted_r = TrustedPeer::new(PeerId(23), &hex(CRED_R)).unwrap();
        let mut ci = Fixed::initiator();
        let mut cr = Fixed::responder();
        let (i, m1) = Initiator::start::<256>(&mut ci, Method::StaticDh, &[0x37], &[6, 2]).unwrap();
        assert_eq!(m1.as_slice(), hex(M1));
        let (r, m2) =
            Responder::start::<256>(&mut cr, Some(&identity_r), &[0x27], m1.as_slice(), false)
                .unwrap();
        assert_eq!(m2.as_slice(), hex(M2));
        let (m3, material_i) = i
            .finish::<256>(&mut ci, Some(&identity_i), &trusted_r, m2.as_slice(), false)
            .unwrap();
        assert_eq!(m3.as_slice(), hex(M3));
        let material_r = r.finish(&mut cr, &[trusted_i], m3.as_slice()).unwrap();
        assert_eq!(
            material_i.secret.as_slice(),
            hex("f9868f6a3aca78a05d1485b35030b162")
        );
        assert_eq!(material_i.salt.as_slice(), hex("ada24c7dbfc85eeb"));
        assert_eq!(material_i.secret.as_slice(), material_r.secret.as_slice());
        assert_eq!(material_i.salt.as_slice(), material_r.salt.as_slice());
        assert_eq!(&material_i.sender[..], &[0x27]);
        assert_eq!(&material_r.sender[..], &[0x37]);
        assert_eq!(&material_i.recipient[..], &[0x37]);
        assert_eq!(&material_r.recipient[..], &[0x27]);
    }
    #[test]
    fn edh_12_invalid_points_fail_without_panicking_or_installing_keys() {
        let identity_r = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let mut cr = Fixed::responder();
        let mut m1 = hex(M1);
        m1[6..38].fill(0xff);
        assert!(Responder::start::<256>(&mut cr, Some(&identity_r), &[0x27], &m1, false).is_err());
        let identity_i = identity(&hex(CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
        let trusted_r = TrustedPeer::new(PeerId(23), &hex(CRED_R)).unwrap();
        let mut ci = Fixed::initiator();
        let (i, _) = Initiator::start::<256>(&mut ci, Method::StaticDh, &[0x37], &[6, 2]).unwrap();
        let mut m2 = hex(M2);
        m2[2..34].fill(0xff);
        assert!(
            i.finish::<256>(&mut ci, Some(&identity_i), &trusted_r, &m2, false)
                .is_err()
        );
    }
    #[test]
    fn edh_7_8_prefixes_do_not_reencode_credential_or_message_bytes() {
        let mut payload = hex(M3);
        payload.extend_from_slice(b"ciphertext");
        assert_eq!(combined_message_3_length(&payload), Ok(19));
        payload.insert(0, 0x27);
        let (id, m3) = sequential_message_3(&payload).unwrap();
        assert_eq!(id.as_slice(), &[0x27]);
        assert_eq!(&m3[..19], hex(M3));
    }
    #[test]
    fn edh_4_5_credentials_by_value_preserve_transcript_bytes() {
        let credential_i = hex(CRED_I);
        let credential_r = hex(CRED_R);
        let identity_i = identity(&credential_i, hex(SK_I).try_into().unwrap()).unwrap();
        let identity_r = identity(&credential_r, hex(SK_R).try_into().unwrap()).unwrap();
        assert_eq!(identity_i.credential_bytes(), credential_i);
        assert_eq!(identity_r.credential_bytes(), credential_r);
        let trusted_i = TrustedPeer::new(PeerId(17), &hex(CRED_I)).unwrap();
        let trusted_r = TrustedPeer::new(PeerId(23), &hex(CRED_R)).unwrap();
        assert_eq!(trusted_i.credential_bytes().unwrap(), credential_i);
        assert_eq!(trusted_r.credential_bytes().unwrap(), credential_r);
        let mut ci = Fixed::initiator();
        let mut cr = Fixed::responder();
        let (initiator, m1) =
            Initiator::start::<512>(&mut ci, Method::StaticDh, &[0x37], &[2]).unwrap();
        let (responder, m2) =
            Responder::start::<512>(&mut cr, Some(&identity_r), &[0x27], m1.as_slice(), true)
                .unwrap();
        let (m3, i) = initiator
            .finish::<512>(&mut ci, Some(&identity_i), &trusted_r, m2.as_slice(), true)
            .unwrap();
        let r = responder
            .finish(&mut cr, &[trusted_i], m3.as_slice())
            .unwrap();
        assert_eq!(i.secret.as_slice(), r.secret.as_slice());
        assert_eq!(i.salt.as_slice(), r.salt.as_slice());
    }
    #[test]
    fn plt_5_edh_6_connection_encoding_bounds_at_each_entry() {
        assert!(sequential_message_3(&[0x48]).is_err());
        let identity_r = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let mut m1 = hex(M1);
        *m1.last_mut().unwrap() = 0x48;
        m1.extend_from_slice(&[0; 8]);
        assert!(
            Responder::start::<256>(
                &mut Fixed::responder(),
                Some(&identity_r),
                &[0x27],
                &m1,
                false
            )
            .is_err()
        );
        let identity_i = identity(&hex(CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
        let trusted_r = TrustedPeer::new(PeerId(23), &hex(CRED_R)).unwrap();
        for length in 8..24 {
            let mut provider = Fixed::initiator();
            let (initiator, _) =
                Initiator::start::<256>(&mut provider, Method::StaticDh, &[0x37], &[6, 2]).unwrap();
            let mut m2 = hex(M2);
            m2[34] ^= 0x27 ^ (0x40 | length);
            assert!(
                initiator
                    .finish::<256>(&mut provider, Some(&identity_i), &trusted_r, &m2, false)
                    .is_err()
            );
        }
    }
    #[test]
    fn edh_6_connection_byte_strings_through_seven_bytes_establish_matching_keys() {
        let identity_i = identity(&hex(CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
        let identity_r = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let trusted_i = TrustedPeer::new(PeerId(17), &hex(CRED_I)).unwrap();
        let trusted_r = TrustedPeer::new(PeerId(23), &hex(CRED_R)).unwrap();
        for length in 0..=7 {
            let id = &[0xa5; 7][..length];
            let mut ci = Fixed::initiator();
            let mut cr = Fixed::responder();
            let (initiator, m1) =
                Initiator::start::<256>(&mut ci, Method::StaticDh, &[0x37], &[2]).unwrap();
            let (responder, m2) =
                Responder::start::<256>(&mut cr, Some(&identity_r), id, m1.as_slice(), false)
                    .unwrap();
            let (m3, i) = initiator
                .finish::<256>(&mut ci, Some(&identity_i), &trusted_r, m2.as_slice(), false)
                .unwrap();
            let r = responder
                .finish(&mut cr, core::slice::from_ref(&trusted_i), m3.as_slice())
                .unwrap();
            assert_eq!(i.sender.as_slice(), id);
            assert_eq!(i.secret.as_slice(), r.secret.as_slice());
            assert_eq!(i.salt.as_slice(), r.salt.as_slice());
        }
    }

    // Removed entries are dropped, and so wiped, in the slots past the remaining length;
    // `swap_remove` and `retain` would leave copies there and drop elsewhere.
    #[test]
    fn osc_18_table_removal_drops_entries_in_their_slots() {
        struct Slot<'a>(u8, &'a std::cell::RefCell<Vec<usize>>);
        impl Drop for Slot<'_> {
            fn drop(&mut self) {
                self.1.borrow_mut().push(core::ptr::from_ref(self).addr());
            }
        }
        let dropped = std::cell::RefCell::new(Vec::new());
        let mut entries = heapless::Vec::<Slot<'_>, 4>::new();
        for i in 0..4 {
            assert!(entries.push(Slot(i, &dropped)).is_ok());
        }
        let base = entries.as_ptr().addr();
        let size = size_of::<Slot<'_>>();
        crate::oscore::remove_wiped(&mut entries, 1);
        crate::oscore::retain_wiped(&mut entries, |s| s.0 != 0);
        let mut live: Vec<u8> = entries.iter().map(|s| s.0).collect();
        live.sort_unstable();
        assert_eq!(live, [2, 3]);
        let addresses = dropped.borrow().clone();
        assert_eq!(addresses.len(), 2);
        for address in addresses {
            assert!((base + 2 * size..base + 4 * size).contains(&address));
        }
        #[cfg(any(feature = "server", feature = "client"))]
        {
            let mut state = Sensitive(ResponderState {
                y: [7; 32],
                prk_3e2m: [8; 32],
                th_3: [9; 32],
                #[cfg(feature = "edhoc-psk")]
                psk: false,
            });
            let taken = state.take();
            assert_eq!(
                (taken.y, state.y, state.prk_3e2m, state.th_3),
                ([7; 32], [0; 32], [0; 32], [0; 32])
            );
        }
    }

    // RFC 8949 §5.6: duplicate claims, cnf members or COSE_Key labels make the credential
    // ambiguous; Lakers keeps the last one.
    #[test]
    fn edh_4_credentials_with_duplicate_map_keys_are_rejected() {
        let ccs = CRED_I;
        assert!(TrustedPeer::new(PeerId(1), &hex(ccs)).is_ok());
        let claim = std::format!("a3026178{}", &ccs[2..]);
        let (head, cnf) = ccs.split_at(ccs.find("08a101").unwrap());
        let member = std::format!("{head}08a2{}{}", &cnf[4..], &cnf[4..]);
        let label = ccs.replace("a101a50102", "a101a601020102");
        // The same claim key in preferred and one-byte-argument form (RFC 8949 §5.6).
        let encoding = std::format!("a318026178{}", &ccs[2..]);
        for duplicate in [claim, member, label, encoding] {
            assert!(
                TrustedPeer::new(PeerId(1), &hex(&duplicate)).is_err(),
                "{duplicate}"
            );
        }
    }

    // Noncritical EAD items, labels 1, 2, …, encoding to exactly `total` bytes.
    pub(super) fn ead_of_length(mut total: usize) -> Vec<u8> {
        // Lakers encodes each item into a 64-byte buffer. No item encodes to 1 byte,
        // or to 26: a 23-byte value has a one-byte head, a 24-byte value a two-byte one.
        let mut sizes = Vec::new();
        while total > 64 {
            let size = if matches!(total - 64, 1 | 26) { 60 } else { 64 };
            sizes.push(size);
            total -= size;
        }
        match total {
            0 => {}
            26 => sizes.extend([13, 13]),
            n => sizes.push(n),
        }
        let mut out = Vec::new();
        for (label, size) in sizes.into_iter().enumerate() {
            let value = if size <= 25 { size - 2 } else { size - 3 };
            out.push(label as u8 + 1);
            if value < 24 {
                out.push(0x40 | value as u8);
            } else {
                out.extend([0x58, value as u8]);
            }
            out.extend(std::iter::repeat_n(0x55, value));
        }
        out
    }
    // The CCS with a longer subject: same kid and key, more bytes.
    fn longer(ccs: &str) -> Vec<u8> {
        let bytes = hex(ccs);
        let subject = usize::from(bytes[2] & 0x1f);
        let mut out = std::vec![0xa2, 0x02, 0x78, 40];
        out.extend([b'x'; 40]);
        out.extend_from_slice(&bytes[3 + subject..]);
        out
    }
    fn method_3_with_ead(
        ead_2: &[u8],
        ead_3: &[u8],
        stored_i: &[u8],
        stored_r: &[u8],
    ) -> Result<(), &'static str> {
        let identity_i = identity(&hex(CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
        let identity_r = identity(&hex(CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
        let trusted_i = TrustedPeer::new(PeerId(17), stored_i).unwrap();
        let trusted_r = TrustedPeer::new(PeerId(23), stored_r).unwrap();
        let mut ci = Fixed::initiator();
        let mut cr = Fixed::responder();
        let (initiator, m1) =
            Initiator::start::<512>(&mut ci, Method::StaticDh, &[0x37], &[2]).unwrap();
        let (responder, m2) = Responder::start_with_ead::<512>(
            &mut cr,
            Some(&identity_r),
            &[0x27],
            m1.as_slice(),
            false,
            ead_2,
        )
        .map_err(|_| "responder start")?;
        let (m3, i) = initiator
            .finish_with_ead::<512>(
                &mut ci,
                Some(&identity_i),
                &trusted_r,
                m2.as_slice(),
                false,
                ead_3,
            )
            .map_err(|_| "initiator finish")?;
        let r = responder
            .finish(&mut cr, &[trusted_i], m3.as_slice())
            .map_err(|_| "responder finish")?;
        assert_eq!(i.secret.as_slice(), r.secret.as_slice());
        Ok(())
    }

    // Lakers encodes context_2 = C_R, ID_CRED_R, TH_2, CRED_R, ? EAD_2 and context_3 =
    // ID_CRED_I, TH_3, CRED_I, ? EAD_3 into 256-byte buffers and unwraps. The verifier
    // uses its stored credential, so a peer sending a large EAD against a longer stored
    // credential used to panic it before MAC verification.
    #[test]
    fn edh_12_mac_contexts_over_lakers_capacity_are_rejected() {
        let (cred_i, cred_r) = (hex(CRED_I), hex(CRED_R));
        let (long_i, long_r) = (longer(CRED_I), longer(CRED_R));
        assert!(long_i.len() > cred_i.len() && long_r.len() > cred_r.len());
        // ID_CRED by reference is {4: h'xx'}, TH is a 32-byte bstr, C_R 0x27 one byte.
        let fit_3 = lakers::MAX_KDF_CONTEXT_LEN - 4 - 34 - cred_i.len();
        let fit_2 = lakers::MAX_KDF_CONTEXT_LEN - 1 - 4 - 34 - cred_r.len();
        let (ead_3, over_3) = (ead_of_length(fit_3), ead_of_length(fit_3 + 1));
        let (ead_2, over_2) = (ead_of_length(fit_2), ead_of_length(fit_2 + 1));
        assert_eq!((ead_3.len(), ead_2.len()), (fit_3, fit_2));
        assert_eq!(method_3_with_ead(&ead_2, &ead_3, &cred_i, &cred_r), Ok(()));
        assert_eq!(
            method_3_with_ead(&[], &over_3, &cred_i, &cred_r),
            Err("initiator finish")
        );
        assert_eq!(
            method_3_with_ead(&over_2, &[], &cred_i, &cred_r),
            Err("responder start")
        );
        assert_eq!(
            method_3_with_ead(&[], &ead_3, &long_i, &cred_r),
            Err("responder finish")
        );
        assert_eq!(
            method_3_with_ead(&ead_2, &[], &cred_i, &long_r),
            Err("initiator finish")
        );
    }

    // draft-ietf-lake-edhoc-psk-11 Appendix B (suite 2, method 4).
    #[cfg(feature = "edhoc-psk")]
    mod psk {
        use super::*;
        const PSK: &str = "50930ff462a77a3540cf546325dea214";
        const CRED_I: &str =
            "a20269696e69746961746f7208a101a30104024110205050930ff462a77a3540cf546325dea214";
        const CRED_R: &str =
            "a20269726573706f6e64657208a101a30104024110205050930ff462a77a3540cf546325dea214";
        const PSK_M1: &str =
            "040258207ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db0a";
        const PSK_M2: &str =
            "5821ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83e9";
        const PSK_M3: &str = "4a13adae6352d3ac5b8593";
        const PSK_M4: &str = "488add93db404859f9";
        const PRK_EXPORTER: &str =
            "2fcd08c0c01077c6d6486b9f9b677020e8d68f04bcdcce715dd277ed25931bef";

        fn fixed(seed: u8, private: &str, public: &str) -> Fixed {
            Fixed {
                calls: 0,
                fail_at: None,
                hash_drops: 0,
                inner: SoftwareCrypto::new(rand::rngs::StdRng::from_seed([seed; 32])),
                private: hex(private).try_into().unwrap(),
                public: hex(public).try_into().unwrap(),
            }
        }
        fn initiator() -> Fixed {
            fixed(
                4,
                "09972dfef1eaab926ec96e8005fed29f70ffbf4e361c3a061a7acdb5170c10e5",
                "7ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db",
            )
        }
        fn responder() -> Fixed {
            fixed(
                5,
                "1e1c8f2df1aa7110b39f33ba5ea8dccf31411eb33d4f9a094cf65192d335a7a3",
                "ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83",
            )
        }
        // Each side registers the same pair with local and remote exchanged.
        fn peers(psk: &[u8], kid: &[u8]) -> (TrustedPeer, TrustedPeer) {
            (
                TrustedPeer::from_psk(PeerId(10), kid, psk, "initiator", "responder").unwrap(),
                TrustedPeer::from_psk(PeerId(5), kid, psk, "responder", "initiator").unwrap(),
            )
        }
        fn expected_material(provider: &mut Fixed) -> ([u8; 16], [u8; 8]) {
            let prk: [u8; 32] = hex(PRK_EXPORTER).try_into().unwrap();
            let mut secret = [0; 16];
            let mut salt = [0; 8];
            // EDHOC_Exporter(label, h'', length) = Expand(PRK_exporter, (label, h'', length)).
            provider
                .hkdf_expand(&prk, &[0x00, 0x40, 0x10], &mut secret)
                .unwrap();
            provider
                .hkdf_expand(&prk, &[0x01, 0x40, 0x08], &mut salt)
                .unwrap();
            (secret, salt)
        }

        #[test]
        fn edh_4_psk_ccs_builder_reproduces_appendix_b_credentials() {
            let (initiator_view, responder_view) = peers(&hex(PSK), &[0x10]);
            let (local, remote) = initiator_view.psk_credentials().unwrap();
            assert_eq!(local.bytes.as_slice(), hex(CRED_I));
            assert_eq!(remote.bytes.as_slice(), hex(CRED_R));
            let (local, remote) = responder_view.psk_credentials().unwrap();
            assert_eq!(local.bytes.as_slice(), hex(CRED_R));
            assert_eq!(remote.bytes.as_slice(), hex(CRED_I));
            assert_eq!(initiator_view.method(), Method::Psk);
            assert_eq!(initiator_view.credential_bytes(), None);
            let explicit = TrustedPeer::psk(PeerId(10), &hex(CRED_I), &hex(CRED_R)).unwrap();
            assert_eq!(explicit.credential, initiator_view.credential);
        }

        #[test]
        fn edh_13_draft_psk_appendix_b_trace() {
            let (expected_r, trusted_i) = peers(&hex(PSK), &[0x10]);
            let mut ci = initiator();
            let mut cr = responder();
            let (i, m1) = Initiator::start::<256>(&mut ci, Method::Psk, &[0x0a], &[2]).unwrap();
            assert_eq!(m1.as_slice(), hex(PSK_M1));
            let (r, m2) =
                Responder::start::<256>(&mut cr, None, &[0x05], m1.as_slice(), false).unwrap();
            assert_eq!(m2.as_slice(), hex(PSK_M2));
            let (m3, material_i) = i
                .finish::<256>(&mut ci, None, &expected_r, m2.as_slice(), true)
                .unwrap();
            assert_eq!(m3.as_slice(), hex(PSK_M3));
            let (material_r, m4) = r
                .finish_with_message_4(&mut cr, core::slice::from_ref(&trusted_i), m3.as_slice())
                .unwrap();
            assert_eq!(m4.as_slice(), hex(PSK_M4));
            let (secret, salt) = expected_material(&mut ci);
            assert_eq!(material_i.secret.as_slice(), secret);
            assert_eq!(material_i.salt.as_slice(), salt);
            assert_eq!(material_r.secret.as_slice(), secret);
            assert_eq!(material_r.salt.as_slice(), salt);
            assert_eq!(material_i.peer, PeerId(10));
            assert_eq!(material_r.peer, PeerId(5));
            assert_eq!(&material_i.sender[..], &[0x05]);
            assert_eq!(&material_r.sender[..], &[0x0a]);
        }

        #[test]
        fn edh_4_psk_registration_rejects_unsafe_pairs() {
            let psk = hex(PSK);
            let cred_i = hex(CRED_I);
            let cred_r = hex(CRED_R);
            assert!(TrustedPeer::psk(PeerId(1), &cred_i, &cred_i).is_err());
            assert!(TrustedPeer::from_psk(PeerId(1), &[1], &psk, "same", "same").is_err());
            let other_key = validation::encode_psk_ccs("responder", &[0x10], &[7; 16]).unwrap();
            assert!(TrustedPeer::psk(PeerId(1), &cred_i, other_key.as_slice()).is_err());
            let other_kid = validation::encode_psk_ccs("responder", &[0x11], &psk).unwrap();
            assert!(TrustedPeer::psk(PeerId(1), &cred_i, other_kid.as_slice()).is_err());
            for length in [0, 15, 33] {
                let key = std::vec![0x42; length];
                assert!(TrustedPeer::from_psk(PeerId(1), &[1], &key, "a", "b").is_err());
            }
            assert!(TrustedPeer::from_psk(PeerId(1), &[1], &[0x42; 32], "a", "b").is_ok());
            // A COSE_Key without kid cannot be identified by reference.
            let no_kid =
                hex("a20269696e69746961746f7208a101a20104205050930ff462a77a3540cf546325dea214");
            assert!(TrustedPeer::psk(PeerId(1), &no_kid, &cred_r).is_err());
            // Draft §3.1.3: both credentials carry identity information against misbinding.
            for subject in ["", "60", "4169"] {
                let mut ccs = std::format!("a202{subject}08a101a3010402411020");
                if subject.is_empty() {
                    ccs = "a108a101a3010402411020".into();
                }
                let ccs = hex(&std::format!("{ccs}50{PSK}"));
                assert!(
                    TrustedPeer::psk(PeerId(1), &ccs, &cred_r).is_err(),
                    "{subject}"
                );
            }
            assert!(TrustedPeer::from_psk(PeerId(1), &[1], &psk, "", "b").is_err());
            // The same subject in another claim order is still the same identity.
            let cnf = std::format!("08a101a301040241102050{PSK}");
            let reordered = hex(&std::format!("a2{cnf}0269696e69746961746f72"));
            assert!(TrustedPeer::psk(PeerId(1), &reordered, &cred_r).is_ok());
            assert!(TrustedPeer::psk(PeerId(1), &reordered, &cred_i).is_err());
            // Exactly one valid UTF-8 subject; a nonempty kid (EDH-14).
            for ccs in [
                std::format!("a30261780261790269696e69746961746f72{cnf}"),
                std::format!("a20261ff{cnf}"),
            ] {
                assert!(
                    TrustedPeer::psk(PeerId(1), &hex(&ccs), &cred_r).is_err(),
                    "{ccs}"
                );
            }
            let empty_kid =
                |subject| hex(&std::format!("a20261{subject}08a101a3010402402050{PSK}"));
            assert!(TrustedPeer::psk(PeerId(1), &empty_kid("69"), &empty_kid("72")).is_err());
            assert!(TrustedPeer::from_psk(PeerId(1), &[], &psk, "a", "b").is_err());
            // Method-3 credentials are not PSK credentials, and vice versa.
            assert!(TrustedPeer::psk(PeerId(1), &hex(super::CRED_I), &cred_r).is_err());
            assert!(TrustedPeer::new(PeerId(1), &cred_i).is_err());
            // The pair shares one 192-byte credential buffer.
            let long = "x".repeat(192 - cred_i.len() - 1 + 9);
            let local = validation::encode_psk_ccs(&long, &[0x10], &psk).unwrap();
            assert!(local.len() + cred_r.len() > 192);
            assert!(matches!(
                TrustedPeer::psk(PeerId(1), local.as_slice(), &cred_r),
                Err(Error::Capacity)
            ));
        }

        // The encoder branches only on lengths, so this covers every accepted shape.
        #[test]
        fn edh_14_psk_credentials_round_trip_through_lakers_at_every_length() {
            let kid: [u8; 17] = core::array::from_fn(|i| 0xa0 + i as u8);
            let psk: [u8; 33] = core::array::from_fn(|i| i as u8 + 1);
            for kid_len in 0..=kid.len() {
                for psk_len in 0..=psk.len() {
                    let (kid, psk) = (&kid[..kid_len], &psk[..psk_len]);
                    let result = validation::encode_psk_ccs("i", kid, psk);
                    let supported = (1..=16).contains(&kid_len) && (16..=32).contains(&psk_len);
                    assert_eq!(result.is_ok(), supported, "kid {kid_len}, psk {psk_len}");
                    let Ok(ccs) = result else { continue };
                    let credential =
                        lakers::Credential::parse_ccs_symmetric(ccs.as_slice()).unwrap();
                    assert_eq!(credential.bytes.as_slice(), ccs.as_slice());
                    assert_eq!(credential.kid.unwrap().as_slice(), kid);
                    let lakers::CredentialKey::Symmetric(key) = credential.key else {
                        panic!("not a symmetric key");
                    };
                    assert_eq!(key.as_slice(), psk);
                }
            }
        }

        fn handshake(
            responder_store: &[TrustedPeer],
            expected_r: &TrustedPeer,
        ) -> Result<(KeyMaterial, KeyMaterial), Error> {
            let mut ci = initiator();
            let mut cr = responder();
            let (i, m1) = Initiator::start::<256>(&mut ci, Method::Psk, &[0x0a], &[2])?;
            let (r, m2) = Responder::start::<256>(&mut cr, None, &[0x05], m1.as_slice(), false)?;
            let (m3, material_i) =
                i.finish::<256>(&mut ci, None, expected_r, m2.as_slice(), false)?;
            let material_r = r.finish(&mut cr, responder_store, m3.as_slice())?;
            Ok((material_i, material_r))
        }

        fn handshake_with_ead(ead_3: &[u8], by_value: bool) -> Result<(), &'static str> {
            let (expected_r, trusted_i) = peers(&hex(PSK), &[0x10]);
            let mut ci = initiator();
            let mut cr = responder();
            let (i, m1) = Initiator::start::<256>(&mut ci, Method::Psk, &[0x0a], &[2]).unwrap();
            let (r, m2) =
                Responder::start::<256>(&mut cr, None, &[0x05], m1.as_slice(), false).unwrap();
            let (m3, material_i) = i
                .finish_with_ead::<256>(&mut ci, None, &expected_r, m2.as_slice(), by_value, ead_3)
                .map_err(|_| "initiator finish")?;
            let material_r = r
                .finish(&mut cr, &[trusted_i], m3.as_slice())
                .map_err(|_| "responder finish")?;
            assert_eq!(material_i.secret.as_slice(), material_r.secret.as_slice());
            Ok(())
        }

        // TH_4 covers EAD_3 (draft §4), which Lakers re-encodes into a 64-byte buffer
        // and unwraps. Both peers compute TH_4 over the same EAD_3, so the initiator's
        // check stops an oversized EAD_3 before the responder's can be reached here.
        #[test]
        fn edh_14_psk_ead_3_bounds_and_critical_items() {
            assert_eq!(
                handshake_with_ead(&ead_of_length(lakers::MAX_EAD_LEN), false),
                Ok(())
            );
            assert_eq!(
                handshake_with_ead(&ead_of_length(lakers::MAX_EAD_LEN + 1), false),
                Err("initiator finish")
            );
            // RFC 9528 §3.8: an unprocessed critical item (negative label) aborts.
            assert_eq!(handshake_with_ead(&[0x20], false), Err("responder finish"));
            // ID_CRED_PSK is by reference only (draft §3). Lakers refuses to send it by
            // value, so the responder's guards are tested below.
            assert_eq!(handshake_with_ead(&[], true), Err("initiator finish"));
        }

        // Responder guards that the initiator never lets a handshake reach.
        #[test]
        fn edh_14_psk_responder_refuses_by_value_id_and_oversized_ead_3() {
            let (_, trusted_i) = peers(&hex(PSK), &[0x10]);
            let (_, remote) = trusted_i.psk_credentials().unwrap();
            let store = core::slice::from_ref(&trusted_i);
            assert_eq!(
                find_psk_credential(store, &remote.by_kid().unwrap()).map(|p| p.id),
                Ok(PeerId(5))
            );
            // {14: CCS}, as Lakers encodes a by-value CCS; it refuses to for a PSK.
            let mut by_value = std::vec![0xa1, 0x0e];
            by_value.extend_from_slice(trusted_i.psk_bytes().unwrap().1);
            let by_value = lakers::IdCred::from_full_value(&by_value).unwrap();
            assert!(find_psk_credential(store, &by_value).is_err());
            let ead = |length| lakers::parse_eads(&ead_of_length(length)).unwrap();
            assert_eq!(th_4_ead_fits(&ead(lakers::MAX_EAD_LEN)), Ok(()));
            assert!(th_4_ead_fits(&ead(lakers::MAX_EAD_LEN + 1)).is_err());
        }

        #[test]
        fn edh_14_psk_authenticates_only_the_registered_key_and_method() {
            let (expected_r, trusted_i) = peers(&hex(PSK), &[0x10]);
            assert!(handshake(core::slice::from_ref(&trusted_i), &expected_r).is_ok());
            // Wrong key, unknown kid, and an ambiguous kid all fail at message_3.
            let (_, wrong_key) = peers(&[7; 16], &[0x10]);
            assert!(matches!(
                handshake(&[wrong_key], &expected_r),
                Err(Error::Edhoc)
            ));
            let (_, other_kid) = peers(&hex(PSK), &[0x11]);
            assert!(handshake(core::slice::from_ref(&other_kid), &expected_r).is_err());
            // Lookup selects by kid among several PSK peers.
            let mut neighbour = other_kid;
            neighbour.id = PeerId(7);
            let (_, material_r) = handshake(&[neighbour, trusted_i.clone()], &expected_r).unwrap();
            assert_eq!(material_r.peer, PeerId(5));
            let mut twin = trusted_i.clone();
            twin.id = PeerId(6);
            assert!(handshake(&[trusted_i.clone(), twin], &expected_r).is_err());
            // A method-3 credential with the same kid never answers a PSK handshake.
            let ccs = validation::encode_ccs(
                &[0x10],
                &SoftwareCrypto::new(rand::rngs::StdRng::from_seed([6; 32]))
                    .p256_public_key(&hex(SK_R).try_into().unwrap())
                    .unwrap(),
                CcsEncoding::CompactX,
            )
            .unwrap();
            let static_peer = TrustedPeer::new(PeerId(5), &ccs).unwrap();
            assert!(handshake(core::slice::from_ref(&static_peer), &expected_r).is_err());
            assert!(handshake(&[static_peer, trusted_i.clone()], &expected_r).is_ok());
            // A PSK initiator needs a PSK peer; a method-3 initiator refuses one.
            let static_r = TrustedPeer::new(PeerId(23), &hex(super::CRED_R)).unwrap();
            assert!(handshake(core::slice::from_ref(&trusted_i), &static_r).is_err());
            let identity_i = identity(&hex(super::CRED_I), hex(SK_I).try_into().unwrap()).unwrap();
            let mut ci = Fixed::initiator();
            let (i, _) =
                Initiator::start::<256>(&mut ci, Method::StaticDh, &[0x37], &[6, 2]).unwrap();
            assert!(
                i.finish::<256>(
                    &mut ci,
                    Some(&identity_i),
                    &expected_r,
                    &hex(super::M2),
                    false
                )
                .is_err()
            );
        }

        #[test]
        fn edh_14_method_3_never_resolves_a_psk_peer() {
            let identity_r = identity(&hex(super::CRED_R), hex(SK_R).try_into().unwrap()).unwrap();
            let kid = parse_credential(&hex(super::CRED_I)).unwrap().kid.unwrap();
            let psk_peer =
                TrustedPeer::from_psk(PeerId(17), kid.as_slice(), &hex(PSK), "r", "i").unwrap();
            let mut cr = Fixed::responder();
            let (r, _) = Responder::start::<256>(
                &mut cr,
                Some(&identity_r),
                &[0x27],
                &hex(super::M1),
                false,
            )
            .unwrap();
            assert!(
                r.finish(&mut cr, core::slice::from_ref(&psk_peer), &hex(super::M3))
                    .is_err()
            );
            let id = parse_credential(&hex(super::CRED_I))
                .unwrap()
                .by_kid()
                .unwrap();
            assert!(!static_id(&id).matches(&psk_peer));
            let psk_id = CredentialId {
                id: &id,
                method: Method::Psk,
            };
            assert!(psk_id.matches(&psk_peer));
            assert!(!psk_id.matches(&TrustedPeer::new(PeerId(17), &hex(super::CRED_I)).unwrap()));
            // Without an identity, a responder refuses method 3.
            assert!(
                Responder::start::<256>(
                    &mut Fixed::responder(),
                    None,
                    &[0x27],
                    &hex(super::M1),
                    false
                )
                .is_err()
            );
        }

        #[test]
        fn edh_12_psk_provider_errors_never_export_keys() {
            let (expected_r, trusted_i) = peers(&hex(PSK), &[0x10]);
            let trusted = [trusted_i];
            let mut reference = responder();
            let (r, _) =
                Responder::start::<256>(&mut reference, None, &[0x05], &hex(PSK_M1), false)
                    .unwrap();
            r.finish_with_message_4(&mut reference, &trusted, &hex(PSK_M3))
                .unwrap();
            for fail_at in 1..=reference.calls {
                let mut crypto = responder();
                crypto.fail_at = Some(fail_at);
                let result =
                    Responder::start::<256>(&mut crypto, None, &[0x05], &hex(PSK_M1), false)
                        .and_then(|(r, _)| {
                            r.finish_with_message_4(&mut crypto, &trusted, &hex(PSK_M3))
                        });
                assert!(result.is_err(), "responder provider call {fail_at}");
            }
            let mut reference = initiator();
            let (i, _) =
                Initiator::start::<256>(&mut reference, Method::Psk, &[0x0a], &[2]).unwrap();
            i.finish::<256>(&mut reference, None, &expected_r, &hex(PSK_M2), false)
                .unwrap();
            for fail_at in 1..=reference.calls {
                let mut crypto = initiator();
                crypto.fail_at = Some(fail_at);
                let result = Initiator::start::<256>(&mut crypto, Method::Psk, &[0x0a], &[2])
                    .and_then(|(i, _)| {
                        i.finish::<256>(&mut crypto, None, &expected_r, &hex(PSK_M2), false)
                    });
                assert!(result.is_err(), "initiator provider call {fail_at}");
            }
        }

        #[test]
        fn edh_14_tampered_message_3_fails_before_keys() {
            let (_, trusted_i) = peers(&hex(PSK), &[0x10]);
            let m3 = hex(PSK_M3);
            for index in 1..m3.len() {
                for bit in [0x01, 0x80] {
                    let mut tampered = m3.clone();
                    tampered[index] ^= bit;
                    let mut cr = responder();
                    let (r, _) =
                        Responder::start::<256>(&mut cr, None, &[0x05], &hex(PSK_M1), false)
                            .unwrap();
                    assert!(
                        r.finish(&mut cr, core::slice::from_ref(&trusted_i), &tampered)
                            .is_err(),
                        "byte {index} bit {bit:#x}"
                    );
                }
            }
        }

        #[test]
        fn osc_18_psk_credentials_are_wiped() {
            let (_, trusted_i) = peers(&hex(PSK), &[0x10]);
            let (mut local, _) = trusted_i.psk_credentials().unwrap();
            local.wipe();
            assert!(local.bytes.as_slice().iter().all(|&b| b == 0));
            let lakers::CredentialKey::Symmetric(key) = &local.key else {
                panic!("symmetric key replaced by another type");
            };
            assert!(key.as_slice().iter().all(|&b| b == 0));
            let mut peer = trusted_i.clone();
            peer.credential.wipe();
            assert!(peer.credential.as_slice().iter().all(|&b| b == 0));
        }

        #[test]
        fn edh_10_psk_plaintexts_bound_ead() {
            let mut p2 = std::vec![0x05];
            let mut p3 = std::vec![];
            for (bytes, validate) in [
                (
                    &mut p2,
                    validation::plaintext_2_psk as fn(&[u8]) -> Result<(), Error>,
                ),
                (&mut p3, validation::plaintext_3b),
            ] {
                assert_eq!(validate(bytes), Ok(()));
                for _ in 0..lakers::MAX_EAD_ITEMS {
                    bytes.extend_from_slice(&[0x01, 0x41, 0]);
                    assert_eq!(validate(bytes), Ok(()));
                }
                bytes.push(0x20);
                assert_eq!(validate(bytes), Err(Error::Malformed));
            }
            // Method 3's ID_CRED_R and MAC_2 are not valid EAD items.
            assert!(validation::plaintext_2_psk(&[0x05, 0x48, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
            assert!(validation::plaintext_2_psk(&[]).is_err());
        }
    }
}
