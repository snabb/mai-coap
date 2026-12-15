//! EDHOC method 4 (draft-ietf-lake-edhoc-psk-11) between two endpoints.
#![cfg(all(
    feature = "server",
    feature = "client",
    feature = "edhoc-psk",
    feature = "software-crypto"
))]
mod support;

use core::cell::Cell;
use futures_lite::future::{block_on, poll_once, race};
use mai_coap::{
    Error,
    codec::Code,
    crypto::SoftwareCrypto,
    edhoc::{Identity, Method, TrustedPeer, endpoint::Edhoc},
    endpoint::{Disposition, Endpoint, Protection, Request, ResponseWriter, Shared},
    security::{PeerId, ProtectedOnly, SecurityState},
};
use rand::{SeedableRng, rngs::StdRng};

type Peer = Edhoc<SoftwareCrypto<StdRng>, 2, 2>;

const PSK: [u8; 32] = [0x5a; 32];
const CLIENT: &str = "client.example";
const SERVER: &str = "server.example";

fn psk_peer(id: PeerId, psk: &[u8], local: &str, remote: &str) -> TrustedPeer {
    TrustedPeer::from_psk(id, b"pk", psk, local, remote).unwrap()
}

fn endpoint(seed: u8, identity: Option<(&[u8], &str)>, peers: &[TrustedPeer]) -> Peer {
    let mut crypto = SoftwareCrypto::new(StdRng::from_seed([seed; 32]));
    let identity = identity
        .map(|(ccs, private)| Identity::new(ccs, support::hex(private), &mut crypto).unwrap());
    let mut protection = Peer::new(crypto, identity).unwrap();
    for peer in peers {
        protection.trust(peer.clone()).unwrap();
    }
    protection
}

struct Summary {
    outcomes: Vec<Result<Vec<u8>, Error>>,
    handled: usize,
    // (contexts, handshake runs)
    client: (usize, u64),
    server: (usize, u64),
}

/// Runs two GETs from `client` to the server's peer `target`.
fn exchange(
    client: Peer,
    server: Peer,
    target: PeerId,
    combined: bool,
    expected: Option<PeerId>,
) -> Summary {
    exchange_with(client, server, target, combined, expected, &[])
}

/// Runs two requests, GETs or POSTs with `payload`, from `client` to `target`.
fn exchange_with(
    client: Peer,
    server: Peer,
    target: PeerId,
    combined: bool,
    expected: Option<PeerId>,
    payload: &[u8],
) -> Summary {
    let network = support::Network::default();
    let client_shared = Shared::<512, 2>::new();
    let server_shared = Shared::<512, 2>::new();
    let mut client = Endpoint::<_, 512, 2, 4>::new(&client_shared, client).unwrap();
    let mut server = Endpoint::<_, 512, 2, 4>::new(&server_shared, server).unwrap();
    let mut client_socket = network.socket("192.0.2.1:5683");
    let mut server_socket = network.socket("192.0.2.2:5683");
    let handled = Cell::new(0);
    let mut application = |request: Request<'_>, response: &mut ResponseWriter<'_, 512>| {
        if let Some(peer) = expected {
            assert_eq!(request.security, SecurityState::Protected { peer });
        }
        handled.set(handled.get() + 1);
        response.set_payload(b"psk").unwrap();
        Ok(Disposition::Complete)
    };
    let mut unused = |_: Request<'_>, _: &mut ResponseWriter<'_, 512>| panic!("unexpected request");
    let mut outcomes = Vec::new();
    block_on(async {
        let mut drivers = core::pin::pin!(race(
            client.run(&mut client_socket, &network, &mut unused, &ProtectedOnly),
            server.run(
                &mut server_socket,
                &network,
                &mut application,
                &ProtectedOnly
            ),
        ));
        let handle = client_shared.handle();
        let requester = handle
            .client("192.0.2.2:5683".parse::<core::net::SocketAddr>().unwrap())
            .peer(target)
            .combined_edhoc(combined);
        for _ in 0..2 {
            let mut operation = core::pin::pin!(async {
                if payload.is_empty() {
                    requester.get("/x").await
                } else {
                    requester
                        .request(Code::POST, "/x")?
                        .payload(payload)?
                        .send()?
                        .await
                }
            });
            let mut outcome = None;
            for _ in 0..200_000 {
                assert!(poll_once(drivers.as_mut()).await.is_none());
                if let Some(reply) = poll_once(operation.as_mut()).await {
                    outcome = Some(reply.map(|r| r.message().unwrap().payload().to_vec()));
                    break;
                }
                network.advance(10);
            }
            outcomes.push(outcome.expect("request did not finish"));
        }
    });
    let count = |p: &mut Peer| (p.contexts(), p.handshake_runs());
    Summary {
        outcomes,
        handled: handled.get(),
        client: count(client.protection_mut()),
        server: count(server.protection_mut()),
    }
}

#[test]
fn edh_14_psk_only_endpoints_establish_oscore_in_both_flows() {
    for combined in [false, true] {
        let client = endpoint(1, None, &[psk_peer(PeerId(2), &PSK, CLIENT, SERVER)]);
        let server = endpoint(2, None, &[psk_peer(PeerId(1), &PSK, SERVER, CLIENT)]);
        let summary = exchange(client, server, PeerId(2), combined, Some(PeerId(1)));
        for outcome in summary.outcomes {
            assert_eq!(outcome.unwrap(), b"psk");
        }
        assert_eq!(summary.handled, 2);
        assert_eq!(summary.client, (1, 1));
        assert_eq!(summary.server, (1, 1));
    }
}

// A request that fits a datagram alone but not with message_3 falls back to
// sequential EDHOC under the same unconfirmed epoch.
#[test]
fn edh_14_psk_combined_request_too_large_falls_back_to_sequential() {
    let client = endpoint(11, None, &[psk_peer(PeerId(2), &PSK, CLIENT, SERVER)]);
    let server = endpoint(12, None, &[psk_peer(PeerId(1), &PSK, SERVER, CLIENT)]);
    let summary = exchange_with(client, server, PeerId(2), true, Some(PeerId(1)), &[7; 480]);
    for outcome in summary.outcomes {
        assert_eq!(outcome.unwrap(), b"psk");
    }
    assert_eq!(summary.handled, 2);
    assert_eq!(summary.client, (1, 1));
}

#[test]
fn edh_14_wrong_psk_never_authenticates_or_reaches_the_application() {
    for combined in [false, true] {
        let client = endpoint(3, None, &[psk_peer(PeerId(2), &PSK, CLIENT, SERVER)]);
        // Same kid and subjects, different key: the responder cannot verify message_3.
        let server = endpoint(4, None, &[psk_peer(PeerId(1), &[0xa5; 32], SERVER, CLIENT)]);
        let summary = exchange(client, server, PeerId(2), combined, None);
        for outcome in summary.outcomes {
            assert!(outcome.is_err(), "{outcome:?}");
        }
        assert_eq!(summary.handled, 0);
        assert_eq!(summary.server.0, 0);
        // No response verified, so each unconfirmed client context is removed when its
        // exchange ends, and the second request runs a new handshake.
        assert_eq!(summary.client, (0, 2));
        assert_eq!(summary.server, (0, 2));
    }
}

#[test]
fn edh_14_mixed_endpoint_selects_the_method_per_peer() {
    let initiator = include_bytes!("fixtures/client-kid-01.ccs");
    let responder = include_bytes!("fixtures/node-empty-kid.ccs");
    const SK_I: &str = "fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b";
    const SK_R: &str = "72cc4761dbd4c78f758931aa589d348d1ef874a7e303ede2f140dcf3e6aa4aac";
    let server_peers = [
        TrustedPeer::new(PeerId(1), initiator).unwrap(),
        psk_peer(PeerId(3), &PSK, SERVER, CLIENT),
    ];
    // Method 3 client.
    let client = endpoint(
        5,
        Some((initiator, SK_I)),
        &[TrustedPeer::new(PeerId(2), responder).unwrap()],
    );
    let server = endpoint(6, Some((responder, SK_R)), &server_peers);
    let summary = exchange(client, server, PeerId(2), true, Some(PeerId(1)));
    assert!(
        summary
            .outcomes
            .iter()
            .all(|o| o.as_deref() == Ok(&b"psk"[..]))
    );
    assert_eq!(summary.handled, 2);
    // PSK client against the same server configuration.
    let client = endpoint(7, None, &[psk_peer(PeerId(2), &PSK, CLIENT, SERVER)]);
    let server = endpoint(8, Some((responder, SK_R)), &server_peers);
    let summary = exchange(client, server, PeerId(2), true, Some(PeerId(3)));
    assert!(
        summary
            .outcomes
            .iter()
            .all(|o| o.as_deref() == Ok(&b"psk"[..]))
    );
    assert_eq!(summary.handled, 2);
    assert_eq!(
        psk_peer(PeerId(3), &PSK, SERVER, CLIENT).method(),
        Method::Psk
    );
}

#[test]
fn edh_14_psk_only_responder_refuses_method_3() {
    let initiator = include_bytes!("fixtures/client-kid-01.ccs");
    let responder = include_bytes!("fixtures/node-empty-kid.ccs");
    let client = endpoint(
        9,
        Some((
            initiator,
            "fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b",
        )),
        &[TrustedPeer::new(PeerId(2), responder).unwrap()],
    );
    let server = endpoint(
        10,
        None,
        &[
            TrustedPeer::new(PeerId(1), initiator).unwrap(),
            psk_peer(PeerId(3), &PSK, SERVER, CLIENT),
        ],
    );
    let summary = exchange(client, server, PeerId(2), true, None);
    assert!(summary.outcomes.iter().all(Result::is_err));
    assert_eq!(summary.handled, 0);
    assert_eq!(summary.server, (0, 0));
    // Without an identity, a method-3 peer cannot be initiated either.
    let client = endpoint(11, None, &[TrustedPeer::new(PeerId(2), responder).unwrap()]);
    let server = endpoint(12, None, &[]);
    let summary = exchange(client, server, PeerId(2), true, None);
    assert!(summary.outcomes.iter().all(Result::is_err));
    assert_eq!(summary.client.1, 0);
}
