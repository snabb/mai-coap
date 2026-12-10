//! Owned packet handoff through public xarxa and Embassy driver/socket APIs.
#![cfg(any(feature = "xarxa", feature = "embassy-net-xarxa"))]
use core::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, Waker},
};
use mai_coap::transport::{
    DatagramReceiver, DatagramSender, OwnedDatagramSender, ReceivedPacket, SendOutcome,
    xarxa::XarxaError,
};
#[cfg(feature = "xarxa")]
use std::cell::Cell;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use xarxa::{
    Buf, StaticPool,
    driver::{
        Capabilities, ChecksumCapabilities, Driver, DriverBuf, HardwareAddress, Medium,
        NotSupported, RxWanted,
    },
    iface::IfaceHandle,
    wire::IpCidr,
};

/// Buffers the stack keeps from sockets: the device's receive buffer, and its
/// own reserve.
const KEPT: usize = 2;

trait Attempt: DatagramSender {
    async fn send(
        &mut self,
        r: SocketAddr,
        s: Option<IpAddr>,
        i: Option<u32>,
        bytes: &[u8],
    ) -> Result<SendOutcome, Self::Error> {
        core::future::poll_fn(|cx| self.poll_send(r, s, i, bytes, cx)).await
    }
    async fn send_owned<B>(
        &mut self,
        r: SocketAddr,
        s: Option<IpAddr>,
        i: Option<u32>,
        packet: &mut Option<B>,
    ) -> Result<SendOutcome, Self::Error>
    where
        Self: OwnedDatagramSender<B>,
    {
        core::future::poll_fn(|cx| self.poll_send_owned(r, s, i, packet, cx)).await
    }
}
impl<T: DatagramSender> Attempt for T {}

#[derive(Default)]
struct Link {
    /// Frames waiting for the device's receive buffer.
    rx: VecDeque<Vec<u8>>,
    /// The device's one receive buffer, given by the stack.
    empty: Option<DriverBuf>,
    /// Where the last frame received went, for identity checks.
    received: Option<*const u8>,
    tx: VecDeque<DriverBuf>,
    blocked: bool,
    waker: Option<Waker>,
}
struct Device(Rc<RefCell<Link>>);
impl Driver for Device {
    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps.checksum = ChecksumCapabilities::all_offloaded();
        caps
    }
    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ip
    }
    fn register_waker(&mut self, waker: &Waker) -> Result<(), NotSupported> {
        self.0.borrow_mut().waker = Some(waker.clone());
        Ok(())
    }
    fn rx_wanted(&mut self) -> RxWanted {
        let starved = self.0.borrow().empty.is_none();
        RxWanted {
            count: usize::from(starved),
            starved,
        }
    }
    fn rx_give(&mut self, buf: DriverBuf) {
        assert!(self.0.borrow_mut().empty.replace(buf).is_none());
    }
    fn receive(&mut self) -> Option<DriverBuf> {
        let mut link = self.0.borrow_mut();
        if link.rx.is_empty() {
            return None;
        }
        let mut packet = link.empty.take()?;
        let frame = link.rx.pop_front().unwrap();
        packet.set_len(frame.len());
        packet.copy_from_slice(&frame);
        link.received = Some(packet.as_ptr());
        Some(packet)
    }
    fn can_transmit(&mut self) -> bool {
        !self.0.borrow().blocked
    }
    fn transmit(&mut self, packet: DriverBuf) -> Result<(), DriverBuf> {
        let mut link = self.0.borrow_mut();
        if link.blocked {
            Err(packet)
        } else {
            link.tx.push_back(packet);
            Ok(())
        }
    }
}
fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}
fn ready<F: Future>(future: F) -> F::Output {
    match poll(core::pin::pin!(future)) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("unexpected pending operation"),
    }
}
fn addresses(ipv6: bool) -> (IpAddr, IpAddr, u8) {
    if ipv6 {
        ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap(), 64)
    } else {
        (
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            24,
        )
    }
}
fn remote(ipv6: bool) -> SocketAddr {
    let mut remote = SocketAddr::new(addresses(ipv6).0, 5683);
    if let SocketAddr::V6(address) = &mut remote {
        address.set_scope_id(7);
    }
    remote
}
fn wire_ip(ip: IpAddr) -> xarxa::wire::IpAddr {
    match ip {
        #[cfg(any(feature = "xarxa-ipv4", feature = "embassy-net-xarxa-ipv4"))]
        IpAddr::V4(ip) => ip.into(),
        #[cfg(any(feature = "xarxa-ipv6", feature = "embassy-net-xarxa-ipv6"))]
        IpAddr::V6(ip) => ip.into(),
        #[allow(unreachable_patterns)]
        _ => panic!("disabled address family"),
    }
}
/// Queues a frame on the link, returning the offset of its UDP payload.
fn incoming(link: &RefCell<Link>, bytes: &[u8], ipv6: bool) -> usize {
    let (source, local, _) = addresses(ipv6);
    let header = if source.is_ipv4() { 20 } else { 40 };
    let mut packet = vec![0; header + 8 + bytes.len()];
    match (source, local) {
        (IpAddr::V4(source), IpAddr::V4(local)) => {
            let length = packet.len() as u16;
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&local.octets());
        }
        (IpAddr::V6(source), IpAddr::V6(local)) => {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((8 + bytes.len()) as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&local.octets());
        }
        _ => unreachable!(),
    }
    packet[header..header + 2].copy_from_slice(&5683u16.to_be_bytes());
    packet[header + 2..header + 4].copy_from_slice(&5683u16.to_be_bytes());
    packet[header + 4..header + 6].copy_from_slice(&((8 + bytes.len()) as u16).to_be_bytes());
    packet[header + 6..header + 8].copy_from_slice(&0xffffu16.to_be_bytes());
    packet[header + 8..].copy_from_slice(bytes);
    link.borrow_mut().rx.push_back(packet);
    header + 8
}
/// Where the payload of the last frame the device received is.
fn received(link: &RefCell<Link>, offset: usize) -> *const u8 {
    link.borrow().received.unwrap().wrapping_add(offset)
}
fn assert_tx_source(frame: &[u8], expected: IpAddr) {
    match expected {
        IpAddr::V4(ip) => assert_eq!(&frame[12..16], &ip.octets()),
        IpAddr::V6(ip) => assert_eq!(&frame[8..24], &ip.octets()),
    }
}
fn reply(mut packet: Buf) -> Buf {
    packet.set_len(5);
    packet.copy_from_slice(b"reply");
    packet
}
fn assert_packet(packet: &impl ReceivedPacket, identity: *const u8, bytes: &[u8], ipv6: bool) {
    assert_eq!(packet.bytes().as_ptr(), identity);
    assert_eq!(packet.bytes(), bytes);
    assert_eq!(packet.metadata().remote, remote(ipv6));
    assert_eq!(packet.metadata().local, addresses(ipv6).1);
    assert_eq!(packet.metadata().interface, Some(7));
    assert_eq!(packet.metadata().original_len, bytes.len());
}

#[cfg(feature = "xarxa")]
mod native {
    use super::*;
    fn addresses() -> (IpAddr, IpAddr, u8) {
        super::addresses(cfg!(feature = "xarxa-ipv6"))
    }
    fn remote() -> SocketAddr {
        super::remote(cfg!(feature = "xarxa-ipv6"))
    }
    fn incoming(link: &RefCell<Link>, bytes: &[u8]) -> usize {
        super::incoming(link, bytes, cfg!(feature = "xarxa-ipv6"))
    }
    fn assert_packet(packet: &impl ReceivedPacket, identity: *const u8, bytes: &[u8]) {
        super::assert_packet(packet, identity, bytes, cfg!(feature = "xarxa-ipv6"))
    }

    use mai_coap::transport::xarxa::{StackAccess, XarxaTransport};
    #[derive(Clone)]
    struct Access {
        stack: Rc<RefCell<xarxa::Stack<'static>>>,
        wakes: Rc<Cell<usize>>,
    }
    impl StackAccess<'static> for Access {
        fn with_stack<R>(&self, operation: impl FnOnce(&mut xarxa::Stack<'static>) -> R) -> R {
            operation(&mut self.stack.borrow_mut())
        }
        fn wake_runner(&self) {
            self.wakes.set(self.wakes.get() + 1);
        }
    }
    struct Fixture {
        link: Rc<RefCell<Link>>,
        access: Access,
        iface: IfaceHandle,
        handle: xarxa::udp::UdpHandle,
    }
    impl Fixture {
        fn new() -> Self {
            let pool = Box::leak(Box::new(StaticPool::<1536, 8>::new()));
            let link = Rc::new(RefCell::new(Link::default()));
            let driver = Box::leak(Box::new(Device(link.clone())));
            let mut stack = xarxa::Stack::new(pool, 1);
            let iface = stack.add_iface_borrowed(driver).unwrap();
            for (ipv6, enabled) in [
                (false, cfg!(feature = "xarxa-ipv4")),
                (true, cfg!(feature = "xarxa-ipv6")),
            ] {
                if enabled {
                    let (_, local, prefix) = super::addresses(ipv6);
                    stack
                        .iface(iface)
                        .add_ip_addr(IpCidr::new(wire_ip(local), prefix))
                        .unwrap();
                }
            }
            let handle = stack.add_udp_socket().unwrap();
            stack.udp_socket(handle).bind_to_iface(Some(iface)).unwrap();
            stack.udp_socket(handle).bind(5683, 0).unwrap();
            let access = Access {
                stack: Rc::new(RefCell::new(stack)),
                wakes: Rc::new(Cell::new(0)),
            };
            Self {
                link,
                access,
                iface,
                handle,
            }
        }
        fn buffer(&self) -> Option<Buf> {
            self.access
                .with_stack(|stack| stack.udp_socket(self.handle).alloc_buf())
        }
        fn transport(&self) -> XarxaTransport<'static, Access> {
            XarxaTransport::new(self.access.clone(), self.handle, self.iface, 7).unwrap()
        }
        fn tick(&self) {
            self.access.with_stack(|stack| {
                stack.poll(xarxa::time::Instant::from_millis(0));
            });
        }
    }
    #[test]
    fn tr_7_native_receive_retains_identity_metadata_and_cancellation() {
        let fixture = Fixture::new();
        let transport = fixture.transport();
        let mut transport = &transport;
        let mut scratch = [];
        let mut pending = Box::pin(transport.receive(&mut scratch));
        assert!(poll(pending.as_mut()).is_pending());
        drop(pending);
        let bytes = vec![0x42; 1153];
        let offset = incoming(&fixture.link, &bytes);
        fixture.tick();
        let packet = ready(transport.receive(&mut scratch)).unwrap();
        assert_packet(&packet, received(&fixture.link, offset), &bytes);
        let wakes = fixture.access.wakes.get();
        drop(packet);
        assert!(fixture.access.wakes.get() > wakes);
        let reclaimed: Vec<_> = core::iter::from_fn(|| fixture.buffer()).collect();
        assert_eq!(reclaimed.len(), 8 - KEPT);
        assert_eq!(
            core::mem::size_of_val(&<&XarxaTransport<'static, Access>>::receive_buffer::<1152>()),
            0
        );
    }
    #[test]
    fn tr_7_native_owned_send_retains_buffer_on_error_and_transfers_identity() {
        let fixture = Fixture::new();
        let transport = fixture.transport();
        let mut transport = &transport;
        let mut packet = fixture.buffer().map(reply);
        let identity = packet.as_ref().unwrap().as_ptr();
        assert_eq!(
            ready(transport.send_owned(remote(), None, Some(8), &mut packet)),
            Err(XarxaError::InterfaceMismatch)
        );
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        fixture.link.borrow_mut().blocked = true;
        let mut send = Box::pin(transport.send_owned(remote(), None, Some(7), &mut packet));
        assert!(poll(send.as_mut()).is_pending());
        drop(send);
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        fixture.link.borrow_mut().blocked = false;
        fixture.tick();
        ready(transport.send_owned(remote(), Some(addresses().1), Some(7), &mut packet)).unwrap();
        assert!(packet.is_none());
        let frame = fixture.link.borrow_mut().tx.pop_back().unwrap();
        assert_eq!(frame[frame.len() - 5..].as_ptr(), identity);
        assert_eq!(&frame[frame.len() - 5..], b"reply");
        assert_tx_source(&frame, addresses().1);
    }
    #[test]
    fn tr_7_native_one_buffer_cache_cannot_deadlock_copy_send() {
        let pool = Box::leak(Box::new(StaticPool::<1536, { 1 + KEPT }>::new()));
        let driver = Box::leak(Box::new(Device(Rc::new(RefCell::new(Link::default())))));
        let mut stack = xarxa::Stack::new(pool, 1);
        let iface = stack.add_iface_borrowed(driver).unwrap();
        stack
            .iface(iface)
            .add_ip_addr(IpCidr::new(wire_ip(addresses().1), addresses().2))
            .unwrap();
        let handle = stack.add_udp_socket().unwrap();
        stack.udp_socket(handle).bind_to_iface(Some(iface)).unwrap();
        stack.udp_socket(handle).bind(5683, 0).unwrap();
        let access = Access {
            stack: Rc::new(RefCell::new(stack)),
            wakes: Rc::new(Cell::new(0)),
        };
        let retained = reply(
            access
                .with_stack(|stack| stack.udp_socket(handle).alloc_buf())
                .unwrap(),
        );
        let transport = XarxaTransport::new(access, handle, iface, 7).unwrap();
        let mut transport = &transport;
        let identity = retained.as_ptr();
        assert_eq!(
            ready(transport.send(remote(), None, None, &retained)),
            Ok(SendOutcome::RetryLater)
        );
        assert_eq!(retained.as_ptr(), identity);
        assert_eq!(retained.as_ref(), b"reply");
    }

    #[test]
    fn tr_5_native_permanent_errors_preserve_owned_bytes() {
        let fixture = Fixture::new();
        let transport = fixture.transport();
        let mut transport = &transport;
        let mut packet = fixture.buffer().map(reply);
        let identity = packet.as_ref().unwrap().as_ptr();
        let mut unavailable = remote();
        unavailable.set_port(0);
        assert_eq!(
            ready(transport.send_owned(unavailable, None, None, &mut packet)),
            Err(XarxaError::Unaddressable)
        );
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        fixture
            .access
            .with_stack(|stack| stack.udp_socket(fixture.handle).close());
        assert_eq!(
            ready(transport.send_owned(remote(), None, None, &mut packet)),
            Err(XarxaError::InvalidState)
        );
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        assert!(!<&XarxaTransport<'static, Access>>::discard_send_error(
            &XarxaError::InvalidState
        ));
    }
    #[test]
    fn tr_6_native_family_selection_is_independent_of_embassy() {
        let fixture = Fixture::new();
        let transport = fixture.transport();
        let mut transport = &transport;
        for (family, enabled) in [
            (false, cfg!(feature = "xarxa-ipv4")),
            (true, cfg!(feature = "xarxa-ipv6")),
        ] {
            let result = ready(transport.send(super::remote(family), None, None, b"reply"));
            if enabled {
                assert_eq!(result, Ok(SendOutcome::Accepted));
            } else {
                assert_eq!(result, Err(XarxaError::UnsupportedAddressFamily));
            }
            let mut packet = fixture.buffer().map(reply);
            let identity = packet.as_ref().unwrap().as_ptr();
            let result =
                ready(transport.send_owned(super::remote(family), None, None, &mut packet));
            if enabled {
                assert_eq!(result, Ok(SendOutcome::Accepted));
            } else {
                assert_eq!(result, Err(XarxaError::UnsupportedAddressFamily));
                assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
                assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
            }
        }
    }

    #[test]
    fn tr_7_native_buffer_exhaustion_returns_to_driver() {
        let fixture = Fixture::new();
        let transport = fixture.transport();
        let mut transport = &transport;
        let retained: Vec<_> = core::iter::from_fn(|| fixture.buffer()).collect();
        let mut send = Box::pin(transport.send(remote(), None, None, b"reply"));
        assert_eq!(
            poll(send.as_mut()),
            Poll::Ready(Ok(SendOutcome::RetryLater))
        );
        drop(send);
        assert!(fixture.link.borrow().tx.is_empty());
        drop(retained);
        ready(transport.send(remote(), None, None, b"reply")).unwrap();
    }
}

#[cfg(feature = "embassy-net-xarxa")]
mod embassy {
    use super::*;
    fn addresses() -> (IpAddr, IpAddr, u8) {
        super::addresses(cfg!(feature = "embassy-net-xarxa-ipv6"))
    }
    fn remote() -> SocketAddr {
        super::remote(cfg!(feature = "embassy-net-xarxa-ipv6"))
    }
    fn incoming(link: &RefCell<Link>, bytes: &[u8]) -> usize {
        super::incoming(link, bytes, cfg!(feature = "embassy-net-xarxa-ipv6"))
    }
    fn assert_packet(packet: &impl ReceivedPacket, identity: *const u8, bytes: &[u8]) {
        super::assert_packet(
            packet,
            identity,
            bytes,
            cfg!(feature = "embassy-net-xarxa-ipv6"),
        )
    }

    use mai_coap::transport::embassy_xarxa::EmbassyXarxaTransport;
    fn setup<const COUNT: usize>() -> (
        embassy_net_xarxa::Stack<'static>,
        embassy_net_xarxa::Runner<'static>,
        Rc<RefCell<Link>>,
        IfaceHandle,
    ) {
        let pool = Box::leak(Box::new(StaticPool::<1536, COUNT>::new()));
        let storage = Box::leak(Box::new(embassy_net_xarxa::StackStorage::new()));
        let (stack, runner) = embassy_net_xarxa::Stack::new(storage, pool, 1);
        let link = Rc::new(RefCell::new(Link::default()));
        let driver = Box::leak(Box::new(Device(link.clone())));
        let iface = stack.add_iface_borrowed(driver).unwrap();
        for (ipv6, enabled) in [
            (false, cfg!(feature = "embassy-net-xarxa-ipv4")),
            (true, cfg!(feature = "embassy-net-xarxa-ipv6")),
        ] {
            if enabled {
                let (_, local, prefix) = super::addresses(ipv6);
                iface
                    .add_ip_addr(IpCidr::new(wire_ip(local), prefix))
                    .unwrap();
            }
        }
        (stack, runner, link, iface.handle())
    }
    fn socket(
        stack: embassy_net_xarxa::Stack<'static>,
        iface: IfaceHandle,
    ) -> embassy_net_xarxa::udp::UdpSocket<'static> {
        let mut socket = embassy_net_xarxa::udp::UdpSocket::new(stack).unwrap();
        socket.bind_to_iface(Some(iface)).unwrap();
        socket.bind(5683, 0).unwrap();
        socket
    }
    #[test]
    fn tr_7_embassy_receive_retains_identity_and_large_datagram_length() {
        let (stack, mut runner, link, iface) = setup::<8>();
        let socket = socket(stack, iface);
        let transport = EmbassyXarxaTransport::new(&socket, iface, 7).unwrap();
        let mut transport = &transport;
        let mut scratch = [];
        let mut receive = Box::pin(transport.receive(&mut scratch));
        assert!(poll(receive.as_mut()).is_pending());
        drop(receive);
        let bytes = vec![0x42; 1153];
        let offset = incoming(&link, &bytes);
        assert!(poll(core::pin::pin!(runner.run())).is_pending());
        let packet = ready(transport.receive(&mut scratch)).unwrap();
        assert_packet(&packet, received(&link, offset), &bytes);
        drop(packet);
        assert_eq!(
            core::mem::size_of_val(&<&EmbassyXarxaTransport<'_, '_>>::receive_buffer::<1152>()),
            0
        );
    }
    #[test]
    fn tr_7_embassy_owned_send_restores_packet_before_cancel_and_transfers_identity() {
        let (stack, _, link, iface) = setup::<8>();
        let socket = socket(stack, iface);
        let transport = EmbassyXarxaTransport::new(&socket, iface, 7).unwrap();
        let mut transport = &transport;
        let mut packet = socket.try_alloc().map(reply);
        let identity = packet.as_ref().unwrap().as_ptr();
        assert_eq!(
            ready(transport.send_owned(remote(), None, Some(8), &mut packet)),
            Err(XarxaError::InterfaceMismatch)
        );
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        link.borrow_mut().blocked = true;
        let mut send = Box::pin(transport.send_owned(remote(), None, None, &mut packet));
        assert_eq!(
            poll(send.as_mut()),
            Poll::Ready(Ok(SendOutcome::RetryLater))
        );
        drop(send);
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        let mut retry =
            Box::pin(transport.send_owned(remote(), Some(addresses().1), None, &mut packet));
        assert_eq!(
            poll(retry.as_mut()),
            Poll::Ready(Ok(SendOutcome::RetryLater))
        );
        drop(retry);
        link.borrow_mut().blocked = false;
        let mut retry =
            Box::pin(transport.send_owned(remote(), Some(addresses().1), None, &mut packet));
        assert_eq!(poll(retry.as_mut()), Poll::Ready(Ok(SendOutcome::Accepted)));
        drop(retry);
        assert!(packet.is_none());
        let frame = link.borrow_mut().tx.pop_back().unwrap();
        assert_eq!(frame[frame.len() - 5..].as_ptr(), identity);
        assert_eq!(&frame[frame.len() - 5..], b"reply");
        assert_tx_source(&frame, addresses().1);
    }
    #[test]
    fn tr_6_embassy_family_selection_is_independent_of_native() {
        let (stack, _, _, iface) = setup::<8>();
        let socket = socket(stack, iface);
        let transport = EmbassyXarxaTransport::new(&socket, iface, 7).unwrap();
        let mut transport = &transport;
        for (family, enabled) in [
            (false, cfg!(feature = "embassy-net-xarxa-ipv4")),
            (true, cfg!(feature = "embassy-net-xarxa-ipv6")),
        ] {
            let result = ready(transport.send(super::remote(family), None, None, b"reply"));
            if enabled {
                assert_eq!(result, Ok(SendOutcome::Accepted));
            } else {
                assert_eq!(result, Err(XarxaError::UnsupportedAddressFamily));
            }
            let mut packet = socket.try_alloc().map(reply);
            let identity = packet.as_ref().unwrap().as_ptr();
            let result =
                ready(transport.send_owned(super::remote(family), None, None, &mut packet));
            if enabled {
                assert_eq!(result, Ok(SendOutcome::Accepted));
            } else {
                assert_eq!(result, Err(XarxaError::UnsupportedAddressFamily));
                assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
                assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
            }
        }
    }

    #[test]
    fn tr_5_embassy_persistent_device_backpressure_returns_to_driver() {
        let (stack, _, link, iface) = setup::<8>();
        let socket = socket(stack, iface);
        let transport = EmbassyXarxaTransport::new(&socket, iface, 7).unwrap();
        let mut transport = &transport;
        let mut packet = socket.try_alloc().map(reply);
        let identity = packet.as_ref().unwrap().as_ptr();
        link.borrow_mut().blocked = true;
        let mut send = Box::pin(transport.send_owned(remote(), None, None, &mut packet));
        assert_eq!(
            poll(send.as_mut()),
            Poll::Ready(Ok(SendOutcome::RetryLater))
        );
        drop(send);
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        assert!(link.borrow().tx.is_empty());
        drop(packet);

        let mut send = Box::pin(transport.send(remote(), None, None, b"reply"));
        assert_eq!(
            poll(send.as_mut()),
            Poll::Ready(Ok(SendOutcome::RetryLater))
        );
        drop(send);
        let reclaimed: Vec<_> = core::iter::from_fn(|| socket.try_alloc()).collect();
        assert_eq!(reclaimed.len(), 8 - KEPT);
    }
    #[test]
    fn tr_5_embassy_permanent_error_restores_packet_and_no_buffer_returns() {
        let (stack, _, link, iface) = setup::<8>();
        let socket = socket(stack, iface);
        let transport = EmbassyXarxaTransport::new(&socket, iface, 7).unwrap();
        let mut transport = &transport;
        let mut packet = socket.try_alloc().map(reply);
        let identity = packet.as_ref().unwrap().as_ptr();
        let mut unavailable = remote();
        unavailable.set_port(0);
        assert_eq!(
            ready(transport.send_owned(unavailable, None, None, &mut packet)),
            Err(XarxaError::Unaddressable)
        );
        assert_eq!(packet.as_ref().unwrap().as_ptr(), identity);
        assert_eq!(packet.as_ref().unwrap().as_ref(), b"reply");
        drop(packet);
        let retained: Vec<_> = core::iter::from_fn(|| socket.try_alloc()).collect();
        let mut send = Box::pin(transport.send(remote(), None, None, b"reply"));
        assert_eq!(
            poll(send.as_mut()),
            Poll::Ready(Ok(SendOutcome::RetryLater))
        );
        drop(send);
        assert!(link.borrow().tx.is_empty());
        drop(retained);
        ready(transport.send(remote(), None, None, b"reply")).unwrap();
    }
    #[test]
    fn tr_7_embassy_one_buffer_cache_cannot_deadlock_copy_send() {
        let (stack, _, _, iface) = setup::<{ 1 + KEPT }>();
        let socket = socket(stack, iface);
        let transport = EmbassyXarxaTransport::new(&socket, iface, 7).unwrap();
        let mut transport = &transport;
        let retained = reply(socket.try_alloc().unwrap());
        let identity = retained.as_ptr();
        assert_eq!(
            ready(transport.send(remote(), None, None, &retained)),
            Ok(SendOutcome::RetryLater)
        );
        assert_eq!(retained.as_ptr(), identity);
        assert_eq!(retained.as_ref(), b"reply");
    }
}
