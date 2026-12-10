//! Socket buffers for tests: only a xarxa stack hands out [`Buf`]s.
use std::cell::RefCell;
use xarxa::{Buf, Stack, StaticPool, udp::UdpHandle};

/// Headroom to add to a pool's buffers for a socket's headers.
pub const HEADROOM: usize = 64;

pub struct Network {
    stack: RefCell<Stack<'static>>,
    socket: UdpHandle,
}

impl Network {
    /// A stack over `N` buffers of `B` bytes, of which it keeps one free.
    pub fn new<const B: usize, const N: usize>() -> &'static Self {
        let pool = Box::leak(Box::new(StaticPool::<B, N>::new()));
        let mut stack = Stack::new(pool, 0);
        let socket = stack.add_udp_socket().unwrap();
        Box::leak(Box::new(Self {
            stack: RefCell::new(stack),
            socket,
        }))
    }

    pub fn alloc(&self) -> Option<Buf> {
        self.stack.borrow_mut().udp_socket(self.socket).alloc_buf()
    }
}
