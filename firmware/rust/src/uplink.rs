//! Select a management path independently of the network stack's default route.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Uplink {
    Ethernet = 0,
    Cellular = 1,
}

impl Uplink {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ethernet => "ethernet",
            Self::Cellular => "lte",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ipv4Path {
    pub(crate) address: u32,
    pub(crate) mask: u32,
    pub(crate) gateway: u32,
    pub(crate) generation: u32,
}

extern "C" {
    fn board_uplink_path(uplink: Uplink, out: &mut Ipv4Path) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    pub(crate) uplink: Uplink,
    ipv4: Ipv4Path,
}

impl Path {
    pub(crate) fn read(uplink: Uplink) -> Option<Self> {
        let mut ipv4 = Ipv4Path::default();
        unsafe { board_uplink_path(uplink, &mut ipv4) }.then_some(Self { uplink, ipv4 })
    }

    pub(crate) fn is_current(self) -> bool {
        Self::read(self.uplink) == Some(self)
    }

    #[cfg(test)]
    pub(crate) fn test_ethernet(generation: u32) -> Self {
        Self {
            uplink: Uplink::Ethernet,
            ipv4: Ipv4Path {
                generation,
                ..Ipv4Path::default()
            },
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Paths {
    pub(crate) ethernet: Option<Path>,
    pub(crate) cellular: Option<Path>,
}

impl Paths {
    pub(crate) fn read() -> Self {
        Self {
            ethernet: Path::read(Uplink::Ethernet),
            cellular: Path::read(Uplink::Cellular),
        }
    }

    pub(crate) fn preferred(self, failed_ethernet: Option<Path>) -> Option<Path> {
        if self.ethernet.is_some() && self.ethernet != failed_ethernet {
            self.ethernet
        } else {
            self.cellular.or(self.ethernet)
        }
    }
}
