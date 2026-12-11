//! Platform-isolated LAN interface policy using the Factory + Adapter pattern.
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use if_addrs::{IfAddr, Interface};
use mdns_sd::{IfKind, IfPredicate, ScopedIp, ServiceDaemon};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceSnapshot {
    pub(crate) name: String,
    pub(crate) addr: IfAddr,
    pub(crate) oper_up: bool,
    pub(crate) is_p2p: bool,
}

impl From<&Interface> for InterfaceSnapshot {
    fn from(iface: &Interface) -> Self {
        Self {
            name: iface.name.clone(),
            addr: iface.addr.clone(),
            oper_up: iface.is_oper_up(),
            is_p2p: iface.is_p2p(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LanPlatform {
    Android,
    MacOs,
    DefaultDesktop,
}

impl LanPlatform {
    pub(crate) fn current() -> Self {
        if cfg!(target_os = "android") {
            Self::Android
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::DefaultDesktop
        }
    }
}

pub(crate) trait LanInterfacePolicy: Send + Sync {
    fn allow_advertisement(&self, iface: &InterfaceSnapshot) -> bool;
    fn allow_same_link_local(&self, iface: &InterfaceSnapshot) -> bool;
    fn disable_mdns_interface(&self, iface: &InterfaceSnapshot) -> bool;
}

pub(crate) struct PlatformInterfacePolicyFactory;

impl PlatformInterfacePolicyFactory {
    pub(crate) fn for_platform(platform: LanPlatform) -> Box<dyn LanInterfacePolicy> {
        match platform {
            LanPlatform::Android => Box::new(AndroidInterfacePolicy),
            LanPlatform::MacOs => Box::new(MacOsInterfacePolicy),
            LanPlatform::DefaultDesktop => Box::new(DefaultDesktopInterfacePolicy),
        }
    }
}

pub(crate) fn platform_interface_policy() -> Box<dyn LanInterfacePolicy> {
    PlatformInterfacePolicyFactory::for_platform(LanPlatform::current())
}

pub(crate) fn usable_interface_address(address: IpAddr) -> bool {
    !address.is_unspecified() && !address.is_multicast()
}

fn is_host_only_prefix(addr: &IfAddr) -> bool {
    match addr {
        IfAddr::V4(v4) => !v4.ip.is_loopback() && v4.netmask == Ipv4Addr::BROADCAST,
        IfAddr::V6(v6) => !v6.ip.is_loopback() && u128::from(v6.netmask) == u128::MAX,
    }
}

fn is_tun_stub_collision(local: &IfAddr, remote: IpAddr) -> bool {
    match (local, remote) {
        (IfAddr::V4(v4), IpAddr::V4(ip)) => {
            !v4.ip.is_loopback()
                && u32::from(v4.netmask) >= u32::from(Ipv4Addr::new(255, 255, 255, 252))
                && v4.ip == ip
        }
        (IfAddr::V6(v6), IpAddr::V6(ip)) => {
            !v6.ip.is_loopback() && u128::from(v6.netmask) >= (!0u128 << 2) && v6.ip == ip
        }
        _ => false,
    }
}

fn passes_base_lan_attributes(iface: &InterfaceSnapshot) -> bool {
    iface.oper_up
        && !iface.is_p2p
        && usable_interface_address(iface.addr.ip())
        && !is_host_only_prefix(&iface.addr)
}

fn has_prefix(name: &str, prefixes: &[&str]) -> bool {
    let lower = name.to_ascii_lowercase();
    prefixes.iter().any(|prefix| lower.starts_with(prefix))
}

#[derive(Default)]
pub(crate) struct AndroidInterfacePolicy;

impl AndroidInterfacePolicy {
    const EXCLUDED_PREFIXES: &'static [&'static str] = &[
        "tun",
        "ppp",
        "rmnet",
        "r_rmnet",
        "ccmni",
        "pdp_ip",
        "dummy",
    ];
}

impl LanInterfacePolicy for AndroidInterfacePolicy {
    fn allow_advertisement(&self, iface: &InterfaceSnapshot) -> bool {
        passes_base_lan_attributes(iface) && !has_prefix(&iface.name, Self::EXCLUDED_PREFIXES)
    }

    fn allow_same_link_local(&self, iface: &InterfaceSnapshot) -> bool {
        self.allow_advertisement(iface)
    }

    fn disable_mdns_interface(&self, iface: &InterfaceSnapshot) -> bool {
        !iface.addr.ip().is_loopback()
            && (iface.is_p2p
                || !iface.oper_up
                || is_host_only_prefix(&iface.addr)
                || has_prefix(&iface.name, Self::EXCLUDED_PREFIXES))
    }
}

#[derive(Default)]
pub(crate) struct MacOsInterfacePolicy;

impl MacOsInterfacePolicy {
    const EXCLUDED_PREFIXES: &'static [&'static str] = &[
        "awdl",
        "llw",
        "utun",
        "tun",
        "ppp",
        "gif",
        "stf",
        "anpi",
        "ap",
        "nan",
        "vmenet",
    ];
}

impl LanInterfacePolicy for MacOsInterfacePolicy {
    fn allow_advertisement(&self, iface: &InterfaceSnapshot) -> bool {
        passes_base_lan_attributes(iface) && !has_prefix(&iface.name, Self::EXCLUDED_PREFIXES)
    }

    fn allow_same_link_local(&self, iface: &InterfaceSnapshot) -> bool {
        self.allow_advertisement(iface)
    }

    fn disable_mdns_interface(&self, iface: &InterfaceSnapshot) -> bool {
        !iface.addr.ip().is_loopback()
            && (iface.is_p2p
                || !iface.oper_up
                || is_host_only_prefix(&iface.addr)
                || has_prefix(&iface.name, Self::EXCLUDED_PREFIXES))
    }
}

#[derive(Default)]
pub(crate) struct DefaultDesktopInterfacePolicy;

impl DefaultDesktopInterfacePolicy {
    const EXCLUDED_PREFIXES: &'static [&'static str] = &["tun", "ppp"];
}

impl LanInterfacePolicy for DefaultDesktopInterfacePolicy {
    fn allow_advertisement(&self, iface: &InterfaceSnapshot) -> bool {
        passes_base_lan_attributes(iface) && !has_prefix(&iface.name, Self::EXCLUDED_PREFIXES)
    }

    fn allow_same_link_local(&self, iface: &InterfaceSnapshot) -> bool {
        self.allow_advertisement(iface)
    }

    fn disable_mdns_interface(&self, iface: &InterfaceSnapshot) -> bool {
        !iface.addr.ip().is_loopback()
            && (iface.is_p2p
                || !iface.oper_up
                || is_host_only_prefix(&iface.addr)
                || has_prefix(&iface.name, Self::EXCLUDED_PREFIXES))
    }
}

pub(crate) fn current_interface_snapshots() -> Vec<InterfaceSnapshot> {
    if_addrs::get_if_addrs()
        .map(|list| list.iter().map(InterfaceSnapshot::from).collect())
        .unwrap_or_default()
}

pub(crate) fn same_link_with(
    remote: IpAddr,
    interfaces: &[InterfaceSnapshot],
    policy: &dyn LanInterfacePolicy,
) -> bool {
    let remote = match remote {
        IpAddr::V6(address) if address.to_ipv4_mapped().is_some() => {
            IpAddr::V4(address.to_ipv4_mapped().unwrap())
        }
        address => address,
    };
    if remote.is_loopback() {
        return true;
    }
    if !usable_interface_address(remote) {
        return false;
    }
    // Never accept a peer claiming a point-to-point or stub tunnel self-address.
    if interfaces
        .iter()
        .any(|iface| (iface.is_p2p || is_tun_stub_collision(&iface.addr, remote)) && iface.addr.ip() == remote)
    {
        return false;
    }
    interfaces.iter().any(|iface| {
        if !policy.allow_same_link_local(iface) {
            return false;
        }
        match (&iface.addr, remote) {
            (IfAddr::V4(local), IpAddr::V4(remote_v4)) => {
                u32::from(local.ip) & u32::from(local.netmask)
                    == u32::from(remote_v4) & u32::from(local.netmask)
            }
            (IfAddr::V6(local), IpAddr::V6(remote_v6)) => {
                u128::from(local.ip) & u128::from(local.netmask)
                    == u128::from(remote_v6) & u128::from(local.netmask)
            }
            _ => false,
        }
    })
}

pub(crate) fn same_link_for_platform(remote: IpAddr) -> bool {
    let policy = platform_interface_policy();
    let snapshots = current_interface_snapshots();
    same_link_with(remote, &snapshots, policy.as_ref())
}

pub(crate) fn configure_mdns_daemon_with(
    daemon: &ServiceDaemon,
    interfaces: &[InterfaceSnapshot],
    policy: &dyn LanInterfacePolicy,
) {
    let any_remaining = interfaces
        .iter()
        .any(|iface| iface.oper_up && !policy.disable_mdns_interface(iface));
    if !any_remaining {
        return;
    }
    let mut disabled = Vec::new();
    for iface in interfaces {
        if policy.disable_mdns_interface(iface) && !disabled.contains(&iface.name) {
            disabled.push(iface.name.clone());
        }
    }
    for name in disabled {
        let _ = daemon.disable_interface(IfKind::Name(name));
    }
}

pub(crate) fn configure_mdns_daemon(daemon: &ServiceDaemon) {
    let policy = platform_interface_policy();
    let snapshots = current_interface_snapshots();
    configure_mdns_daemon_with(daemon, &snapshots, policy.as_ref());
}

fn address_priority(address: &SocketAddr) -> u8 {
    match address.ip() {
        IpAddr::V4(v4) if v4.is_private() => 0,
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => 1,
        IpAddr::V4(v4) if !v4.is_loopback() => 2,
        IpAddr::V6(v6) if !v6.is_loopback() => 3,
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 5,
    }
}

pub(crate) fn sort_endpoint_addresses(addresses: &mut [SocketAddr]) {
    addresses.sort_by_key(address_priority);
}

pub(crate) fn advertising_predicate(ipv4_only: bool) -> IfKind {
    let policy: Arc<dyn LanInterfacePolicy> = Arc::from(platform_interface_policy());
    IfKind::Predicate(IfPredicate::new(move |interface| {
        let snapshot = InterfaceSnapshot::from(interface);
        policy.allow_advertisement(&snapshot) && (!ipv4_only || snapshot.addr.ip().is_ipv4())
    }))
}

pub(crate) fn daemon_for_lan() -> Result<ServiceDaemon, ()> {
    let daemon = ServiceDaemon::new().map_err(|_| ())?;
    configure_mdns_daemon(&daemon);
    Ok(daemon)
}

pub(crate) fn select_endpoint_addresses_with(
    scoped_ips: &HashSet<ScopedIp>,
    port: u16,
    max: usize,
    interfaces: &[InterfaceSnapshot],
    policy: &dyn LanInterfacePolicy,
) -> Vec<SocketAddr> {
    if port == 0 || max == 0 {
        return Vec::new();
    }
    let mut addresses = scoped_ips
        .iter()
        .filter(|ip| same_link_with(ip.to_ip_addr(), interfaces, policy))
        .filter_map(|ip| match ip {
            ScopedIp::V4(v4) => Some(SocketAddr::new(IpAddr::V4(*v4.addr()), port)),
            ScopedIp::V6(v6) => Some(SocketAddr::V6(SocketAddrV6::new(
                *v6.addr(),
                port,
                0,
                v6.scope_id().index,
            ))),
            _ => None,
        })
        .collect::<Vec<_>>();
    // Only keep loopback when it is the sole reachable path, as in local host tests.
    if addresses.iter().any(|address| !address.ip().is_loopback()) {
        addresses.retain(|address| !address.ip().is_loopback());
    }
    sort_endpoint_addresses(&mut addresses);
    addresses.truncate(max);
    addresses
}

pub(crate) fn select_endpoint_addresses(
    scoped_ips: &HashSet<ScopedIp>,
    port: u16,
    max: usize,
) -> Vec<SocketAddr> {
    let policy = platform_interface_policy();
    let snapshots = current_interface_snapshots();
    select_endpoint_addresses_with(scoped_ips, port, max, &snapshots, policy.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use if_addrs::{Ifv4Addr, Ifv6Addr};
    use std::net::Ipv6Addr;

    fn v4_iface(name: &str, ip: [u8; 4], netmask: [u8; 4], is_p2p: bool) -> InterfaceSnapshot {
        InterfaceSnapshot {
            name: name.into(),
            addr: IfAddr::V4(Ifv4Addr {
                ip: Ipv4Addr::from(ip),
                netmask: Ipv4Addr::from(netmask),
                prefixlen: 24,
                broadcast: None,
            }),
            oper_up: true,
            is_p2p,
        }
    }

    fn v6_iface(
        name: &str,
        ip: Ipv6Addr,
        netmask: Ipv6Addr,
        is_p2p: bool,
    ) -> InterfaceSnapshot {
        InterfaceSnapshot {
            name: name.into(),
            addr: IfAddr::V6(Ifv6Addr {
                ip,
                netmask,
                prefixlen: 64,
                broadcast: None,
            }),
            oper_up: true,
            is_p2p,
        }
    }

    #[test]
    fn android_adapter_filters_vpn_tun_and_cellular_while_keeping_wlan() {
        let policy = PlatformInterfacePolicyFactory::for_platform(LanPlatform::Android);
        let wlan = v4_iface("wlan0", [192, 168, 31, 8], [255, 255, 255, 0], false);
        let tun_v4 = v4_iface("tun0", [172, 19, 0, 1], [255, 255, 255, 252], true);
        let tun_v6 = v6_iface(
            "tun0",
            "fdfe:dcba:9876::1".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc".parse().unwrap(),
            true,
        );
        let cellular = v4_iface("rmnet_data3", [10, 167, 72, 186], [255, 255, 255, 255], false);
        let lo = v4_iface("lo", [127, 0, 0, 1], [255, 0, 0, 0], false);
        let interfaces = vec![wlan.clone(), tun_v4.clone(), tun_v6.clone(), cellular.clone(), lo.clone()];

        assert!(policy.allow_advertisement(&wlan));
        assert!(!policy.allow_advertisement(&tun_v4));
        assert!(!policy.allow_advertisement(&tun_v6));
        assert!(!policy.allow_advertisement(&cellular));
        assert!(policy.disable_mdns_interface(&tun_v4));
        assert!(policy.disable_mdns_interface(&cellular));
        assert!(!policy.disable_mdns_interface(&wlan));
        assert!(!policy.disable_mdns_interface(&lo));

        assert!(same_link_with(
            IpAddr::V4(Ipv4Addr::new(192, 168, 31, 23)),
            &interfaces,
            policy.as_ref()
        ));
        // Must reject 172.19.0.1 collision even when both ends run local TUN on 172.19.0.1/30.
        assert!(!same_link_with(
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            &interfaces,
            policy.as_ref()
        ));
        assert!(!same_link_with(
            "fdfe:dcba:9876::1".parse().unwrap(),
            &interfaces,
            policy.as_ref()
        ));
        assert!(!same_link_with(
            IpAddr::V4(Ipv4Addr::new(10, 167, 72, 186)),
            &interfaces,
            policy.as_ref()
        ));
        assert!(same_link_with(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &interfaces,
            policy.as_ref()
        ));
    }

    #[test]
    fn macos_adapter_filters_utun_awdl_vmenet_and_retains_lan_over_many_bridges() {
        let mac_policy = PlatformInterfacePolicyFactory::for_platform(LanPlatform::MacOs);
        let en0 = v4_iface("en0", [192, 168, 31, 23], [255, 255, 255, 0], false);
        let utun4 = v4_iface("utun4", [172, 19, 0, 1], [255, 255, 255, 252], true);
        let awdl0 = v6_iface(
            "awdl0",
            "fe80::bc03:6dff:fe89:fb99".parse().unwrap(),
            "ffff:ffff:ffff:ffff::".parse().unwrap(),
            false,
        );
        assert!(mac_policy.allow_advertisement(&en0));
        assert!(!mac_policy.allow_advertisement(&utun4));
        assert!(!mac_policy.allow_advertisement(&awdl0));
        assert!(mac_policy.disable_mdns_interface(&utun4));
        assert!(mac_policy.disable_mdns_interface(&awdl0));

        // Regression test for unordered multi-bridge truncation (e.g. assist.rs prior bug):
        // Android receiving 15+ addresses from Mac (7 VM bridges + link-locals + en0) must
        // filter same_link BEFORE truncating so 192.168.31.23 is never dropped.
        let android_policy = PlatformInterfacePolicyFactory::for_platform(LanPlatform::Android);
        let android_ifaces = vec![
            v4_iface("wlan0", [192, 168, 31, 8], [255, 255, 255, 0], false),
            v4_iface("tun0", [172, 19, 0, 1], [255, 255, 255, 252], true),
        ];
        let mut scoped = HashSet::new();
        for idx in 100..112 {
            scoped.insert(ScopedIp::from(IpAddr::V4(Ipv4Addr::new(192, 168, idx, 1))));
        }
        scoped.insert(ScopedIp::from(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1))));
        scoped.insert(ScopedIp::from(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4))));
        scoped.insert(ScopedIp::from(IpAddr::V4(Ipv4Addr::new(192, 168, 31, 23))));

        let selected = select_endpoint_addresses_with(
            &scoped,
            51234,
            8,
            &android_ifaces,
            android_policy.as_ref(),
        );
        assert_eq!(
            selected,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 31, 23)), 51234)]
        );
    }

    #[test]
    fn desktop_adapter_allows_l2_multicast_tap_and_loopback_tests() {
        let policy = PlatformInterfacePolicyFactory::for_platform(LanPlatform::DefaultDesktop);
        let tap = v4_iface("zt0", [192, 168, 192, 10], [255, 255, 255, 0], false);
        let wg_p2p = v4_iface("wg0", [10, 66, 66, 2], [255, 255, 255, 252], true);
        let ifaces = vec![tap.clone(), wg_p2p.clone()];
        assert!(policy.allow_advertisement(&tap));
        assert!(!policy.allow_advertisement(&wg_p2p));
        assert!(same_link_with(
            IpAddr::V4(Ipv4Addr::new(192, 168, 192, 42)),
            &ifaces,
            policy.as_ref()
        ));
        assert!(!same_link_with(
            IpAddr::V4(Ipv4Addr::new(10, 66, 66, 2)),
            &ifaces,
            policy.as_ref()
        ));
    }
}
