use chrono::{DateTime, FixedOffset};
use pcap_file::pcap;
use pnet::util::MacAddr;
use rand_distr::Uniform;
use rand_distr::weighted::WeightedIndex;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt::{Debug, Display};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;
use strum::{Display, EnumIter, EnumString, IntoEnumIterator};
use thingbuf::Recycle;

/// A general wrapper to pass a seed along with actual data
#[derive(Debug, Clone)]
pub struct SeededData<T: Clone> {
    pub seed: u64,
    pub data: T,
}

/// Stage 1 structure
#[derive(Debug, Clone)]
pub struct TimePoint {
    pub unix_time: Duration,
    pub date_time: DateTime<FixedOffset>,
}

// Stage 2 and 3 structures

/// A transport protocol
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, EnumString)]
#[serde(rename_all_fields = "UPPERCASE")]
#[strum(serialize_all = "UPPERCASE")]
#[strum(
    parse_err_fn = String::from,
    parse_err_ty = String
)]
pub enum L4Proto {
    #[serde(alias = "tcp")]
    Tcp,
    #[serde(alias = "udp")]
    Udp,
    #[serde(alias = "icmp")]
    Icmp,
}

/// Connection states, adapted from Zeek
/// <https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html#field-Conn::Info$conn_state>
#[allow(clippy::upper_case_acronyms)]
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, EnumString)]
#[strum(
    parse_err_fn = String::from,
    parse_err_ty = String
)]
pub enum TcpConnState {
    /// Normal establishment and termination
    SF,
    /// Originator sent a SYN followed by a FIN, we never saw a SYN ACK from the responder (hence the connection was “half” open)
    SH,
    /// Connection aborted (RST)
    RST,
    /// Connection attempt seen, no reply
    S0,
    /// Connection attempt rejected
    REJ,
    /// For non-TCP communication
    #[strum(serialize = "none")]
    NoState,
}

impl Display for L4Proto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            L4Proto::Tcp => write!(f, "TCP"),
            L4Proto::Udp => write!(f, "UDP"),
            L4Proto::Icmp => write!(f, "ICMP"),
        }
    }
}

impl L4Proto {
    pub fn iter() -> [L4Proto; 2] {
        // TODO: add the other protocols when they are implemented
        [L4Proto::Tcp, L4Proto::Udp] //, L4Proto::ICMP]
    }

    pub fn get_protocol_number(&self) -> u8 {
        match &self {
            L4Proto::Tcp => 6,
            L4Proto::Udp => 17,
            L4Proto::Icmp => 1,
        }
    }

    pub fn wrap(&self, d: FlowData, c: Option<TcpConnState>) -> Flow {
        match &self {
            L4Proto::Tcp => Flow::Tcp(d, c.unwrap_or(TcpConnState::SF)), // FIXME
            L4Proto::Udp => {
                // assert!(c.is_none());
                Flow::Udp(d)
            }
            L4Proto::Icmp => {
                // assert!(c.is_none());
                Flow::Icmp(d)
            }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, Hash, PartialEq, Display, EnumIter)]
#[allow(clippy::upper_case_acronyms)]
#[serde(rename_all = "lowercase")]
/// A list of application layer protocol
pub enum L7Proto {
    // Dedicated variants for well-known protocols
    HTTP,
    HTTPS,
    QUIC,
    SSH,
    DNS,
    DHCP,
    SMTP,
    Telnet,
    IMAPS,
    MQTT,
    KMS,
    MulticastDNS,
    FTP,
    FTPData,
    LDAP,
    NTP,
    Kerberos,
    DCERPC,
    SMB,
    // TODO complete
    /// Joker variant for everything else
    // &'static str costs a little leak (a few bytes) but make this enum
    // Copy, which is very convenient
    NonDefault(&'static str),
}

impl FromStr for L7Proto {
    type Err = String;

    // TODO: ssl ok pour plusieurs protocoles (idem pour http si on a des sous-usages)

    fn from_str(original_s: &str) -> Result<Self, String> {
        let binding = original_s.to_uppercase().replace(' ', "");
        let s = binding.as_str().trim();
        Ok(if s.contains("HTTPS") || s.contains("SSL") {
            L7Proto::HTTPS
        } else if s.contains("HTTP") {
            // must be after "https"
            L7Proto::HTTP
        } else if s.contains("QUIC") {
            L7Proto::QUIC
        } else if s.contains("SSH") {
            L7Proto::SSH
        } else if s.contains("MULTICASTDNS") {
            L7Proto::MulticastDNS
        } else if s.contains("DNS") {
            // must be after "multicast dns"
            L7Proto::DNS
        } else if s.contains("DHCP") {
            L7Proto::DHCP
        } else if s.contains("SMTP") {
            // including SMTPS
            L7Proto::SMTP
        } else if s.contains("TELNET") {
            L7Proto::Telnet
        } else if s.contains("IMAP") {
            // including IMAPS
            L7Proto::IMAPS
        } else if s.contains("MQTT") {
            L7Proto::MQTT
        } else if s.contains("KMS") {
            L7Proto::KMS
        } else if s.contains("FTP-DATA") {
            L7Proto::FTPData
        } else if s.contains("FTP") {
            // must be after "ftp"
            L7Proto::FTP
        } else if s.contains("LDAP") {
            L7Proto::LDAP
        } else if s.contains("NTP") {
            L7Proto::NTP
        } else if s.contains("DCE_RPC") || s.contains("DCERPC") {
            L7Proto::DCERPC
        } else if s.contains("KRB") || s.contains("KERBEROS") {
            L7Proto::Kerberos
        } else if s.contains("SMB") {
            L7Proto::SMB
        } else {
            log::info!("Non-default protocol: {original_s}");
            L7Proto::NonDefault(String::from(original_s).leak())
        })
    }
}

impl L7Proto {
    /// All protocol names as strings.
    pub fn all_names() -> Vec<String> {
        L7Proto::iter().map(|p| p.to_string()).collect()
    }

    /// Human-facing label for UI display (e.g. "mDNS", "HTTP").
    /// Unlike `Display` (lowercase for config use), this preserves capitalization.
    pub fn ui_label(&self) -> &'static str {
        match self {
            L7Proto::HTTP => "HTTP",
            L7Proto::HTTPS => "HTTPS",
            L7Proto::QUIC => "QUIC",
            L7Proto::SSH => "SSH",
            L7Proto::DNS => "DNS",
            L7Proto::DHCP => "DHCP",
            L7Proto::SMTP => "SMTP",
            L7Proto::Telnet => "Telnet",
            L7Proto::IMAPS => "IMAPS",
            L7Proto::MQTT => "MQTT",
            L7Proto::KMS => "KMS",
            L7Proto::MulticastDNS => "mDNS",
            L7Proto::FTP => "FTP",
            L7Proto::FTPData => "FTP (data)",
            L7Proto::LDAP => "LDAP",
            L7Proto::NTP => "NTP",
            L7Proto::Kerberos => "Kerberos",
            L7Proto::SMB => "SMB",
            L7Proto::DCERPC => "DCE/RPC",
            L7Proto::NonDefault(s) => s,
        }
    }

    /// Default source port. Some protocols impose it.
    pub fn get_default_src_port(&self) -> Port {
        Port::Random
    }

    /// Default destination port that is used if a configuration file does not override it
    pub fn get_default_dst_port(&self) -> Option<Port> {
        match self {
            L7Proto::HTTP => Some(Port::Fixed(80)),
            L7Proto::HTTPS | L7Proto::QUIC => Some(Port::Fixed(443)),
            L7Proto::SSH => Some(Port::Fixed(22)),
            L7Proto::DNS => Some(Port::Fixed(53)),
            L7Proto::DHCP => Some(Port::Fixed(67)),
            L7Proto::SMTP => Some(Port::Fixed(587)),
            L7Proto::Telnet => Some(Port::Fixed(23)),
            L7Proto::IMAPS => Some(Port::Fixed(993)),
            L7Proto::MQTT => Some(Port::Fixed(1883)),
            L7Proto::KMS => Some(Port::Fixed(1688)),
            L7Proto::MulticastDNS => Some(Port::Fixed(5353)),
            L7Proto::FTP => Some(Port::Fixed(21)),
            L7Proto::FTPData => Some(Port::Random),
            L7Proto::LDAP => Some(Port::Fixed(389)), // TODO(pf): this is non encrypted LDAP port
            L7Proto::NTP => Some(Port::Fixed(123)),
            L7Proto::Kerberos => Some(Port::Fixed(88)),
            L7Proto::SMB => Some(Port::Fixed(445)),
            L7Proto::DCERPC => Some(Port::Fixed(135)),
            L7Proto::NonDefault(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
/// A default port
pub enum Port {
    /// A fixed port
    Fixed(u16),
    /// A random port
    Random, // TODO: range ? weights ?
}

#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
/// A list of application layer protocol with their default port
pub struct L7ProtoWithPort {
    proto: L7Proto,
    port: Port,
}

impl FromStr for L7ProtoWithPort {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v: Vec<String> = s.split(':').map(ToString::to_string).collect();
        assert!(!v.is_empty() && v.len() <= 2);
        let port: Option<Port> = if v.len() == 2 {
            if v[1].to_lowercase() == "random" {
                // the usefulness of "http:random" is debattable
                Some(Port::Random)
            } else {
                Some(Port::Fixed(
                    v[1].parse::<u16>().expect("Cannot parse the port in {s}"),
                ))
            }
        } else {
            None
        };
        let proto: L7Proto =
            L7Proto::from_str(v[0].to_uppercase().replace(' ', "").as_str().trim()).unwrap();
        if port.is_none() && proto.get_default_dst_port().is_none() {
            Err(format!(
                "Non-default protocol {s} must include a port number"
            ))
        } else {
            let port = port.unwrap_or_else(|| proto.get_default_dst_port().unwrap());
            Ok(L7ProtoWithPort { proto, port })
        }
    }
}

impl L7ProtoWithPort {
    pub fn get_proto(&self) -> L7Proto {
        self.proto
    }

    pub fn get_port(&self) -> Port {
        self.port
    }
}

#[derive(
    Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default, EnumString, EnumIter, Hash,
)]
#[strum(ascii_case_insensitive)]
#[serde(rename_all = "lowercase")]
/// The OS of an host. By default, assume Linux
pub enum Os {
    #[default]
    Linux,
    Windows,
    Router,
}

impl Display for Os {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Os::Linux => write!(f, "Linux"),
            Os::Windows => write!(f, "Windows"),
            Os::Router => write!(f, "Router"),
        }
    }
}

impl Os {
    pub fn get_initial_ttl(&self) -> u8 {
        match self {
            Os::Linux => 64,
            Os::Windows => 128,
            Os::Router => 255,
        }
    }

    // Source: https://en.wikipedia.org/wiki/Ephemeral_port
    pub fn get_ephemeral_port_distr(&self) -> Uniform<u16> {
        match self {
            Os::Linux | Os::Router => Uniform::new(32768, 60999).unwrap(),
            Os::Windows => Uniform::new(49152, 65535).unwrap(),
        }
    }
}

#[derive(Debug, Clone, Copy, EnumString, EnumIter, PartialEq, Eq, Hash)]
#[strum(
    parse_err_fn = String::from,
    parse_err_ty = String
)]
pub enum SrcIpRole {
    User,
    Server,
    Internet,
}

#[derive(Debug, Clone, Copy, EnumString, EnumIter, PartialEq, Eq, Hash)]
#[strum(
    parse_err_fn = String::from,
    parse_err_ty = String
)]
pub enum DstIpRole {
    Server,
    Internet,
}

/// A wrapper for transport layer flow
#[derive(Debug, Clone, Copy)]
pub enum Flow {
    Tcp(FlowData, TcpConnState),
    Udp(FlowData),
    Icmp(FlowData),
}

impl Flow {
    pub fn get_data(&self) -> &FlowData {
        match &self {
            Flow::Tcp(data, _) | Flow::Udp(data) | Flow::Icmp(data) => data,
        }
    }

    pub fn get_data_mut(&mut self) -> &mut FlowData {
        match self {
            Flow::Tcp(data, _) | Flow::Udp(data) | Flow::Icmp(data) => data,
        }
    }

    pub fn get_flow_id(&self) -> FlowId {
        let d = self.get_data();
        FlowId {
            protocol: self.get_proto(),
            src_ip: d.src_ip,
            dst_ip: d.dst_ip,
            src_port: d.src_port,
            dst_port: d.dst_port,
        }
    }

    pub fn get_proto(&self) -> L4Proto {
        match &self {
            Flow::Tcp(_, _) => L4Proto::Tcp,
            Flow::Udp(_) => L4Proto::Udp,
            Flow::Icmp(_) => L4Proto::Icmp,
        }
    }
}

/// The data of a transport layer flow
#[derive(Debug, Clone, Copy)]
pub struct FlowData {
    // In online mode, the local IP will always be the source
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_os: Os,
    pub dst_os: Os,
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub src_ttl: u8,
    pub dst_ttl: u8,
    pub packets_count_cluster: usize,
    pub fwd_packets_count: usize,
    pub bwd_packets_count: usize,
    pub timestamp: Duration,
    pub l7_proto: L7Proto,
}

impl From<Flow> for FlowData {
    fn from(f: Flow) -> FlowData {
        match f {
            Flow::Tcp(data, _) | Flow::Udp(data) | Flow::Icmp(data) => data,
        }
    }
}

// Stage 3 structures

#[derive(Debug, Clone)]
/// Types of payload in the automata
pub enum PayloadType {
    /// No payload
    Empty,
    /// Payload is not random and will be replayed
    Binary(&'static Vec<Vec<u8>>, WeightedIndex<u64>),
}

pub(crate) trait EdgeType: Debug + Clone {
    fn get_payload_type(&self) -> &PayloadType;
    fn get_direction(&self) -> PacketDirection;
}

// Stage 3 and 4 structures

/// The direction of a packet
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PacketDirection {
    /// client to server
    Forward,
    /// server to client
    Backward,
}

impl PacketDirection {
    pub fn into_reverse(self) -> PacketDirection {
        match self {
            PacketDirection::Forward => PacketDirection::Backward,
            PacketDirection::Backward => PacketDirection::Forward,
        }
    }
}

/// The payload of a packet
#[derive(Debug, Clone)]
pub enum Payload {
    /// No payload
    Empty,
    /// A replayed payload
    Binary(&'static Vec<u8>),
    /// A payload that will be randomly generated
    Random(usize),
}

impl Payload {
    pub fn get_payload_size(&self) -> usize {
        match &self {
            Payload::Empty => 0,
            Payload::Binary(l) => l.len(),
            Payload::Random(len) => *len,
        }
    }
}

/// A trait for obtaining indicators from a packet
pub trait PacketInfo: Clone + Debug {
    #[allow(unused)]
    fn get_direction(&self) -> PacketDirection;
    fn get_ts(&self) -> Duration;
    fn set_ts(&mut self, ts: Duration);
}

#[derive(Debug, Clone)]
/// The packets intermediate representation (as output by stage 3)
pub struct PacketsIR<T: PacketInfo> {
    pub packets_info: Vec<T>,
    pub flow: Flow,
}

// Stage 4 structures
#[derive(Debug, Clone, Eq, PartialEq)]
/// A packet, with a timestamp and some data
pub struct Packet {
    pub timestamp: Duration,
    pub data: Vec<u8>,
}

impl From<pcap::PcapPacket<'_>> for Packet {
    fn from(p: pcap::PcapPacket<'_>) -> Packet {
        Packet {
            timestamp: p.timestamp,
            data: p.data.into_owned(),
        }
    }
}

impl Packet {
    pub fn get_mutable_ip_packet(&mut self) -> Option<pnet_packet::ipv4::MutableIpv4Packet<'_>> {
        let eth_offset = pnet_packet::ethernet::EthernetPacket::minimum_packet_size();
        let ip_packet = pnet_packet::ipv4::MutableIpv4Packet::new(&mut self.data[eth_offset..])?;
        Some(ip_packet)
    }
}

/// Used for packet ordering before pcap export
impl Ord for Packet {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.timestamp == other.timestamp {
            self.data.cmp(&other.data) // use data in case both timestamps are equal
        } else {
            self.timestamp.cmp(&other.timestamp)
        }
    }
}

impl PartialOrd for Packet {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
/// A set of packets from the same flow
pub struct Packets {
    pub packets: Vec<Packet>,
    pub directions: Vec<PacketDirection>,
    pub timestamps: Vec<Duration>,
    pub flow: Flow,
}

impl Packets {
    pub fn clear(&mut self) {
        self.packets.clear();
        self.directions.clear();
        self.timestamps.clear();
    }

    /// Drop the packets sent after "end" (timestamps are sorted)
    pub fn truncate_after(&mut self, end: Duration) {
        let n = self.timestamps.partition_point(|t| *t <= end);
        if n == self.timestamps.len() {
            return;
        }
        self.packets.truncate(n);
        self.directions.truncate(n);
        self.timestamps.truncate(n);
        let fwd = self
            .directions
            .iter()
            .filter(|d| **d == PacketDirection::Forward)
            .count();
        let data = self.flow.get_data_mut();
        data.fwd_packets_count = fwd;
        data.bwd_packets_count = n - fwd;
    }

    pub fn reverse(&mut self) {
        for d in &mut self.directions {
            *d = d.into_reverse();
        }
        let data = self.flow.get_data_mut();
        (data.src_ip, data.dst_ip) = (data.dst_ip, data.src_ip);
        (data.src_port, data.dst_port) = (data.dst_port, data.src_port);
        (data.src_ttl, data.dst_ttl) = (data.dst_ttl, data.src_ttl);
        (data.fwd_packets_count, data.bwd_packets_count) =
            (data.bwd_packets_count, data.fwd_packets_count);
    }
}

impl Default for Packets {
    fn default() -> Self {
        Packets {
            packets: Vec::with_capacity(150),
            directions: Vec::with_capacity(150),
            timestamps: Vec::with_capacity(150),
            flow: Flow::Udp(FlowData {
                src_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: Ipv4Addr::UNSPECIFIED,
                src_os: Os::Linux,
                dst_os: Os::Linux,
                src_mac: MacAddr::zero(),
                dst_mac: MacAddr::zero(),
                src_port: 0,
                dst_port: 0,
                src_ttl: 0,
                dst_ttl: 0,
                packets_count_cluster: 0,
                fwd_packets_count: 0,
                bwd_packets_count: 0,
                timestamp: Duration::new(0, 0),
                l7_proto: L7Proto::HTTP,
            }),
        }
    }
}

/// The recycler used by thingbuf
pub struct PacketsRecycler {}

impl Recycle<Packets> for PacketsRecycler {
    // Required methods
    fn new_element(&self) -> Packets {
        Packets::default()
    }
    fn recycle(&self, element: &mut Packets) {
        element.clear();
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
/// A 5-uplet typically used to identify a flow
pub struct FlowId {
    pub protocol: L4Proto,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
}

impl FlowId {
    /// Check whether a given flow is compatible with the current `FlowId`.
    /// Compatibility is based on matching source IP, destination IP, source port, and destination port.
    pub fn is_compatible(&self, f: &Flow) -> bool {
        let d = f.get_data();
        self.src_ip == d.src_ip
            && self.dst_ip == d.dst_ip
            && self.src_port == d.src_port
            && self.dst_port == d.dst_port
            && self.protocol == f.get_proto()
    }

    pub fn normalize(&mut self) {
        if self.src_ip > self.dst_ip
            || (self.src_ip == self.dst_ip && self.src_port > self.dst_port)
        {
            std::mem::swap(&mut self.src_ip, &mut self.dst_ip);
            std::mem::swap(&mut self.src_port, &mut self.dst_port);
        }
    }
}
