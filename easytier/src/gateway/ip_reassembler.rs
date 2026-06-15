use dashmap::DashMap;
use pnet::packet::ip::IpNextHeaderProtocol;
use pnet::packet::ipv4::{self, Ipv4Flags, Ipv4Packet, MutableIpv4Packet};
use pnet::packet::Packet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::common::error::Error;

#[derive(Debug, Clone)]
pub(crate) struct IpFragment {
    id: u16,
    offset: u16,
    data: Vec<u8>,
}

impl<'a> From<&Ipv4Packet<'a>> for IpFragment {
    fn from(packet: &Ipv4Packet<'a>) -> Self {
        let id = packet.get_identification();
        let offset = packet.get_fragment_offset() * 8;
        let data = packet.payload().to_vec();
        IpFragment { id, offset, data }
    }
}

#[derive(Debug, Clone)]
struct IpPacket {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    total_length: Option<u16>,
    fragments: Vec<IpFragment>,
}

impl IpPacket {
    fn new(source: Ipv4Addr, destination: Ipv4Addr) -> Self {
        IpPacket {
            source,
            destination,
            total_length: None,
            fragments: Vec::new(),
        }
    }

    fn add_fragment(&mut self, fragment: IpFragment) {
        // make sure the fragment doesn't overlap with existing fragments
        for f in &self.fragments {
            if f.offset <= fragment.offset && fragment.offset < f.offset + f.data.len() as u16 {
                tracing::trace!("fragment overlap 1, f.offset = {}, fragment.offset = {}, f.data.len() = {}, fragment.data.len() = {}", f.offset, fragment.offset, f.data.len(), fragment.data.len());
                return;
            }
            if fragment.offset <= f.offset
                && f.offset < fragment.offset + fragment.data.len() as u16
            {
                tracing::trace!("fragment overlap 2, f.offset = {}, fragment.offset = {}, f.data.len() = {}, fragment.data.len() = {}", f.offset, fragment.offset, f.data.len(), fragment.data.len());
                return;
            }
        }
        self.fragments.push(fragment);
    }

    fn is_complete(&self) -> bool {
        if self.total_length.is_none() {
            return false;
        }
        let mut total_length = 0;
        for fragment in &self.fragments {
            total_length += fragment.data.len() as u16;
        }
        tracing::trace!(?total_length, ?self.total_length, "ip resembler checking is_complete");
        Some(total_length) == self.total_length
    }

    fn set_total_length(&mut self, total_length: u16) {
        self.total_length = Some(total_length);
    }

    fn assemble(&mut self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }

        // sort fragments by offset
        self.fragments.sort_by_key(|f| f.offset);

        let mut packet = vec![0u8; self.total_length.unwrap() as usize];
        for fragment in &self.fragments {
            let start = fragment.offset as usize;
            let end = start + fragment.data.len();
            packet[start..end].copy_from_slice(&fragment.data);
        }

        Some(packet)
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct IpResemblerKey {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    id: u16,
}

#[derive(Debug)]
struct IpResemblerValue {
    packet: IpPacket,
    timestamp: Instant,
}

#[derive(Debug)]
pub(crate) struct IpReassembler {
    packets: DashMap<IpResemblerKey, IpResemblerValue>,
    timeout: Duration,
}

impl IpReassembler {
    pub fn new(timeout: Duration) -> Self {
        IpReassembler {
            packets: DashMap::new(),
            timeout,
        }
    }

    pub fn is_packet_fragmented(packet: &Ipv4Packet) -> bool {
        packet.get_fragment_offset() != 0 || packet.get_flags() & Ipv4Flags::MoreFragments != 0
    }

    pub fn is_last_fragment(packet: &Ipv4Packet) -> bool {
        packet.get_flags() & Ipv4Flags::MoreFragments == 0
    }

    pub fn add_fragment(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        packet: &Ipv4Packet,
    ) -> Option<Vec<u8>> {
        let id = packet.get_identification();
        let total_length = packet.get_total_length() - packet.get_header_length() as u16 * 4;
        if total_length != packet.payload().len() as u16 {
            tracing::trace!(
                ?packet,
                ?total_length,
                payload_len = ?packet.payload().len(),
                "unexpected total length",
            );
            return None;
        }

        let fragment: IpFragment = packet.into();
        let key = IpResemblerKey {
            source,
            destination,
            id,
        };

        tracing::trace!(
            ?key,
            "add fragment, offset = {}, total_length = {}",
            fragment.offset,
            total_length
        );

        let mut entry = self.packets.entry(key.clone()).or_insert_with(|| {
            let packet = IpPacket::new(source, destination);
            let timestamp = Instant::now();
            IpResemblerValue { packet, timestamp }
        });
        let value_mut = entry.value_mut();

        if Self::is_last_fragment(packet) {
            value_mut
                .packet
                .set_total_length(total_length + fragment.offset);
        }

        value_mut.packet.add_fragment(fragment);
        if let Some(data) = value_mut.packet.assemble() {
            drop(entry);
            self.packets.remove(&key);
            Some(data)
        } else {
            value_mut.timestamp = Instant::now();
            None
        }
    }

    pub fn remove_expired_packets(&self) {
        let timeout = self.timeout;
        self.packets.retain(|_, v| v.timestamp.elapsed() <= timeout);
        self.packets.shrink_to_fit();
    }
}

pub struct ComposeIpv4PacketArgs<'a> {
    pub buf: &'a mut [u8],
    pub src_v4: &'a Ipv4Addr,
    pub dst_v4: &'a Ipv4Addr,
    pub next_protocol: IpNextHeaderProtocol,
    pub payload_len: usize,
    pub payload_mtu: usize,
    pub ip_id: u16,
}

// ip payload should be in buf[20..]
pub fn compose_ipv4_packet<F>(args: ComposeIpv4PacketArgs, cb: F) -> Result<(), Error>
where
    F: Fn(&[u8]) -> Result<(), Error>,
{
    let total_pieces = args.payload_len.div_ceil(args.payload_mtu);
    let mut buf_offset = 0;
    let mut fragment_offset = 0;
    let mut cur_piece = 0;
    while fragment_offset < args.payload_len {
        let next_fragment_offset =
            std::cmp::min(fragment_offset + args.payload_mtu, args.payload_len);
        let fragment_len = next_fragment_offset - fragment_offset;
        let mut ipv4_packet =
            MutableIpv4Packet::new(&mut args.buf[buf_offset..buf_offset + fragment_len + 20])
                .unwrap();
        ipv4_packet.set_version(4);
        ipv4_packet.set_header_length(5);
        ipv4_packet.set_total_length((fragment_len + 20) as u16);
        ipv4_packet.set_identification(args.ip_id);
        if total_pieces > 1 {
            if cur_piece != total_pieces - 1 {
                ipv4_packet.set_flags(Ipv4Flags::MoreFragments);
            } else {
                ipv4_packet.set_flags(0);
            }
            assert_eq!(0, fragment_offset % 8);
            ipv4_packet.set_fragment_offset(fragment_offset as u16 / 8);
        } else {
            ipv4_packet.set_flags(Ipv4Flags::DontFragment);
            ipv4_packet.set_fragment_offset(0);
        }
        ipv4_packet.set_ecn(0);
        ipv4_packet.set_dscp(0);
        ipv4_packet.set_ttl(32);
        ipv4_packet.set_source(*args.src_v4);
        ipv4_packet.set_destination(*args.dst_v4);
        ipv4_packet.set_next_level_protocol(args.next_protocol);
        ipv4_packet.set_checksum(ipv4::checksum(&ipv4_packet.to_immutable()));

        tracing::trace!(?ipv4_packet, "udp nat packet response send");

        cb(ipv4_packet.packet())?;

        buf_offset += next_fragment_offset - fragment_offset;
        fragment_offset = next_fragment_offset;
        cur_piece += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resembler() {
        let raw_packets = [
            // last packet
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x46, 0x20, 0x01, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x04, 0x05, 0x06, 0x07, 0x04, 0x05, 0x06, 0x07,
            ],
            // 1st packet
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x46, 0x00, 0x02, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x08, 0x09, 0x0a, 0x0b, 0x04, 0x05, 0x06, 0x07,
            ],
            // 2nd packet
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x46, 0x20, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            ],
            // expired packet
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x47, 0x20, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            ],
        ];

        let source = "192.168.0.1".parse().unwrap();
        let destination = "192.168.0.2".parse().unwrap();
        let resembler = IpReassembler::new(Duration::from_secs(1));

        for (idx, raw_packet) in raw_packets.iter().enumerate() {
            if let Some(packet) = Ipv4Packet::new(raw_packet) {
                let ret = resembler.add_fragment(source, destination, &packet);
                if idx != 2 {
                    assert!(ret.is_none());
                } else {
                    assert!(ret.is_some());
                }
                println!(
                    "packet: {:?}, ret: {:?}, palyload_len: {}",
                    packet,
                    ret,
                    packet.payload().len()
                );
            }
        }

        resembler.remove_expired_packets();
        assert_eq!(1, resembler.packets.len());

        std::thread::sleep(Duration::from_secs(2));
        resembler.remove_expired_packets();
        assert_eq!(0, resembler.packets.len());
    }

    fn build_ipv4_fragment(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        offset_bytes: u16,
        payload: &[u8],
        more_fragments: bool,
    ) -> Vec<u8> {
        let total_len = 20 + payload.len() as u16;
        let mut buf = vec![0u8; total_len as usize];
        let mut pkt = MutableIpv4Packet::new(&mut buf).unwrap();
        pkt.set_version(4);
        pkt.set_header_length(5);
        pkt.set_total_length(total_len);
        pkt.set_identification(id);
        assert_eq!(offset_bytes % 8, 0);
        pkt.set_fragment_offset(offset_bytes / 8);
        if more_fragments {
            pkt.set_flags(Ipv4Flags::MoreFragments);
        } else {
            pkt.set_flags(0);
        }
        pkt.set_ttl(64);
        pkt.set_next_level_protocol(pnet::packet::ip::IpNextHeaderProtocols::Tcp);
        pkt.set_source(src);
        pkt.set_destination(dst);
        pkt.set_payload(payload);
        pkt.set_checksum(ipv4::checksum(&pkt.to_immutable()));
        buf
    }

    #[test]
    fn test_reassemble_two_fragments_in_order() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let reassembler = IpReassembler::new(Duration::from_secs(5));

        let frag1 = build_ipv4_fragment(src, dst, 1, 0, &[0xAA; 8], true);
        let frag2 = build_ipv4_fragment(src, dst, 1, 8, &[0xBB; 8], false);

        let pkt1 = Ipv4Packet::new(&frag1).unwrap();
        assert!(IpReassembler::is_packet_fragmented(&pkt1));
        let result1 = reassembler.add_fragment(src, dst, &pkt1);
        assert!(result1.is_none());

        let pkt2 = Ipv4Packet::new(&frag2).unwrap();
        assert!(IpReassembler::is_packet_fragmented(&pkt2));
        assert!(IpReassembler::is_last_fragment(&pkt2));
        let result2 = reassembler.add_fragment(src, dst, &pkt2);
        assert!(result2.is_some());

        let data = result2.unwrap();
        assert_eq!(data.len(), 16);
        assert_eq!(&data[..8], &[0xAA; 8]);
        assert_eq!(&data[8..], &[0xBB; 8]);
    }

    #[test]
    fn test_reassemble_two_fragments_reverse_order() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let reassembler = IpReassembler::new(Duration::from_secs(5));

        let frag1 = build_ipv4_fragment(src, dst, 2, 0, &[0x11; 8], true);
        let frag2 = build_ipv4_fragment(src, dst, 2, 8, &[0x22; 8], false);

        // Add last fragment first
        let pkt2 = Ipv4Packet::new(&frag2).unwrap();
        let result = reassembler.add_fragment(src, dst, &pkt2);
        assert!(result.is_none());

        // Add first fragment second — should complete
        let pkt1 = Ipv4Packet::new(&frag1).unwrap();
        let result = reassembler.add_fragment(src, dst, &pkt1);
        assert!(result.is_some());

        let data = result.unwrap();
        assert_eq!(&data[..8], &[0x11; 8]);
        assert_eq!(&data[8..], &[0x22; 8]);
    }

    #[test]
    fn test_reassemble_three_fragments() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let reassembler = IpReassembler::new(Duration::from_secs(5));

        let frag1 = build_ipv4_fragment(src, dst, 3, 0, &[0x01; 8], true);
        let frag2 = build_ipv4_fragment(src, dst, 3, 8, &[0x02; 8], true);
        let frag3 = build_ipv4_fragment(src, dst, 3, 16, &[0x03; 8], false);

        let pkt1 = Ipv4Packet::new(&frag1).unwrap();
        assert!(reassembler.add_fragment(src, dst, &pkt1).is_none());

        let pkt2 = Ipv4Packet::new(&frag2).unwrap();
        assert!(reassembler.add_fragment(src, dst, &pkt2).is_none());

        let pkt3 = Ipv4Packet::new(&frag3).unwrap();
        let result = reassembler.add_fragment(src, dst, &pkt3);
        assert!(result.is_some());

        let data = result.unwrap();
        assert_eq!(data.len(), 24);
        assert_eq!(&data[0..8], &[0x01; 8]);
        assert_eq!(&data[8..16], &[0x02; 8]);
        assert_eq!(&data[16..24], &[0x03; 8]);
    }

    #[test]
    fn test_overlapping_fragment_is_ignored() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let reassembler = IpReassembler::new(Duration::from_secs(5));

        let frag1 = build_ipv4_fragment(src, dst, 4, 0, &[0xAA; 8], true);
        // Duplicate of fragment 1 at same offset
        let frag1_dup = build_ipv4_fragment(src, dst, 4, 0, &[0xFF; 8], true);
        let frag2 = build_ipv4_fragment(src, dst, 4, 8, &[0xBB; 8], false);

        let pkt1 = Ipv4Packet::new(&frag1).unwrap();
        assert!(reassembler.add_fragment(src, dst, &pkt1).is_none());

        // Duplicate should be ignored
        let pkt1_dup = Ipv4Packet::new(&frag1_dup).unwrap();
        assert!(reassembler.add_fragment(src, dst, &pkt1_dup).is_none());

        let pkt2 = Ipv4Packet::new(&frag2).unwrap();
        let result = reassembler.add_fragment(src, dst, &pkt2);
        assert!(result.is_some());

        let data = result.unwrap();
        // Original data should be preserved (dup was ignored)
        assert_eq!(&data[..8], &[0xAA; 8]);
    }

    #[test]
    fn test_different_ids_are_independent() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let reassembler = IpReassembler::new(Duration::from_secs(5));

        // Fragments with ID=10
        let frag_a1 = build_ipv4_fragment(src, dst, 10, 0, &[0xAA; 8], true);
        // Fragments with ID=20
        let frag_b1 = build_ipv4_fragment(src, dst, 20, 0, &[0xBB; 8], true);

        let pkt_a1 = Ipv4Packet::new(&frag_a1).unwrap();
        assert!(reassembler.add_fragment(src, dst, &pkt_a1).is_none());

        let pkt_b1 = Ipv4Packet::new(&frag_b1).unwrap();
        assert!(reassembler.add_fragment(src, dst, &pkt_b1).is_none());

        // Two incomplete packets tracked
        assert_eq!(reassembler.packets.len(), 2);
    }

    #[test]
    fn test_non_fragmented_packet_detection() {
        // Build a packet with DF flag and offset 0
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let total_len: u16 = 28;
        let mut buf = vec![0u8; total_len as usize];
        let mut pkt = MutableIpv4Packet::new(&mut buf).unwrap();
        pkt.set_version(4);
        pkt.set_header_length(5);
        pkt.set_total_length(total_len);
        pkt.set_identification(1);
        pkt.set_fragment_offset(0);
        pkt.set_flags(Ipv4Flags::DontFragment);
        pkt.set_ttl(64);
        pkt.set_source(src);
        pkt.set_destination(dst);
        pkt.set_payload(&[0x01; 8]);

        let immutable = Ipv4Packet::new(&buf).unwrap();
        assert!(!IpReassembler::is_packet_fragmented(&immutable));
    }

    #[test]
    fn test_remove_expired_only_removes_old() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        // Very short timeout
        let reassembler = IpReassembler::new(Duration::from_millis(50));

        let frag1 = build_ipv4_fragment(src, dst, 100, 0, &[0xAA; 8], true);
        let pkt1 = Ipv4Packet::new(&frag1).unwrap();
        reassembler.add_fragment(src, dst, &pkt1);
        assert_eq!(reassembler.packets.len(), 1);

        // Wait for timeout
        std::thread::sleep(Duration::from_millis(100));
        reassembler.remove_expired_packets();
        assert_eq!(reassembler.packets.len(), 0);
    }

    #[test]
    fn test_compose_ipv4_single_fragment() {
        use pnet::packet::ip::IpNextHeaderProtocols;
        use std::cell::RefCell;

        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let payload = [0x42u8; 100];
        let mut buf = vec![0u8; 20 + payload.len()];
        buf[20..].copy_from_slice(&payload);

        let packets = RefCell::new(Vec::new());
        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut buf,
                src_v4: &src,
                dst_v4: &dst,
                next_protocol: IpNextHeaderProtocols::Udp,
                payload_len: payload.len(),
                payload_mtu: 1500,
                ip_id: 42,
            },
            |pkt| {
                packets.borrow_mut().push(pkt.to_vec());
                Ok(())
            },
        )
        .unwrap();

        let packets = packets.into_inner();
        assert_eq!(packets.len(), 1);
        let ipv4 = Ipv4Packet::new(&packets[0]).unwrap();
        assert_eq!(ipv4.get_source(), src);
        assert_eq!(ipv4.get_destination(), dst);
        assert_eq!(ipv4.get_identification(), 42);
        assert_eq!(ipv4.get_flags(), Ipv4Flags::DontFragment);
        assert_eq!(ipv4.get_fragment_offset(), 0);
        assert_eq!(ipv4.payload().len(), payload.len());
    }

    #[test]
    fn test_compose_ipv4_multiple_fragments() {
        use pnet::packet::ip::IpNextHeaderProtocols;
        use std::cell::RefCell;

        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let payload = [0x55u8; 24];
        let mut buf = vec![0u8; 20 + payload.len()];
        buf[20..].copy_from_slice(&payload);

        let packets = RefCell::new(Vec::new());
        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut buf,
                src_v4: &src,
                dst_v4: &dst,
                next_protocol: IpNextHeaderProtocols::Udp,
                payload_len: payload.len(),
                payload_mtu: 8,
                ip_id: 99,
            },
            |pkt| {
                packets.borrow_mut().push(pkt.to_vec());
                Ok(())
            },
        )
        .unwrap();

        let packets = packets.into_inner();
        // 24 bytes / 8 bytes per fragment = 3 fragments
        assert_eq!(packets.len(), 3);

        // First fragment: MF set, offset 0
        let frag0 = Ipv4Packet::new(&packets[0]).unwrap();
        assert_eq!(frag0.get_flags(), Ipv4Flags::MoreFragments);
        assert_eq!(frag0.get_fragment_offset(), 0);
        assert_eq!(frag0.payload().len(), 8);

        // Second fragment: MF set, offset 1 (= 8 bytes)
        let frag1 = Ipv4Packet::new(&packets[1]).unwrap();
        assert_eq!(frag1.get_flags(), Ipv4Flags::MoreFragments);
        assert_eq!(frag1.get_fragment_offset(), 1);
        assert_eq!(frag1.payload().len(), 8);

        // Last fragment: MF not set, offset 2 (= 16 bytes)
        let frag2 = Ipv4Packet::new(&packets[2]).unwrap();
        assert_eq!(frag2.get_flags(), 0);
        assert_eq!(frag2.get_fragment_offset(), 2);
        assert_eq!(frag2.payload().len(), 8);
    }

    #[test]
    fn test_compose_then_reassemble() {
        use pnet::packet::ip::IpNextHeaderProtocols;
        use std::cell::RefCell;

        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let payload: Vec<u8> = (0..24).collect();
        let mut buf = vec![0u8; 20 + payload.len()];
        buf[20..].copy_from_slice(&payload);

        let fragments = RefCell::new(Vec::new());
        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut buf,
                src_v4: &src,
                dst_v4: &dst,
                next_protocol: IpNextHeaderProtocols::Tcp,
                payload_len: payload.len(),
                payload_mtu: 8,
                ip_id: 77,
            },
            |pkt| {
                fragments.borrow_mut().push(pkt.to_vec());
                Ok(())
            },
        )
        .unwrap();

        let fragments = fragments.into_inner();
        assert_eq!(fragments.len(), 3);

        let reassembler = IpReassembler::new(Duration::from_secs(5));
        let mut result = None;
        for frag_buf in &fragments {
            let pkt = Ipv4Packet::new(frag_buf).unwrap();
            if let Some(data) = reassembler.add_fragment(src, dst, &pkt) {
                result = Some(data);
            }
        }

        let data = result.expect("reassembly should succeed");
        assert_eq!(data, payload);
    }
}
