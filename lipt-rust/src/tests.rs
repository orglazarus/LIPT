// SPDX-License-Identifier: MPL-2.0
use crate::wire::*;
use bytes::Bytes;

fn from_hex(input: &str) -> Vec<u8> {
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn reference_proof_vectors() {
    let key = [0; 32];
    let binding = std::array::from_fn(|i| i as u8);
    let client = from_hex(
        "365de82e3c4ee1175a732dbbd46fb52edee4ce32196d3bc302cc0d77be883c98e8054e43a60f66e0b5881c6d96b4f129",
    );
    let server = from_hex(
        "1bc8c66b8889af13269e064be793b4515b4eb0e624492b60516d20a0b841441dae15864273a459e03c6570affe7fc985",
    );
    assert!(verify(&key, b'C', &binding, &client));
    assert!(verify(
        &key,
        b'S',
        &binding,
        &[SETTINGS.to_vec(), server].concat()
    ));
    assert!(!verify(&key, b'R', &binding, &client));
}
#[test]
fn header_and_datagram_bounds() {
    assert!(length(&[1, OPEN, 0, 48]).is_err());
    assert!(length(&[2, ACCEPT, 0, 155]).is_err());
    assert!(length(&[2, ACK, 0, 0]).is_ok());
    let over = Frame(IP, Bytes::from(vec![0; 1025])).wire();
    assert!(Frame::datagram(Bytes::from(over)).is_err());
    assert!(Frame::datagram(Bytes::from_static(&[2, PING, 0, 8])).is_err());
}

#[test]
fn internet_ipv6_checks_peer_direction_scope_and_header() {
    use std::net::Ipv6Addr;
    let client: Ipv6Addr = "fd3a::1".parse().unwrap();
    let public: Ipv6Addr = "2620:fe::fe".parse().unwrap();
    let packet = |src: Ipv6Addr, dst: Ipv6Addr| {
        let mut p = [0u8; 48];
        p[0] = 0x60;
        p[5] = 8;
        p[6] = 17;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p
    };
    assert!(packet_allowed(&packet(client, public), true, true).unwrap());
    assert!(packet_allowed(&packet(public, client), false, true).unwrap());
    assert!(!packet_allowed(&packet(public, client), true, true).unwrap());
    for addr in ["::1", "fe80::1", "fd00::2", "ff02::1", "2002::1", "2001:db8::1"] {
        assert!(!packet_allowed(&packet(client, addr.parse().unwrap()), true, true).unwrap());
    }
    let mut routed = packet(client, public);
    routed[6] = 43;
    assert!(!packet_allowed(&routed, true, true).unwrap());
    assert!(packet_allowed(&routed[..41], true, true).is_err());
}

#[test]
fn internet_ipv4_checks_assignment_scope_and_checksum() {
    fn packet(src: [u8; 4], dst: [u8; 4]) -> [u8; 28] {
        let mut p = [0u8; 28];
        p[..10].copy_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17]);
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let mut sum: u32 = p[..20].chunks_exact(2)
            .map(|n| u16::from_be_bytes([n[0], n[1]]) as u32).sum();
        while sum > 65535 {
            sum = (sum & 65535) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    }
    let client = [192, 0, 2, 1];
    let public = [9, 9, 9, 9];
    assert!(packet_allowed(&packet(client, public), true, true).unwrap());
    assert!(packet_allowed(&packet(public, client), false, true).unwrap());
    assert!(!packet_allowed(&packet(public, client), true, true).unwrap());
    for dest in [[127,0,0,1], [169,254,169,254], [10,0,2,2], [224,0,0,1]] {
        assert!(!packet_allowed(&packet(client, dest), true, true).unwrap());
    }
    let mut corrupt = packet(client, public);
    corrupt[8] ^= 1;
    assert!(packet_allowed(&corrupt, true, true).is_err());
}
