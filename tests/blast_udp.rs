//! End to end over real loopback UDP: handshake, sealed metadata, shuffled
//! and duplicated chunks, plus a forged datagram and a wrong-key peer.

use qfltl_crypto::{blast, KemKeypair};
use std::net::UdpSocket;
use std::time::Duration;

#[test]
fn blast_over_loopback_udp_survives_reorder_duplicates_and_forgery() {
    let kp = KemKeypair::generate();
    let pinned = kp.fingerprint();

    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let rx_addr = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();

    // Sender side of the handshake.
    let (ct_msg, s_chan) = blast::sender_begin(&kp.public_bytes(), &pinned).unwrap();
    tx.send_to(&ct_msg, rx_addr).unwrap();
    let mut buf = vec![0u8; 70_000];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    let r_chan = blast::receiver_accept(&kp, &buf[..n]).unwrap();

    // A different receiver identity must not be able to read this session.
    let evil = KemKeypair::generate();
    assert!(blast::receiver_accept(&evil, &ct_msg)
        .map(|c| blast::open_meta(&c, &blast::seal_meta(&s_chan, "x", 10, 512).unwrap()))
        .map(|m| m.is_none())
        .unwrap_or(true));

    // File and metadata.
    let chunk = 1200usize;
    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let meta = blast::seal_meta(&s_chan, "t.bin", data.len() as u64, chunk).unwrap();
    tx.send_to(&meta, rx_addr).unwrap();
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    let m = blast::open_meta(&r_chan, &buf[..n]).expect("meta opens");
    assert_eq!((m.name.as_str(), m.size, m.chunk), ("t.bin", 10_000, 1200));

    // Chunks: reversed order, every chunk sent twice, plus a forged datagram.
    let chunks: Vec<&[u8]> = data.chunks(chunk).collect();
    for (i, c) in chunks.iter().enumerate().rev() {
        let d = blast::seal_chunk(&s_chan, i as u64, c).unwrap();
        tx.send_to(&d, rx_addr).unwrap();
        tx.send_to(&d, rx_addr).unwrap();
    }
    let mut forged = blast::seal_chunk(&s_chan, 0, &chunks[0]).unwrap();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    tx.send_to(&forged, rx_addr).unwrap();

    // Receiver: place by index, drop duplicates and forgeries.
    let mut out = vec![0u8; data.len()];
    let mut seen = vec![false; chunks.len()];
    let mut accepted = 0;
    let mut dropped = 0;
    while let Ok((n, _)) = rx.recv_from(&mut buf) {
        match blast::open_chunk(&r_chan, &buf[..n]) {
            Some((idx, pt)) if !seen[idx as usize] => {
                let off = idx as usize * chunk;
                out[off..off + pt.len()].copy_from_slice(&pt);
                seen[idx as usize] = true;
                accepted += 1;
            }
            _ => dropped += 1,
        }
    }
    assert_eq!(accepted, chunks.len());
    assert_eq!(dropped, chunks.len() + 1); // duplicates + the forgery
    assert_eq!(out, data);
}
