use ferrux_sflow::{
    AgentAddress, SFLOW_SAMPLE_HDR_LEN, SFLOW_VERSION_V5, SampleIter, SflowDatagramHeader,
    SflowSample, encode_sample,
};
use ferrux_types::Errno;

#[test]
fn ipv4_and_ipv6_datagram_round_trips() {
    let hdr_v4 = SflowDatagramHeader {
        version: SFLOW_VERSION_V5,
        agent_addr: AgentAddress::Ipv4([10, 0, 0, 1]),
        sub_agent_id: 7,
        seq_number: 42,
        uptime_ms: 123_456,
        num_samples: 2,
    };
    let mut buf = [0u8; 64];
    assert_eq!(hdr_v4.encode_datagram(&mut buf), Ok(28));
    let slice_v4 = match buf.get(..28) {
        Some(s) => s,
        None => unreachable!("buffer has 64 bytes"),
    };
    let (parsed_v4, rest_v4) = match SflowDatagramHeader::parse_datagram(slice_v4) {
        Ok(v) => v,
        Err(_) => unreachable!("valid IPv4 sFlow datagram must parse"),
    };
    assert_eq!(parsed_v4, hdr_v4);
    assert!(rest_v4.is_empty());

    let hdr_v6 = SflowDatagramHeader {
        version: SFLOW_VERSION_V5,
        agent_addr: AgentAddress::Ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]),
        sub_agent_id: 9,
        seq_number: 99,
        uptime_ms: 654_321,
        num_samples: 1,
    };
    assert_eq!(hdr_v6.encode_datagram(&mut buf), Ok(40));
    let slice_v6 = match buf.get(..40) {
        Some(s) => s,
        None => unreachable!("buffer has 64 bytes"),
    };
    let (parsed_v6, rest_v6) = match SflowDatagramHeader::parse_datagram(slice_v6) {
        Ok(v) => v,
        Err(_) => unreachable!("valid IPv6 sFlow datagram must parse"),
    };
    assert_eq!(parsed_v6, hdr_v6);
    assert!(rest_v6.is_empty());
}

#[test]
fn multi_sample_iter_round_trip() {
    let hdr = SflowDatagramHeader {
        version: SFLOW_VERSION_V5,
        agent_addr: AgentAddress::Ipv4([192, 0, 2, 5]),
        sub_agent_id: 0,
        seq_number: 1,
        uptime_ms: 5000,
        num_samples: 2,
    };

    let s1 = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let s2 = [0xaa, 0xbb, 0xcc, 0xdd];

    let mut pkt = [0u8; 128];
    let n0 = match hdr.encode_datagram(&mut pkt) {
        Ok(n) => n,
        Err(_) => unreachable!("datagram encode must succeed"),
    };
    let tail1 = match pkt.get_mut(n0..) {
        Some(s) => s,
        None => unreachable!("buffer has room for sample 1"),
    };
    let n1 = match encode_sample(1, &s1, tail1) {
        Ok(n) => n,
        Err(_) => unreachable!("sample 1 encode must succeed"),
    };
    let tail2 = match pkt.get_mut(n0 + n1..) {
        Some(s) => s,
        None => unreachable!("buffer has room for sample 2"),
    };
    let n2 = match encode_sample(2, &s2, tail2) {
        Ok(n) => n,
        Err(_) => unreachable!("sample 2 encode must succeed"),
    };
    let total = n0 + n1 + n2;
    let pkt_slice = match pkt.get(..total) {
        Some(s) => s,
        None => unreachable!("encoded length fits in buffer"),
    };

    let (parsed_hdr, samples_bytes) = match SflowDatagramHeader::parse_datagram(pkt_slice) {
        Ok(v) => v,
        Err(_) => unreachable!("datagram parse must succeed"),
    };
    assert_eq!(parsed_hdr, hdr);

    let mut iter = SampleIter::new(samples_bytes);
    assert_eq!(
        iter.next(),
        Some(Ok(SflowSample {
            format: 1,
            data: &s1,
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(SflowSample {
            format: 2,
            data: &s2,
        }))
    );
    assert_eq!(iter.next(), None);
}

#[test]
fn validation_and_short_buffer_errors() {
    let hdr_v4 = SflowDatagramHeader {
        version: SFLOW_VERSION_V5,
        agent_addr: AgentAddress::Ipv4([10, 0, 0, 1]),
        sub_agent_id: 0,
        seq_number: 0,
        uptime_ms: 0,
        num_samples: 0,
    };
    let hdr_v6 = SflowDatagramHeader {
        agent_addr: AgentAddress::Ipv6([0; 16]),
        ..hdr_v4
    };

    // Short output buffers -> Errno::Enomem
    let mut short_v4 = [0u8; 27];
    assert_eq!(hdr_v4.encode_datagram(&mut short_v4), Err(Errno::Enomem));
    let mut short_v6 = [0u8; 39];
    assert_eq!(hdr_v6.encode_datagram(&mut short_v6), Err(Errno::Enomem));

    // Invalid version on encode and parse -> Errno::Einval
    let bad_ver = SflowDatagramHeader {
        version: 4,
        ..hdr_v4
    };
    let mut out = [0u8; 40];
    assert_eq!(bad_ver.encode_datagram(&mut out), Err(Errno::Einval));
    assert_eq!(hdr_v4.encode_datagram(&mut out), Ok(28));
    out[3] = 4; // version = 4
    assert_eq!(SflowDatagramHeader::parse_datagram(&out), Err(Errno::Einval));

    // Invalid agent address type -> Errno::Einval
    out[3] = 5;
    out[7] = 3; // addr_type = 3 (invalid)
    assert_eq!(SflowDatagramHeader::parse_datagram(&out), Err(Errno::Einval));

    // Sample alignment and short buffer errors
    assert_eq!(encode_sample(1, &[1, 2, 3], &mut out), Err(Errno::Einval));
    let mut short_sample = [0u8; SFLOW_SAMPLE_HDR_LEN + 3];
    assert_eq!(
        encode_sample(1, &[1, 2, 3, 4], &mut short_sample),
        Err(Errno::Enomem)
    );

    // Unaligned sample length in SampleIter -> Errno::Einval and terminates
    let bad_sample = [0, 0, 0, 1, 0, 0, 0, 3, 1, 2, 3];
    let mut iter = SampleIter::new(&bad_sample);
    assert_eq!(iter.next(), Some(Err(Errno::Einval)));
    assert_eq!(iter.next(), None);

    // Truncated sample length in SampleIter -> Errno::Einval and terminates
    let trunc_sample = [0, 0, 0, 1, 0, 0, 0, 8, 1, 2, 3, 4];
    let mut iter2 = SampleIter::new(&trunc_sample);
    assert_eq!(iter2.next(), Some(Err(Errno::Einval)));
    assert_eq!(iter2.next(), None);
}
