use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use str0m::media::{Direction, Frequency, MediaKind, MediaTime};
use str0m::rtp::RawPacket;
use str0m::rtp::rtcp::Rtcp;
use str0m::{Rtc, RtcError};
use tracing::info_span;

mod common;
use common::{TestRtc, init_crypto_default, init_log, negotiate, progress};

#[test]
fn regular_reports_wait_for_a_media_clock() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let now = Instant::now();
    let mut sender = TestRtc::new_with_rtc(info_span!("sender"), Rtc::new(now));
    let receiver_rtc = Rtc::builder().enable_raw_packets(true).build(now);
    let mut receiver = TestRtc::new_with_rtc(info_span!("receiver"), receiver_rtc);
    sender.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    receiver.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());

    let mid = negotiate(&mut sender, &mut receiver, |change| {
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None)
    });

    while sender.last < now + Duration::from_secs(10) {
        progress(&mut sender, &mut receiver)?;
    }

    let mut pre_media =
        receiver
            .events
            .iter()
            .filter_map(|(_, event)| match event.as_raw_packet() {
                Some(RawPacket::RtcpRx(rtcp)) => Some(rtcp),
                _ => None,
            });
    let Some(Rtcp::ReceiverReport(rr)) = pre_media.next() else {
        panic!("the first RTCP packet before media must be a receiver report");
    };
    assert!(rr.reports.is_empty());
    let ssrc = rr.sender_ssrc;
    assert!(
        matches!(pre_media.next(), Some(Rtcp::SourceDescription(sdes))
        if sdes.reports.iter().any(|description| description.ssrc == ssrc))
    );
    assert!(!pre_media.any(|rtcp| matches!(rtcp, Rtcp::SenderReport(_))));

    receiver.events.clear();
    let pt = sender.params_opus().pt();
    let wallclock = sender.last;
    let timestamp = 3_795_938_457;
    sender.writer(mid).unwrap().write(
        pt,
        wallclock,
        MediaTime::new(timestamp.into(), Frequency::FORTY_EIGHT_KHZ),
        vec![1_u8; 80],
    )?;

    while sender.last < wallclock + Duration::from_secs(10) {
        progress(&mut sender, &mut receiver)?;
    }

    let first = receiver
        .events
        .iter()
        .find_map(|(_, event)| match event.as_raw_packet() {
            Some(RawPacket::RtpRx(header, _)) if header.ssrc == ssrc => Some(header.timestamp),
            _ => None,
        });
    assert_eq!(first, Some(timestamp));

    let reports: Vec<_> = receiver
        .events
        .iter()
        .filter_map(|(_, event)| match event.as_raw_packet() {
            Some(RawPacket::RtcpRx(Rtcp::SenderReport(sr))) => Some(&sr.sender_info),
            _ => None,
        })
        .collect();
    assert!(
        !reports.is_empty(),
        "expected sender reports once media has been sent"
    );
    for info in reports {
        assert_eq!(info.ssrc, ssrc);
        assert_eq!(info.sender_packet_count, 1);
        let advance = (info.rtp_time.numer() as u32).wrapping_sub(timestamp);
        assert!(
            (1..=480_000).contains(&advance),
            "unexpected sender RTP time: {info:?}"
        );
    }

    Ok(())
}
