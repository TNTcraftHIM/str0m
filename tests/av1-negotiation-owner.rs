use std::time::Instant;

use str0m::Rtc;
use str0m::format::{Codec, FormatParams, PayloadParams};
use str0m::media::{Direction, Frequency, MediaKind, Mid};

fn endpoint(local_pt: u8, level: Option<u8>, tier: Option<u8>) -> Rtc {
    let mut config = Rtc::builder().clear_codecs();
    config.codec_config().add_config(
        local_pt.into(),
        None,
        Codec::Av1,
        Frequency::NINETY_KHZ,
        None,
        FormatParams {
            profile: Some(0),
            level_idx: level,
            tier,
            ..Default::default()
        },
    );
    config.build(Instant::now())
}

fn limits(p: &PayloadParams) -> (u8, u8, u8) {
    let f = p.spec().format;
    (*p.pt(), f.level_idx.unwrap_or(5), f.tier.unwrap_or(0))
}

fn view(rtc: &Rtc, mid: Mid) -> (Vec<(u8, u8, u8)>, Vec<(u8, u8, u8)>) {
    let media = rtc.media(mid).unwrap();
    assert!(!media.disabled());
    (
        media.send_payload_params().map(limits).collect(),
        media.receive_payload_params().map(limits).collect(),
    )
}

#[test]
fn av1_remote_receive_limits_on_an_active_mid() {
    for (direction, low_level) in [(Direction::SendOnly, Some(5)), (Direction::SendRecv, None)] {
        let mut l = endpoint(45, Some(9), Some(1));
        let mut r = endpoint(100, low_level, low_level.map(|_| 0));
        let mut changes = l.sdp_api();
        let mid = changes.add_media(MediaKind::Video, direction, None, None, None);
        let (offer, pending) = changes.apply().unwrap();
        let answer = r.sdp_api().accept_offer(offer).unwrap();
        l.sdp_api().accept_answer(pending, answer).unwrap();
        let reverse = direction == Direction::SendRecv;
        let high = reverse
            .then_some((45, 9, 1))
            .into_iter()
            .collect::<Vec<_>>();
        let offerer = view(&l, mid);
        let answerer = view(&r, mid);
        println!("{direction:?} (tx, rx) offerer={offerer:?} answerer={answerer:?}");
        assert_eq!(offerer, (vec![(45, 5, 0)], high.clone()));
        assert_eq!(answerer, (high, vec![(45, 5, 0)]));
        assert_eq!(limits(&l.codec_config().params()[0]), (45, 9, 1));
        let mut changes = l.sdp_api();
        changes.ice_restart(false);
        let (next, _) = changes.apply().unwrap();
        assert!(
            next.to_sdp_string()
                .contains("profile=0;level-idx=9;tier=1")
        );
    }
}
