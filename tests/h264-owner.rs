use std::time::Instant;
use str0m::{
    Rtc,
    change::SdpOffer,
    format::{Codec, FormatParams, PayloadParams},
    media::{Direction, Frequency, MediaKind, Mid},
};
fn endpoint(formats: &[(u8, u32, Option<bool>)], rtp: bool, vp8: bool) -> Rtc {
    let mut b = Rtc::builder()
        .clear_codecs()
        .set_rtp_mode(rtp)
        .enable_vp8(vp8);
    for &(pt, id, asym) in formats {
        b.codec_config().add_config(
            pt.into(),
            Some((pt + 1).into()),
            Codec::H264,
            Frequency::NINETY_KHZ,
            None,
            FormatParams {
                profile_level_id: Some(id),
                packetization_mode: Some(1),
                level_asymmetry_allowed: asym,
                ..Default::default()
            },
        );
    }
    b.build(Instant::now())
}
fn tuple(p: &PayloadParams) -> (u8, u32) {
    (*p.pt(), p.spec().format.profile_level_id.unwrap())
}
fn current(r: &Rtc, mid: Mid) -> (Vec<(u8, u32)>, Vec<(u8, u32)>) {
    let m = r.media(mid).unwrap();
    (
        m.send_payload_params()
            .filter(|p| p.spec().codec == Codec::H264)
            .map(tuple)
            .collect(),
        m.receive_payload_params()
            .filter(|p| p.spec().codec == Codec::H264)
            .map(tuple)
            .collect(),
    )
}
#[test]
fn negotiated_h264_owners() {
    str0m::crypto::from_feature_flags().install_process_default();
    for dir in [
        Direction::SendRecv,
        Direction::SendOnly,
        Direction::RecvOnly,
        Direction::Inactive,
    ] {
        for (a, b) in [
            (None, Some(true)),
            (Some(false), Some(true)),
            (Some(true), Some(false)),
            (Some(true), Some(true)),
        ] {
            for rtp in [false, true] {
                let mut l = endpoint(&[(99, 0x42e01f, a)], rtp, false);
                let mut r = endpoint(&[(108, 0x42e02a, b)], rtp, false);
                let mut s = l.sdp_api();
                let mid = s.add_media(MediaKind::Video, dir, None, None, None);
                let (o, p) = s.apply().unwrap();
                let answer = r.sdp_api().accept_offer(o).unwrap();
                let text = answer.to_sdp_string();
                l.sdp_api().accept_answer(p, answer).unwrap();
                let asym = a == Some(true) && b == Some(true);
                let rx = if asym { 0x42e02a } else { 0x42e01f };
                assert!(text.contains(&format!("profile-level-id={rx:06x}")));
                let expected =
                    |enabled: bool, id| enabled.then_some((99, id)).into_iter().collect::<Vec<_>>();
                let tx_l = matches!(dir, Direction::SendRecv | Direction::SendOnly);
                let tx_r = matches!(dir, Direction::SendRecv | Direction::RecvOnly);
                assert_eq!(
                    current(&l, mid),
                    (expected(tx_l, rx), expected(tx_r, 0x42e01f))
                );
                assert_eq!(
                    current(&r, mid),
                    (expected(tx_r, 0x42e01f), expected(tx_l, rx))
                );
                if !rtp {
                    assert_eq!(
                        l.writer(mid)
                            .unwrap()
                            .payload_params()
                            .map(tuple)
                            .collect::<Vec<_>>(),
                        expected(tx_l, rx)
                    );
                    assert_eq!(
                        r.writer(mid)
                            .unwrap()
                            .payload_params()
                            .map(tuple)
                            .collect::<Vec<_>>(),
                        expected(tx_r, 0x42e01f)
                    );
                }
                println!(
                    "role/direction {dir:?} asym {a:?}/{b:?} direct={rtp} offerer={:?} answerer={:?}",
                    current(&l, mid),
                    current(&r, mid)
                );
            }
        }
    }
    // The local source of this offer selects actual configured PTs before
    // creating each m-line; both peers finish the unmodified offer/answer.
    for rtp in [false, true] {
        let mut l = endpoint(
            &[(99, 0x42e01f, Some(false)), (101, 0x42e029, Some(false))],
            rtp,
            false,
        );
        let mut r = endpoint(&[(108, 0x42e02a, Some(true))], rtp, false);
        let mut s = l.sdp_api();
        let old = s.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
        s._test_offer_pts(old, vec![99.into()]);
        let (o, p) = s.apply().unwrap();
        let a = r.sdp_api().accept_offer(o).unwrap();
        l.sdp_api().accept_answer(p, a).unwrap();
        let mut s = l.sdp_api();
        let new = s.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
        s._test_offer_pts(new, vec![101.into()]);
        let (o, p) = s.apply().unwrap();
        let offer = o.to_sdp_string();
        let a = r.sdp_api().accept_offer(o).unwrap();
        let answer = a.to_sdp_string();
        l.sdp_api().accept_answer(p, a).unwrap();
        for text in [&offer, &answer] {
            let rows = text
                .split("m=video")
                .skip(1)
                .map(|m| m.lines().find(|x| x.starts_with("a=fmtp:")).unwrap())
                .collect::<Vec<_>>();
            println!("BUNDLE {rows:?}");
            assert!(rows[0].starts_with("a=fmtp:99 ") && rows[0].contains("42e01f"));
            assert!(rows[1].starts_with("a=fmtp:101 ") && rows[1].contains("42e029"));
        }
        for peer in [&l, &r] {
            assert_eq!(
                current(peer, old),
                (vec![(99, 0x42e01f)], vec![(99, 0x42e01f)])
            );
            assert!(peer.codec_config().params().iter().any(|p| *p.pt() == 101));
        }
        assert_eq!(current(&l, new), (vec![(101, 0x42e029)], vec![]));
        assert_eq!(current(&r, new), (vec![], vec![(101, 0x42e029)]));
        assert_eq!(
            r.media(new)
                .unwrap()
                .receive_payload_params()
                .next()
                .unwrap()
                .resend(),
            Some(102.into())
        );
        let (prefix, suffix) = offer.rsplit_once("m=video").unwrap();
        let invalid = format!("{prefix}m=video{}", suffix.replace("101", "99"));
        let error = r
            .sdp_api()
            .accept_offer(SdpOffer::from_sdp_string(&invalid).unwrap())
            .unwrap_err();
        assert!(error.to_string().contains("Conflicting H264"), "{error}");
        assert_eq!(current(&r, new), (vec![], vec![(101, 0x42e029)]));
    }
    let mut l = endpoint(&[(100, 0x42e02a, None)], false, true);
    let mut r = endpoint(&[(108, 0x42e02a, Some(true))], false, true);
    let mut s = l.sdp_api();
    let mid = s.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
    let (o, p) = s
        ._test_apply_offer(|offer| {
            SdpOffer::from_sdp_string(
                &offer
                    .to_sdp_string()
                    .replace("profile-level-id=42e02a", "profile-level-id=42e01f"),
            )
            .unwrap()
        })
        .unwrap();
    let a = r.sdp_api().accept_offer(o).unwrap();
    l.sdp_api().accept_answer(p, a).unwrap();
    for ep in [&l, &r] {
        assert_eq!(
            current(ep, mid),
            (vec![(100, 0x42e01f)], vec![(100, 0x42e01f)])
        );
    }
    let mut s = l.sdp_api();
    s.ice_restart(false);
    let (o, p) = s.apply().unwrap();
    let full = o.to_sdp_string();
    assert!(full.contains("profile-level-id=42e02a"));
    let a = r.sdp_api().accept_offer(o).unwrap();
    l.sdp_api().accept_answer(p, a).unwrap();
    for ep in [&l, &r] {
        assert_eq!(
            current(ep, mid),
            (vec![(100, 0x42e02a)], vec![(100, 0x42e02a)])
        );
    }
    let mut changes = l.sdp_api();
    changes.ice_restart(false);
    let (o, pending) = changes
        ._test_apply_offer(|offer| {
            let full = offer.to_sdp_string();
            let reduced = full
                .lines()
                .filter(|l| {
                    !l.starts_with("a=rtpmap:100 ")
                        && !l.starts_with("a=fmtp:100 ")
                        && !l.starts_with("a=rtcp-fb:100 ")
                })
                .map(|l| {
                    if l.starts_with("m=video ") {
                        l.split_whitespace()
                            .filter(|w| *w != "100")
                            .collect::<Vec<_>>()
                            .join(" ")
                    } else {
                        l.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\r\n")
                + "\r\n";
            SdpOffer::from_sdp_string(&reduced).unwrap()
        })
        .unwrap();
    let answer = r.sdp_api().accept_offer(o).unwrap();
    assert!(!answer.to_sdp_string().contains("H264/90000"));
    l.sdp_api().accept_answer(pending, answer).unwrap();
    assert_eq!(current(&l, mid), (vec![], vec![]));
    assert_eq!(current(&r, mid), (vec![], vec![]));
    assert!(
        r.writer(mid)
            .unwrap()
            .payload_params()
            .all(|p| p.spec().codec != Codec::H264)
    );
}

fn drop_rtx(s: &str) -> String {
    s.lines()
        .filter(|l| {
            !l.starts_with("a=rtpmap:100 ")
                && !l.starts_with("a=fmtp:100 ")
                && !l.starts_with("a=rtcp-fb:100 ")
        })
        .map(|l| {
            if l.starts_with("m=video ") {
                l.split_whitespace()
                    .filter(|w| *w != "100")
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n"
}
#[test]
fn withdraw_rtx_and_reject_spurious_answer() {
    let _ = str0m::crypto::from_feature_flags().install_process_default();
    let mut l = endpoint(&[(99, 0x42e02a, None)], true, false);
    let mut r = endpoint(&[(108, 0x42e02a, None)], true, false);
    let mut c = l.sdp_api();
    let m = c.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
    let (o, p) = c.apply().unwrap();
    let a = r.sdp_api().accept_offer(o).unwrap();
    let stale_answer = a.to_sdp_string();
    l.sdp_api().accept_answer(p, a).unwrap();
    let active = |rtc: &Rtc| {
        let m = rtc.media(m).unwrap();
        (
            m.send_payload_params().next().unwrap().resend(),
            m.receive_payload_params().next().unwrap().resend(),
        )
    };
    assert_eq!(active(&l), (Some(100.into()), Some(100.into())));
    let mut c = l.sdp_api();
    c.ice_restart(false);
    let (o, p) = c
        ._test_apply_offer(|o| SdpOffer::from_sdp_string(&drop_rtx(&o.to_sdp_string())).unwrap())
        .unwrap();
    let a = r.sdp_api().accept_offer(o).unwrap();
    let text = a.to_sdp_string();
    l.sdp_api().accept_answer(p, a).unwrap();
    let mut c = l.sdp_api();
    c.ice_restart(false);
    let (_, bad) = c
        ._test_apply_offer(|o| SdpOffer::from_sdp_string(&drop_rtx(&o.to_sdp_string())).unwrap())
        .unwrap();
    let accepted = l
        .sdp_api()
        .accept_answer(
            bad,
            str0m::change::SdpAnswer::from_sdp_string(&stale_answer).unwrap(),
        )
        .is_ok();
    println!(
        "withdraw answer={:?} left={:?} right={:?} stale_answer_accepted={accepted}",
        text.lines()
            .filter(|s| s.starts_with("a=fmtp:") || s.starts_with("m=video"))
            .collect::<Vec<_>>(),
        active(&l),
        active(&r)
    );
    assert!(!text.contains("apt=99") && !accepted);
    assert_eq!(active(&l), (None, None));
    assert_eq!(active(&r), (None, None));
}
#[test]
fn later_invalid_mid_preserves_first_media_format() {
    let _ = str0m::crypto::from_feature_flags().install_process_default();
    let mut l = endpoint(&[(99, 0x42e02a, None)], true, false);
    let mut r = endpoint(&[(108, 0x42e02a, None)], true, false);
    let mut c = l.sdp_api();
    let first = c.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
    let second = c.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
    let (o, p) = c.apply().unwrap();
    let a = r.sdp_api().accept_offer(o).unwrap();
    l.sdp_api().accept_answer(p, a).unwrap();
    let before = current(&r, first);
    let mut c = l.sdp_api();
    c.ice_restart(false);
    let (o, _) = c.apply().unwrap();
    let original = o.to_sdp_string();
    let (prefix, last) = original.rsplit_once("m=video").unwrap();
    // A distinct, internally consistent wire alias on the first section plus
    // a late attempt to replace a live second MID at the same m-line index.
    let prefix = prefix
        .replace(
            &format!("a=group:BUNDLE {first} {second}"),
            &format!("a=group:BUNDLE {first} replacement"),
        )
        .replace("SAVPF 99 100", "SAVPF 101 102")
        .replace(":99 ", ":101 ")
        .replace(":100 ", ":102 ")
        .replace("apt=99", "apt=101")
        .replace("42e02a", "42e01f");
    let last = last.replace(&format!("a=mid:{second}"), "a=mid:replacement");
    let offer = SdpOffer::from_sdp_string(&format!("{prefix}m=video{last}")).unwrap();
    let err = r.sdp_api().accept_offer(offer).unwrap_err();
    let alias = r.codec_config().params().iter().any(|p| *p.pt() == 101);
    println!(
        "late rejection={err} before={before:?} after={:?} has_new_wire_alias={alias}",
        current(&r, first)
    );
    assert!(err.to_string().contains("order"), "{err}");
    assert_eq!(current(&r, first), before);
    assert!(!alias);
}
