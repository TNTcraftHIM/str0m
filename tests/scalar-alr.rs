#![cfg(feature = "_internal_test_exports")]

#[path = "bwe/common.rs"]
mod common;

use common::{BweTestContext, connect_with_bwe, init_crypto_default};
use netem::{DataSize, NetemConfig};
use std::time::Duration;
use str0m::bwe::Bitrate;
use str0m::{Event, RtcError};

fn check_quiet_then_resume(desired: Bitrate) -> Result<(), RtcError> {
    init_crypto_default();
    let (mut sender, mut receiver) = connect_with_bwe(Bitrate::mbps(8), desired);
    let mut media = BweTestContext::new(&mut sender, &mut receiver);
    let link = NetemConfig::new()
        .link(Bitrate::mbps(10), DataSize::kbytes(90))
        .seed(42);
    sender.set_netem(link);
    receiver.set_netem(link);
    media.set_media_send_rate(Bitrate::mbps(6));
    media.run_for_duration(&mut sender, &mut receiver, Duration::from_secs(2))?;
    media.set_media_send_rate(Bitrate::kbps(100));
    let start = sender.events.len();
    media.run_for_duration(&mut sender, &mut receiver, Duration::from_secs(7))?;
    let rates: Vec<_> = sender.events[start..]
        .iter()
        .filter_map(|(_, event)| match event {
            Event::Probe(p) if p.is_alr_probe() => Some(p.target_bitrate()),
            _ => None,
        })
        .collect();
    eprintln!("desired {desired:?}, periodic targets {rates:?}");
    assert!(!rates.is_empty());
    assert!(rates.iter().all(|r| r.is_valid() && *r < Bitrate::mbps(64)));
    media.set_media_send_rate(Bitrate::mbps(6));
    let estimate = media
        .run_for_duration(&mut sender, &mut receiver, Duration::from_secs(2))?
        .unwrap();
    eprintln!("estimate after resuming media {estimate:?}");
    assert!(estimate.is_valid() && estimate > Bitrate::mbps(5));
    Ok(())
}

#[test]
fn finite_demand_periodic_probe() -> Result<(), RtcError> {
    check_quiet_then_resume(Bitrate::mbps(64))
}

#[test]
fn unbounded_demand_periodic_probe() -> Result<(), RtcError> {
    check_quiet_then_resume(Bitrate::INFINITY)
}

#[test]
fn maximum_demand_periodic_probe() -> Result<(), RtcError> {
    check_quiet_then_resume(Bitrate::MAX)
}
