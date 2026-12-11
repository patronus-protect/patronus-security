// SPDX-License-Identifier: AGPL-3.0-only
//! Each detector's own L1 result, for tests of single producers. The
//! synchronous `scan_*` reports merge a category's results into one final
//! result; the gateway's L1 pass still returns one result per producer.

use patronus_ark::{SecurityGateway, SecurityScanResult};
use patronus_ark_core::{cascade::ExternalL1Input, SecurityCategory};

/// Every L1 result of `category` for `text`, one per producer, under the
/// gateway's configuration.
pub fn producer_results(
    gateway: &SecurityGateway,
    category: SecurityCategory,
    text: &str,
) -> Vec<SecurityScanResult> {
    gateway.scan_distributed_l1(
        &[ExternalL1Input::new(category, text)],
        &gateway.distributed_execution(),
    )
}

/// The L1 result of the producer `model` for `category` of `text`.
#[allow(dead_code)]
pub fn producer_result(
    gateway: &SecurityGateway,
    category: SecurityCategory,
    text: &str,
    model: &str,
) -> Option<SecurityScanResult> {
    producer_results(gateway, category, text)
        .into_iter()
        .find(|result| result.model == model)
}
