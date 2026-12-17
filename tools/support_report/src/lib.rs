// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

// Callers intentionally use fixed diagnostics and never expose input fragments.
#[allow(clippy::result_unit_err)]
pub mod json;

pub mod stock_fixture;
pub mod stock_serial;
