// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

// Callers intentionally use fixed diagnostics and never expose input fragments.
#[allow(clippy::result_unit_err)]
pub mod json;
