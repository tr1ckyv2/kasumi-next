// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kasumi_mount_preview::{
    fingerprint, parse, raw_digest, read_file, validate_module, validate_target, write_quoted,
    Result, BYTES, OPS,
};
use kasumi_support_report::json::{self, Value};
use std::{collections::BTreeMap, env, fmt::Write as _, path::Path, process::ExitCode};

const USAGE: &str = "Usage: kasumi-boot-result PLAN OBSERVATIONS --boot-id BOOT_ID";

fn evidence(plan: &[u8], raw: &[u8], boot: &str) -> Result<(String, bool)> {
    if !validate_module(boot) {
        return Err("invalid expected boot ID");
    }
    let targets = parse(plan)?;
    if raw.len() > BYTES {
        return Err("observations exceed 1 MiB");
    }
    let digest = raw_digest(plan);
    let incoming = json::parse(raw).map_err(|_| "invalid observations JSON")?;
    let object = incoming
        .object()
        .map_err(|_| "expected schema 1 boot observations")?;
    if object.len() != 4
        || !matches!(object.get("schema"), Some(Value::Integer(1)))
        || !["boot_id", "plan_sha256", "observations"]
            .iter()
            .all(|key| object.contains_key(*key))
    {
        return Err("expected schema 1 boot observations");
    }
    let text = |name| object.get(name).and_then(|value| value.string().ok());
    if text("boot_id") != Some(boot) || text("plan_sha256") != Some(digest.as_str()) {
        return Err("observations refer to a different boot or plan");
    }
    let rows = object
        .get("observations")
        .and_then(|s| s.array().ok())
        .filter(|rows| rows.len() <= OPS)
        .ok_or("invalid observations array")?;
    let mut results = BTreeMap::new();
    for row in rows {
        let field = row.object().map_err(|_| "invalid observation fields")?;
        if field.len() != 4
            || !["module", "target", "state", "reason"]
                .iter()
                .all(|key| field.contains_key(*key))
        {
            return Err("invalid observation fields");
        }
        let text = |k| field.get(k).and_then(|v| v.string().ok());
        let (Some(module), Some(target)) = (text("module"), text("target")) else {
            return Err("invalid observation module or target");
        };
        if !validate_module(module) || !validate_target(target) {
            return Err("invalid observation module or target");
        }
        let (index, reason) = match (text("state"), text("reason")) {
            (Some("applied"), Some("verified")) => (0, "verified"),
            (
                Some("skipped"),
                Some(reason @ ("disabled" | "conflict" | "unsupported" | "not_attempted")),
            ) => (1, reason),
            (
                Some("failed"),
                Some(
                    reason @ ("io_error" | "permission_denied" | "verification_failed" | "timeout"),
                ),
            ) => (2, reason),
            _ => return Err("invalid state or reason"),
        };
        if !targets
            .get(target)
            .map_or(false, |owners| owners.contains(module))
            || results.insert((target, module), (index, reason)).is_some()
        {
            return Err("unexpected or duplicate observation");
        }
    }
    let mut totals = [0usize; 4];
    for &(index, _) in results.values() {
        totals[index] += 1;
    }
    let declarations = targets.values().map(|modules| modules.len()).sum::<usize>();
    // Every result was validated as a unique declared operation above.
    totals[3] = declarations - results.len();
    let mut rendered = String::from("{\"schema\":1,\"kind\":\"mount-boot-result\",\"boot_id\":");
    write_quoted(&mut rendered, boot);
    write!(rendered,
        ",\"plan_sha256\":\"{digest}\",\"plan_semantic_sha256\":\"{}\",\"totals\":{{\"applied\":{},\"skipped\":{},\"failed\":{},\"unknown\":{}}},\"operations\":[",
        fingerprint(&targets), totals[0], totals[1], totals[2], totals[3],
    ).unwrap();
    let mut first = true;
    for (target, modules) in &targets {
        for module in modules {
            let (index, reason) = results
                .get(&(target.as_str(), module.as_str()))
                .copied()
                .unwrap_or((3, "not_observed"));
            let state = ["applied", "skipped", "failed", "unknown"][index];
            if !first {
                rendered.push(',');
            }
            first = false;
            rendered.push_str("{\"module\":");
            write_quoted(&mut rendered, module);
            rendered.push_str(",\"target\":");
            write_quoted(&mut rendered, target);
            write!(rendered, ",\"state\":\"{state}\",\"reason\":\"{reason}\"}}").unwrap();
        }
    }
    rendered.push_str("]}");
    Ok((rendered, totals[2] > 0 || totals[3] > 0))
}

fn run() -> Result<u8> {
    let mut args = env::args_os().skip(1);
    let mut paths = Vec::new();
    let mut boot = None;
    let mut positional = false;
    while let Some(arg) = args.next() {
        if !positional && arg == "--" {
            positional = true;
        } else if !positional && (arg == "--help" || arg == "-h") {
            println!("{USAGE}");
            return Ok(0);
        } else if !positional && arg == "--boot-id" && boot.is_none() {
            boot = Some(args.next().ok_or(USAGE)?);
        } else if !positional
            && boot.is_none()
            && arg.to_str().map_or(false, |s| s.starts_with("--boot-id="))
        {
            boot = arg
                .to_str()
                .and_then(|s| s.strip_prefix("--boot-id="))
                .map(Into::into);
        } else if (!positional && arg.to_string_lossy().starts_with('-')) || paths.len() == 2 {
            return Err(USAGE);
        } else {
            paths.push(arg);
        }
    }
    let [plan, observations] = paths.as_slice() else {
        return Err(USAGE);
    };
    let boot = boot.as_deref().and_then(|s| s.to_str()).ok_or(USAGE)?;
    let (report, incomplete) = evidence(
        &read_file(Path::new(plan), "plan")?,
        &read_file(Path::new(observations), "observations")?,
        boot,
    )?;
    println!("{report}");
    Ok(u8::from(incomplete))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("Cannot compare mount results: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_offline_report_preserves_unicode_order_and_totals() {
        let plan = r#"{"schema":1,"operations":[{"module":"d","target":"/synthetic/私 🐈"},{"module":"b","target":"/synthetic/a"},{"module":"a","target":"/synthetic/私 🐈"},{"module":"c","target":"/synthetic/z"}]}"#;
        let raw = r#"{"schema":1,"boot_id":"boot-test","plan_sha256":"75899dcc9cebef5a8e7c00338556e019c0caed5fe308e814d66b02083890b2ca","observations":[{"module":"a","target":"/synthetic/私 🐈","state":"applied","reason":"verified"},{"module":"c","target":"/synthetic/z","state":"failed","reason":"timeout"},{"module":"b","target":"/synthetic/a","state":"skipped","reason":"disabled"}]}"#;
        let (text, incomplete) = evidence(plan.as_bytes(), raw.as_bytes(), "boot-test").unwrap();
        assert!(incomplete);
        assert_eq!(
            text,
            concat!(
                r#"{"schema":1,"kind":"mount-boot-result","boot_id":"boot-test","plan_sha256":"75899dcc9cebef5a8e7c00338556e019c0caed5fe308e814d66b02083890b2ca","plan_semantic_sha256":"92c6b158d3d13d76eaf68eda9d4b78eff2be42bac1f891c9388fa2726ac20f2a","totals":{"applied":1,"skipped":1,"failed":1,"unknown":1},"operations":["#,
                r#"{"module":"b","target":"/synthetic/a","state":"skipped","reason":"disabled"},"#,
                r#"{"module":"c","target":"/synthetic/z","state":"failed","reason":"timeout"},"#,
                r#"{"module":"a","target":"/synthetic/私 🐈","state":"applied","reason":"verified"},"#,
                r#"{"module":"d","target":"/synthetic/私 🐈","state":"unknown","reason":"not_observed"}]}"#,
            )
        );
    }
}
