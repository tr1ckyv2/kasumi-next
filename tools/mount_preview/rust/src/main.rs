// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use kasumi_support_report::json::{self, Value};
use sha2_const::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};
use unicode_general_category::{get_general_category, GeneralCategory as G};

const BYTES: usize = 1024 * 1024;
const OPS: usize = 10_000;
const USAGE: &str =
    "Usage: kasumi-mount-preview [--baseline PLAN] [--fail-on-regression] < current.json";

type Plan = BTreeMap<String, BTreeSet<String>>;
type Result<T> = std::result::Result<T, &'static str>;

fn validate_module(module: &str) -> bool {
    module.len() <= 128
        && module
            .bytes()
            .next()
            .map_or(false, |b| b.is_ascii_alphanumeric())
        && module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_target(target: &str) -> bool {
    let Some(path) = target.strip_prefix('/') else {
        return false;
    };
    if target.len() > 4095 || target.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    if !target.is_ascii()
        && target.chars().any(|c| {
            matches!(
                get_general_category(c),
                G::Control | G::Format | G::Surrogate | G::PrivateUse | G::Unassigned
            )
        })
    {
        return false;
    }
    let mut parts = path.split('/');
    parts.clone().count() <= 128 && parts.all(|c| !matches!(c, "" | "." | ".."))
}

fn parse(raw: &[u8]) -> Result<Plan> {
    if raw.len() > BYTES {
        return Err("plan exceeds 1 MiB");
    }
    let value = json::parse(raw).map_err(|_| "invalid UTF-8 JSON plan")?;
    let plan = value
        .object()
        .map_err(|_| "expected schema 1 and an operations array")?;
    if plan.len() != 2 || !matches!(plan.get("schema"), Some(Value::Integer(1))) {
        return Err("expected schema 1 and an operations array");
    }
    let ops = plan
        .get("operations")
        .and_then(|v| v.array().ok())
        .ok_or("expected schema 1 and an operations array")?;
    if ops.len() > OPS {
        return Err("too many operations");
    }
    let mut targets = Plan::new();
    for row in ops {
        let fields = row.object().map_err(|_| "expected module and target")?;
        if fields.len() != 2 {
            return Err("expected module and target");
        }
        let text = |key| fields.get(key).and_then(|v| v.string().ok());
        let module = text("module")
            .filter(|s| validate_module(s))
            .ok_or("invalid module ID")?;
        let target = text("target")
            .filter(|s| validate_target(s))
            .ok_or("invalid absolute file target")?;
        if !targets
            .entry(target.to_owned())
            .or_default()
            .insert(module.to_owned())
        {
            return Err("repeated module and target");
        }
    }
    Ok(targets)
}

fn fingerprint(plan: &Plan) -> String {
    let mut hash = Sha256::new().update(b"kasumi-mount-plan-schema-1\0");
    for (target, modules) in plan {
        for module in modules {
            hash = hash
                .update(target.as_bytes())
                .update(b"\0")
                .update(module.as_bytes())
                .update(b"\0");
        }
    }
    hash.finalize()
        .iter()
        .fold(String::with_capacity(64), |mut hex, b| {
            write!(hex, "{b:02x}").unwrap();
            hex
        })
}

#[derive(PartialEq, Eq)]
struct Group<'a> {
    owners: &'a BTreeSet<String>,
    children: BTreeMap<&'a str, &'a BTreeSet<String>>,
}

type Groups<'a> = BTreeMap<(&'static str, &'a str), Group<'a>>;

fn conflict_groups(plan: &Plan) -> Groups<'_> {
    let mut groups = Groups::new();
    for (target, owners) in plan {
        if owners.len() > 1 {
            groups.insert(
                ("exact", target.as_str()),
                Group {
                    owners,
                    children: BTreeMap::new(),
                },
            );
        }
        for (position, _) in target.rmatch_indices('/') {
            if position == 0 {
                break;
            }
            let ancestor = &target[..position];
            if let Some(parent) = plan.get(ancestor) {
                groups
                    .entry(("file_ancestor", ancestor))
                    .or_insert_with(|| Group {
                        owners: parent,
                        children: BTreeMap::new(),
                    })
                    .children
                    .insert(target, owners);
                break;
            }
        }
    }
    groups
}

fn quote(value: &str) -> String {
    let mut encoded = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => encoded.push_str("\\\""),
            '\\' => encoded.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => write!(encoded, "\\u{:04x}", u32::from(c)).unwrap(),
            _ => encoded.push(c),
        }
    }
    encoded.push('"');
    encoded
}

fn array(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

fn modules(owners: &BTreeSet<String>) -> String {
    array(owners.iter().map(|owner| quote(owner)))
}

fn row(target: &str, owners: &BTreeSet<String>) -> String {
    format!(
        "{{\"target\":{},\"modules\":{}}}",
        quote(target),
        modules(owners)
    )
}

fn descriptor(kind: &str, target: &str) -> String {
    format!("{{\"kind\":{},\"target\":{}}}", quote(kind), quote(target))
}

fn comparison(
    baseline: &Plan,
    current: &Plan,
    groups: &Groups<'_>,
    regressions: bool,
) -> (String, bool) {
    let old = conflict_groups(baseline);
    let keys = old
        .keys()
        .chain(groups.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    let mut new = Vec::new();
    let mut resolved = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0;
    for key @ (kind, target) in keys {
        match (old.get(&key), groups.get(&key)) {
            (None, Some(_)) => new.push(descriptor(kind, target)),
            (Some(_), None) => resolved.push(descriptor(kind, target)),
            (Some(before), Some(after)) if before != after => {
                changed.push(descriptor(kind, target))
            }
            (Some(_), Some(_)) => unchanged += 1,
            _ => (),
        }
    }
    let shared: usize = current
        .iter()
        .map(|(p, set)| {
            baseline
                .get(p)
                .map_or(0, |old| set.intersection(old).count())
        })
        .sum();
    let added = current.values().map(BTreeSet::len).sum::<usize>() - shared;
    let removed = baseline.values().map(BTreeSet::len).sum::<usize>() - shared;
    let equal = added == 0 && removed == 0;
    let mut out = format!(",\"comparison\":{{\"new\":{},\"resolved\":{},\"changed\":{},\"unchanged\":{unchanged}}},\"declaration_delta\":{{\"added\":{added},\"removed\":{removed},\"equal\":{equal}}}", array(new), array(resolved), array(changed));
    let mut has_regression = false;
    if regressions {
        let absent = |path: &str, owners: &BTreeSet<String>| {
            owners
                .iter()
                .any(|owner| baseline.get(path).map_or(true, |set| !set.contains(owner)))
        };
        let list = groups.iter().filter_map(|(&(kind, path), group)| {
            if absent(path, group.owners)
                || group
                    .children
                    .iter()
                    .any(|(child, owners)| absent(child, owners))
            {
                has_regression = true;
                Some(descriptor(kind, path))
            } else {
                None
            }
        });
        write!(out, ",\"regressions\":{}", array(list)).unwrap();
    }
    (out, has_regression)
}

fn report(plan: &Plan, baseline: Option<&Plan>, fail_on_regression: bool) -> (String, bool) {
    let groups = conflict_groups(plan);
    let verdict = if groups.is_empty() {
        "no_declared_conflicts"
    } else {
        "conflicts_found"
    };
    let exact = array(
        groups
            .iter()
            .filter(|((kind, _), _)| *kind == "exact")
            .map(|((_, path), g)| row(path, g.owners)),
    );
    let ancestors = array(
        groups
            .iter()
            .filter(|((kind, _), _)| *kind == "file_ancestor")
            .map(|((_, path), g)| {
                format!(
                    "{{\"ancestor\":{},\"ancestor_modules\":{},\"descendants\":{}}}",
                    quote(path),
                    modules(g.owners),
                    array(g.children.iter().map(|(child, owners)| row(child, owners)))
                )
            }),
    );
    let (extra, regression) = baseline.map_or_else(
        || (String::new(), false),
        |old| comparison(old, plan, &groups, fail_on_regression),
    );
    let operations = plan.values().map(BTreeSet::len).sum::<usize>();
    (format!("{{\"schema\":1,\"status\":\"{verdict}\",\"operation_count\":{operations},\"exact_conflicts\":{exact},\"file_ancestor_conflicts\":{ancestors},\"live_mounts\":\"not_inspected\",\"plan_semantic_sha256\":\"{}\"{extra}}}", fingerprint(plan)),
        if fail_on_regression { regression } else { !groups.is_empty() })
}

fn read(mut input: impl Read) -> Result<Plan> {
    let mut raw = Vec::new();
    input
        .by_ref()
        .take((BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "could not read plan")?;
    parse(&raw)
}

fn baseline(path: &Path) -> Result<Plan> {
    if !fs::metadata(path)
        .map_err(|_| "could not open baseline plan")?
        .is_file()
    {
        return Err("expected a regular baseline plan file");
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // Linux x86-64 and arm64 (including Android) share asm-generic
    // O_NONBLOCK. Check the opened descriptor again below to reject a
    // path replaced with a FIFO between stat and open without waiting.
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NONBLOCK_ASM_GENERIC: i32 = 0o4000;
        options.custom_flags(O_NONBLOCK_ASM_GENERIC);
    }
    let file = options
        .open(path)
        .map_err(|_| "could not open baseline plan")?;
    if !file
        .metadata()
        .map_err(|_| "could not read baseline metadata")?
        .is_file()
    {
        return Err("expected a regular baseline plan file");
    }
    read(file)
}

fn execute() -> Result<u8> {
    let mut old_path: Option<PathBuf> = None;
    let mut fail = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" {
            println!("{USAGE}");
            return Ok(0);
        } else if arg == "--baseline" && old_path.is_none() {
            old_path = Some(args.next().ok_or(USAGE)?.into());
        } else if arg == "--fail-on-regression" && !fail {
            fail = true;
        } else {
            return Err(USAGE);
        }
    }
    if fail && old_path.is_none() {
        return Err(USAGE);
    }
    let diagnostic = |message, stage| {
        let input = if old_path.is_some() {
            format!(",\"input\":\"{stage}\"")
        } else {
            String::new()
        };
        println!("{{\"schema\":1,\"status\":\"invalid_plan\",\"error\":{},\"live_mounts\":\"not_inspected\"{input}}}", quote(message));
        2
    };
    let old = match old_path.as_deref().map(baseline).transpose() {
        Ok(old) => old,
        Err(e) => return Ok(diagnostic(e, "baseline")),
    };
    let plan = match read(io::stdin().lock()) {
        Ok(plan) => plan,
        Err(e) => return Ok(diagnostic(e, "current")),
    };
    let (json, findings) = report(&plan, old.as_ref(), fail);
    println!("{json}");
    Ok(u8::from(findings))
}

fn main() -> ExitCode {
    match execute() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
