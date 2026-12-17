// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use kasumi_support_report::json::{self, Value};
use sha2_const::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Read,
    path::Path,
};
use unicode_general_category::{get_general_category, GeneralCategory as G};

pub const BYTES: usize = 1024 * 1024;
pub const OPS: usize = 10_000;
pub type Plan = BTreeMap<String, BTreeSet<String>>;
pub type Result<T> = std::result::Result<T, &'static str>;

pub fn validate_module(module: &str) -> bool {
    module.len() <= 128
        && module
            .bytes()
            .next()
            .map_or(false, |b| b.is_ascii_alphanumeric())
        && module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_target(target: &str) -> bool {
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

pub fn parse(raw: &[u8]) -> Result<Plan> {
    if raw.len() > BYTES {
        return Err("plan exceeds 1 MiB");
    }
    let Value::Object(mut plan) = json::parse(raw).map_err(|_| "invalid UTF-8 JSON plan")? else {
        return Err("expected schema 1 and an operations array");
    };
    if plan.len() != 2 || !matches!(plan.get("schema"), Some(Value::Integer(1))) {
        return Err("expected schema 1 and an operations array");
    }
    let Some(Value::Array(ops)) = plan.remove("operations") else {
        return Err("expected schema 1 and an operations array");
    };
    if ops.len() > OPS {
        return Err("too many operations");
    }
    let mut targets = Plan::new();
    for row in ops {
        let Value::Object(fields) = row else {
            return Err("expected module and target");
        };
        if fields.len() != 2 {
            return Err("expected module and target");
        }
        // Reuse the parser's owned declarations rather than allocating a
        // second copy of every module and target (including escaped strings).
        let mut fields = fields.into_iter();
        let module = match fields.next() {
            Some((key, Value::String(s))) if key == "module" && validate_module(&s) => s,
            _ => {
                if let Some((key, Value::String(s))) = fields.next() {
                    if key == "module" && validate_module(&s) {
                        return Err("invalid absolute file target");
                    }
                }
                return Err("invalid module ID");
            }
        };
        let target = match fields.next() {
            Some((key, Value::String(s))) if key == "target" && validate_target(&s) => s,
            _ => return Err("invalid absolute file target"),
        };
        if !targets.entry(target).or_default().insert(module) {
            return Err("repeated module and target");
        }
    }
    Ok(targets)
}

pub fn fingerprint(plan: &Plan) -> String {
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
    hex(hash)
}

pub fn raw_digest(raw: &[u8]) -> String {
    hex(Sha256::new().update(raw))
}

fn hex(hash: Sha256) -> String {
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

fn use_ancestor_index(plan: &Plan) -> bool {
    // Large, deep plans perform many unsuccessful prefix lookups per
    // target. For small or shallow plans keep the allocation-free path.
    plan.len() >= 512
        && plan
            .keys()
            .take(32)
            .map(|target| target.bytes().filter(|&b| b == b'/').count())
            .sum::<usize>()
            >= 32 * 8
}

fn conflict_groups(plan: &Plan) -> Groups<'_> {
    let index: Option<HashMap<&str, &BTreeSet<String>>> = use_ancestor_index(plan).then(|| {
        plan.iter()
            .map(|(path, owners)| (path.as_str(), owners))
            .collect()
    });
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
            let owner = match &index {
                Some(index) => index.get(ancestor).copied(),
                None => plan.get(ancestor),
            };
            if let Some(parent) = owner {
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

pub fn write_quoted(encoded: &mut String, value: &str) {
    encoded.push('"');
    for c in value.chars() {
        match c {
            '"' => encoded.push_str("\\\""),
            '\\' => encoded.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => write!(encoded, "\\u{:04x}", u32::from(c)).unwrap(),
            _ => encoded.push(c),
        }
    }
    encoded.push('"');
}

pub fn quote(value: &str) -> String {
    let mut encoded = String::with_capacity(1);
    write_quoted(&mut encoded, value);
    encoded
}

pub fn array(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

fn write_array<T>(
    out: &mut String,
    values: impl IntoIterator<Item = T>,
    mut emit: impl FnMut(&mut String, T),
) {
    out.push('[');
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        emit(out, value);
    }
    out.push(']');
}

fn write_modules(out: &mut String, owners: &BTreeSet<String>) {
    write_array(out, owners, |out, owner| write_quoted(out, owner));
}

fn write_row(out: &mut String, target: &str, owners: &BTreeSet<String>) {
    out.push_str("{\"target\":");
    write_quoted(out, target);
    out.push_str(",\"modules\":");
    write_modules(out, owners);
    out.push('}');
}

fn write_descriptor(out: &mut String, (kind, target): (&str, &str)) {
    out.push_str("{\"kind\":");
    write_quoted(out, kind);
    out.push_str(",\"target\":");
    write_quoted(out, target);
    out.push('}');
}

fn declaration_delta(baseline: &Plan, current: &Plan) -> (usize, usize) {
    let (mut old_iter, mut new_iter) = (baseline.iter(), current.iter());
    let (mut old, mut new) = (old_iter.next(), new_iter.next());
    let (mut added, mut removed) = (0, 0);
    // Walk both sorted maps once. Only a shared target can share declarations.
    while let (Some((old_path, old_owners)), Some((new_path, new_owners))) = (old, new) {
        match old_path.cmp(new_path) {
            std::cmp::Ordering::Less => {
                removed += old_owners.len();
                old = old_iter.next();
            }
            std::cmp::Ordering::Greater => {
                added += new_owners.len();
                new = new_iter.next();
            }
            std::cmp::Ordering::Equal => {
                let shared = new_owners.intersection(old_owners).count();
                removed += old_owners.len() - shared;
                added += new_owners.len() - shared;
                old = old_iter.next();
                new = new_iter.next();
            }
        }
    }
    removed += old
        .into_iter()
        .chain(old_iter)
        .map(|(_, owners)| owners.len())
        .sum::<usize>();
    added += new
        .into_iter()
        .chain(new_iter)
        .map(|(_, owners)| owners.len())
        .sum::<usize>();
    (added, removed)
}

fn comparison(
    out: &mut String,
    baseline: &Plan,
    current: &Plan,
    groups: &Groups<'_>,
    regressions: bool,
) -> bool {
    let old = conflict_groups(baseline);
    let mut new = Vec::new();
    let mut resolved = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0;
    // Both maps are sorted by (kind, target). Merge their iterators instead
    // of allocating a union of keys and looking each key up again.
    let mut following = groups.iter().peekable();
    for (key, before) in &old {
        let (kind, target) = *key;
        while matches!(following.peek(), Some((after_key, _)) if *after_key < key) {
            let (&(kind, target), _) = following.next().expect("peeked group");
            new.push((kind, target));
        }
        if matches!(following.peek(), Some((after_key, _)) if *after_key == key) {
            let (_, after) = following.next().expect("peeked matching group");
            if before == after {
                unchanged += 1;
            } else {
                changed.push((kind, target));
            }
        } else {
            resolved.push((kind, target));
        }
    }
    new.extend(following.map(|(&(kind, target), _)| (kind, target)));
    let (added, removed) = declaration_delta(baseline, current);
    let equal = added == 0 && removed == 0;
    out.push_str(",\"comparison\":{\"new\":");
    write_array(out, new, write_descriptor);
    out.push_str(",\"resolved\":");
    write_array(out, resolved, write_descriptor);
    out.push_str(",\"changed\":");
    write_array(out, changed, write_descriptor);
    write!(out, ",\"unchanged\":{unchanged}}},\"declaration_delta\":{{\"added\":{added},\"removed\":{removed},\"equal\":{equal}}}").unwrap();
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
                Some((kind, path))
            } else {
                None
            }
        });
        out.push_str(",\"regressions\":");
        write_array(out, list, write_descriptor);
    }
    has_regression
}

pub fn report(plan: &Plan, baseline: Option<&Plan>, fail_on_regression: bool) -> (String, bool) {
    let groups = conflict_groups(plan);
    let verdict = if groups.is_empty() {
        "no_declared_conflicts"
    } else {
        "conflicts_found"
    };
    let operations = plan.values().map(BTreeSet::len).sum::<usize>();
    let mut out = format!("{{\"schema\":1,\"status\":\"{verdict}\",\"operation_count\":{operations},\"exact_conflicts\":");
    write_array(
        &mut out,
        groups.iter().filter(|((kind, _), _)| *kind == "exact"),
        |out, ((_, path), g)| write_row(out, path, g.owners),
    );
    out.push_str(",\"file_ancestor_conflicts\":");
    write_array(
        &mut out,
        groups
            .iter()
            .filter(|((kind, _), _)| *kind == "file_ancestor"),
        |out, ((_, path), g)| {
            out.push_str("{\"ancestor\":");
            write_quoted(out, path);
            out.push_str(",\"ancestor_modules\":");
            write_modules(out, g.owners);
            out.push_str(",\"descendants\":");
            write_array(out, &g.children, |out, (child, owners)| {
                write_row(out, child, owners)
            });
            out.push('}');
        },
    );
    write!(
        out,
        ",\"live_mounts\":\"not_inspected\",\"plan_semantic_sha256\":\"{}\"",
        fingerprint(plan)
    )
    .unwrap();
    let regression = baseline.map_or(false, |old| {
        comparison(&mut out, old, plan, &groups, fail_on_regression)
    });
    out.push('}');
    (
        out,
        if fail_on_regression {
            regression
        } else {
            !groups.is_empty()
        },
    )
}

fn bounded(input: impl Read, error: &'static str) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    input
        .take((BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| error)?;
    Ok(raw)
}

pub fn read(input: impl Read) -> Result<Plan> {
    parse(&bounded(input, "could not read plan")?)
}

pub fn read_file(path: &Path, label: &str) -> Result<Vec<u8>> {
    let (open, regular, metadata, read) = match label {
        "baseline" => (
            "could not open baseline plan",
            "expected a regular baseline plan file",
            "could not read baseline metadata",
            "could not read plan",
        ),
        "plan" => (
            "could not open plan",
            "expected a regular plan file",
            "could not read plan metadata",
            "could not read plan",
        ),
        _ => (
            "could not open observations",
            "expected a regular observations file",
            "could not read observations metadata",
            "could not read observations",
        ),
    };
    if !fs::metadata(path).map_err(|_| open)?.is_file() {
        return Err(regular);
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
    let file = options.open(path).map_err(|_| open)?;
    if !file.metadata().map_err(|_| metadata)?.is_file() {
        return Err(regular);
    }
    bounded(file, read)
}

#[cfg(test)]
mod ancestor_tests {
    use super::*;

    fn oracle(plan: &Plan) -> Groups<'_> {
        let mut output = Groups::new();
        for (child, owners) in plan {
            if owners.len() > 1 {
                output.insert(
                    ("exact", child),
                    Group {
                        owners,
                        children: BTreeMap::new(),
                    },
                );
            }
            // Independent slow reference: scan complete targets, not prefixes.
            let parent = plan
                .iter()
                .filter(|(candidate, _)| {
                    child
                        .strip_prefix(candidate.as_str())
                        .map_or(false, |tail| tail.starts_with('/'))
                })
                .max_by_key(|(path, _)| path.len());
            if let Some((path, parent_owners)) = parent {
                output
                    .entry(("file_ancestor", path))
                    .or_insert_with(|| Group {
                        owners: parent_owners,
                        children: BTreeMap::new(),
                    })
                    .children
                    .insert(child, owners);
            }
        }
        output
    }

    #[test]
    fn indexed_and_small_plans_match_nearest_file_reference() {
        let mut plan = Plan::new();
        let mut add = |target: String, owner: &str| {
            plan.entry(target).or_default().insert(owner.into());
        };
        for group in 0..190 {
            let root = format!("/fixture/a/b/c/d/e/f/g/h/{group:03}/私");
            add(root.clone(), "a");
            add(format!("{root}-not-a-child"), "b");
            add(format!("{root}/child"), "b");
            add(format!("{root}/child"), "c");
            add(format!("{root}/child/猫"), "a");
        }
        assert!(use_ancestor_index(&plan));
        assert!(conflict_groups(&plan) == oracle(&plan));
        let small = plan.into_iter().take(12).collect();
        assert!(!use_ancestor_index(&small));
        assert!(conflict_groups(&small) == oracle(&small));
    }
}

#[cfg(test)]
mod declaration_tests {
    use super::*;

    fn fixture(mask: u32) -> Plan {
        let mut plan = Plan::new();
        for (i, path) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            let choice = (mask >> (i * 3)) & 7;
            if choice == 0 {
                continue;
            }
            let owners = ["old", "new"]
                .iter()
                .enumerate()
                .filter(|(i, _)| choice & (1 << i) != 0)
                .map(|(_, name)| (*name).to_owned())
                .collect();
            plan.insert((*path).to_owned(), owners);
        }
        plan
    }

    fn flattened(plan: &Plan) -> BTreeSet<(&str, &str)> {
        plan.iter()
            .flat_map(|(path, owners)| {
                owners
                    .iter()
                    .map(move |owner| (path.as_str(), owner.as_str()))
            })
            .collect()
    }

    #[test]
    fn sorted_delta_matches_direct_set_difference_for_both_orders() {
        let mut seed = 21u32;
        for i in 0..4096 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let old = fixture(i);
            let new = fixture(seed >> 9);
            for (old, new) in [(&old, &new), (&new, &old)] {
                let old_flat = flattened(old);
                let new_flat = flattened(new);
                assert_eq!(
                    declaration_delta(old, new),
                    (
                        new_flat.difference(&old_flat).count(),
                        old_flat.difference(&new_flat).count()
                    )
                );
            }
        }
    }
}
