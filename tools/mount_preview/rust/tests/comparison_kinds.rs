// SPDX-License-Identifier: Apache-2.0
use kasumi_mount_preview::{parse, report, Plan};

fn plan(rows: &[(&str, &str)]) -> Plan {
    let input = rows
        .iter()
        .map(|(module, path)| format!(r#"{{"module":"{module}","target":"{path}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    parse(format!(r#"{{"schema":1,"operations":[{input}]}}"#).as_bytes()).unwrap()
}

#[test]
fn existing_comparison_keeps_exact_and_ancestor_groups_separate() {
    let old = plan(&[
        ("a", "/constant"),
        ("b", "/constant"),
        ("a", "/old"),
        ("b", "/old/child"),
        ("a", "/same"),
        ("b", "/same"),
    ]);
    let current = plan(&[
        ("a", "/constant"),
        ("b", "/constant"),
        ("a", "/same"),
        ("c", "/same"),
        ("b", "/same/child"),
        ("a", "/zero"),
        ("b", "/zero"),
    ]);
    let (json, regression) = report(&current, Some(&old), true);
    assert!(regression);
    for field in [
        r#""new":[{"kind":"exact","target":"/zero"},{"kind":"file_ancestor","target":"/same"}]"#,
        r#""resolved":[{"kind":"file_ancestor","target":"/old"}]"#,
        r#""changed":[{"kind":"exact","target":"/same"}]"#,
        r#""unchanged":1"#,
        r#""declaration_delta":{"added":4,"removed":3,"equal":false}"#,
        r#""regressions":[{"kind":"exact","target":"/same"},{"kind":"exact","target":"/zero"},{"kind":"file_ancestor","target":"/same"}]"#,
        r#""live_mounts":"not_inspected""#,
    ] {
        assert!(json.contains(field), "{field} absent from {json}");
    }
}

#[test]
fn unchanged_and_resolved_groups_do_not_fail_regression_only_mode() {
    let old = plan(&[
        ("a", "/same"),
        ("b", "/same"),
        ("a", "/old"),
        ("b", "/old/child"),
    ]);
    let current = plan(&[("a", "/same"), ("b", "/same")]);
    let (json, regression) = report(&current, Some(&old), true);
    assert!(!regression);
    for field in [
        r#""status":"conflicts_found""#,
        r#""new":[]"#,
        r#""resolved":[{"kind":"file_ancestor","target":"/old"}]"#,
        r#""changed":[]"#,
        r#""regressions":[]"#,
    ] {
        assert!(json.contains(field), "{field} absent from {json}");
    }
    assert!(report(&current, Some(&old), false).1);
}

#[test]
fn either_empty_conflict_map_is_still_supported() {
    let empty = plan(&[]);
    let bad = plan(&[("a", "/same"), ("b", "/same")]);
    assert!(report(&bad, Some(&empty), true).1);
    assert!(!report(&empty, Some(&bad), true).1);
    assert!(!report(&empty, Some(&empty), true).1);
}
