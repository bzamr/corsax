use super::*;

#[test]
fn parses_only_well_formed_service_entries() {
    assert_eq!(
        parse_service_entry("com.example.plugin|com.example.PluginService"),
        Some((
            "com.example.plugin".to_owned(),
            "com.example.PluginService".to_owned()
        ))
    );
    for invalid in [
        "",
        "com.example.plugin",
        "|com.example.PluginService",
        "com.example.plugin|",
        " com.example.plugin|com.example.PluginService",
        "com.example.plugin|com.example.PluginService|extra",
    ] {
        assert_eq!(parse_service_entry(invalid), None, "{invalid:?}");
    }
}

#[test]
fn finalize_is_deterministic_across_orderings_and_dedupes_case_insensitively() {
    let root = Path::new("/data/user/0/io.github.bzamr.corsax/files/plugins");
    let build = |order: [usize; 4]| {
        let all = [
            ServiceCandidate {
                id: "io.example.alpha".to_owned(),
                version: "1.0.0".to_owned(),
                package: "com.zeta.plugin".to_owned(),
                service_class: "com.zeta.PluginService".to_owned(),
            },
            ServiceCandidate {
                id: "io.example.Duplicate".to_owned(),
                version: "1.0.0".to_owned(),
                package: "com.b.plugin".to_owned(),
                service_class: "com.b.PluginService".to_owned(),
            },
            ServiceCandidate {
                id: "io.example.duplicate".to_owned(),
                version: "1.0.0".to_owned(),
                package: "com.a.plugin".to_owned(),
                service_class: "com.a.PluginService".to_owned(),
            },
            ServiceCandidate {
                id: "../unsafe".to_owned(),
                version: "1.0.0".to_owned(),
                package: "com.c.plugin".to_owned(),
                service_class: "com.c.PluginService".to_owned(),
            },
        ];
        order
            .into_iter()
            .map(|index| all[index].clone())
            .collect::<Vec<_>>()
    };

    let first = finalize_candidates(root, build([0, 1, 2, 3]));
    let second = finalize_candidates(root, build([3, 2, 0, 1]));
    assert_eq!(first, second);
    assert_eq!(first.len(), 2);

    assert_eq!(first[0].id, "io.example.alpha");
    assert_eq!(first[0].path, root.join("io.example.alpha"));
    assert_eq!(first[0].package, "com.zeta.plugin");

    // Case variants keep the lexicographically first package/service pair
    // (com.a.plugin), and the path is the required `<plugins>/<id>` folder.
    assert_eq!(first[1].id, "io.example.duplicate");
    assert_eq!(first[1].path, root.join("io.example.duplicate"));
    assert_eq!(first[1].package, "com.a.plugin");
    assert_eq!(first[1].service_class, "com.a.PluginService");
}
