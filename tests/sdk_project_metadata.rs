//! budlum.toml refuses empty, oversized, control-bearing or path-like
//! project metadata on load and on save.

use budlum_core::sdk::BudlumToml;

#[test]
fn sdk_budlum_toml_refuses_empty_or_control_char_project_metadata() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("budlum.toml");

    let empty_name = BudlumToml::default_template("");
    assert!(
        empty_name.save(&path).is_err(),
        "saving budlum.toml with an empty project.name must be refused"
    );

    std::fs::write(
        &path,
        "[project]\nname = \"bad\\u0000name\"\nversion = \"\"\n",
    )
    .expect("write malformed toml");
    assert!(
        BudlumToml::load(&path).is_err(),
        "loading budlum.toml with control chars or empty version must be refused"
    );
}
