use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn shows_hello_world() -> Result<(), String> {
    let mut app = Headless::start(EngineConfig::new(Root::of::<corsax::Root>()))
        .map_err(|error| error.to_string())?;

    app.wait_for("Hello, World!")?;
    assert!(
        app.screen().texts().contains(&"Hello, World!"),
        "expected the app to show `Hello, World!`"
    );

    Ok(())
}
