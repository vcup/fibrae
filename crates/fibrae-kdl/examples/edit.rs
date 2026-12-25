//! Edit a commented KDL file while preserving its layout.
use fibrae_config::{ConfigDocument, ConfigEdit, ConfigPath, Value};
use fibrae_kdl::KdlConfigDocument;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let source =
    "// user settings\nserver {\n  // keep this comment\n  port 8080\n  host localhost\n}\n";
  let mut document = KdlConfigDocument::parse(source)?;
  document.apply(&[ConfigEdit::set(
    ConfigPath::keys(["server", "port"]),
    Value::Integer(9090),
  )])?;
  println!("{}", document.render());
  Ok(())
}
