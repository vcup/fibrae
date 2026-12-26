//! Edit a commented KDL file while preserving its layout.
//!
//! The example uses a typed [`KdlAddress`] to target a property and a child
//! node, then appends a child. Comments, blank lines, and untouched nodes
//! keep their exact formatting.

use fibrae_config::{ConfigDocument, ConfigEdit, ConfigPath, Value};
use fibrae_kdl::{KdlAddress, KdlConfigDocument};

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let source =
    "// user settings\nserver port=8080 {\n  // keep this comment\n  host localhost\n}\n";
  let mut document = KdlConfigDocument::parse(source)?;
  document.apply(&[ConfigEdit::set(
    ConfigPath::keys(["server", "port"]),
    Value::Integer(9090),
  )])?;
  // A typed address reads a property or a child without ambiguity: the
  // property `port` lives on `server`, while `server.host` is a child node.
  let port = KdlAddress::property(["server"], "port");
  println!("server port = {:?}", document.read_address(&port)?);
  let host = KdlAddress::node("server").then_node("host");
  println!("server host = {:?}", document.read_address(&host)?);
  document.append_child_address(&KdlAddress::node("server"), "tls", &Value::Bool(true))?;
  println!("{}", document.render());
  Ok(())
}
