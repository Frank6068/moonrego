///|
/// Entry point for the `moonrego` CLI demo runner.
/// Run with `moon run cmd/main` from the project root.
fn main {
  let sample = @lib.Value::Object([
    ("engine", @lib.Value::Str("moonrego")),
    ("version", @lib.Value::Str(@lib.version())),
    ("status", @lib.Value::Str("initialized")),
  ])
  println("moonrego CLI \{@lib.version()} -> \{sample.to_repr()}")
}
