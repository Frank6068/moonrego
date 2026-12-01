///|
test "version returns non-empty semantic version" {
  assert_eq(@moonrego.version(), "0.1.0-dev")
}

///|
test "Value::is_truthy follows Rego semantics" {
  assert_eq(@moonrego.Value::Undefined.is_truthy(), false)
  assert_eq(@moonrego.Value::Bool(false).is_truthy(), false)
  assert_eq(@moonrego.Value::Bool(true).is_truthy(), true)
  assert_eq(@moonrego.Value::Null.is_truthy(), true)
  assert_eq(@moonrego.Value::Number(0.0).is_truthy(), true)
  assert_eq(@moonrego.Value::Str("").is_truthy(), true)
  assert_eq(@moonrego.Value::Array([]).is_truthy(), true)
}

///|
test "Value::to_repr formats nested Rego values deterministically" {
  let doc = @moonrego.Value::Object([
    ("role", @moonrego.Value::Str("admin")),
    ("allowed", @moonrego.Value::Bool(true)),
    (
      "scopes",
      @moonrego.Value::Set([
        @moonrego.Value::Str("read"),
        @moonrego.Value::Str("write"),
      ]),
    ),
  ])
  assert_eq(
    doc.to_repr(),
    "{\"role\": \"admin\", \"allowed\": true, \"scopes\": {\"read\", \"write\"}}",
  )
}
