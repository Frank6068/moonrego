///|
test "Value::deep_eq handles sets and objects independent of order" {
  let s1 = @value.Value::Set([
    @value.Value::Number(2.0),
    @value.Value::Number(1.0),
  ])
  let s2 = @value.Value::Set([
    @value.Value::Number(1.0),
    @value.Value::Number(2.0),
    @value.Value::Number(1.0),
  ])
  assert_true(s1.deep_eq(s2))
  let o1 = @value.Value::Object([
    ("b", @value.Value::Number(2.0)),
    ("a", @value.Value::Number(1.0)),
  ])
  let o2 = @value.Value::Object([
    ("a", @value.Value::Number(1.0)),
    ("b", @value.Value::Number(2.0)),
  ])
  assert_true(o1.deep_eq(o2))
}

///|
test "Value::compare_val orders strings lexicographically (not shortlex)" {
  assert_true(@value.Value::Str("aa").compare_val(Str("z")) < 0)
  assert_true(
    @value.Value::Str("high risk: rce").compare_val(Str("missing_auth")) < 0,
  )
  assert_true(@value.Value::Str("roles").compare_val(Str("user")) < 0)
}

///|
test "Value::compare_val enforces Rego cross-type rank order" {
  assert_true(@value.Value::Undefined.compare_val(Null) < 0)
  assert_true(@value.Value::Null.compare_val(Bool(false)) < 0)
  assert_true(@value.Value::Bool(true).compare_val(Number(0.0)) < 0)
  assert_true(@value.Value::Number(100.0).compare_val(Str("a")) < 0)
  assert_true(@value.Value::Str("z").compare_val(Array([])) < 0)
  assert_true(@value.Value::Array([]).compare_val(Object([])) < 0)
  assert_true(@value.Value::Object([]).compare_val(Set([])) < 0)
}

///|
test "Value::make_set deduplicates and sorts canonically" {
  let s = @value.Value::make_set([
    @value.Value::Str("b"),
    @value.Value::Str("a"),
    @value.Value::Str("b"),
    @value.Value::Number(1.0),
  ])
  assert_eq(s.to_repr(), "{1, \"a\", \"b\"}")
}

///|
test "set_union, set_intersection, and set_diff follow set algebra" {
  let a = [
    @value.Value::Number(1.0),
    @value.Value::Number(2.0),
    @value.Value::Number(3.0),
  ]
  let b = [
    @value.Value::Number(2.0),
    @value.Value::Number(3.0),
    @value.Value::Number(4.0),
  ]
  assert_eq(@value.set_union(a, b).to_repr(), "{1, 2, 3, 4}")
  assert_eq(@value.set_intersection(a, b).to_repr(), "{2, 3}")
  assert_eq(@value.set_diff(a, b).to_repr(), "{1}")
}

///|
test "Value::parse_json and to_json_string round-trip cleanly" {
  let res = @value.Value::parse_json(
    "{\"user\": {\"name\": \"alice\", \"years\": 3}, \"roles\": [\"admin\"]}",
  )
  assert_true(res is Ok(_))
  let val = res.unwrap()
  assert_eq(val.type_name(), "object")
  assert_eq(
    val.to_json_string(),
    "{\"roles\": [\"admin\"], \"user\": {\"name\": \"alice\", \"years\": 3}}",
  )
}

///|
test "Value::to_json_string escapes quotes, backslashes, and newlines" {
  let s = @value.Value::Str("a\"b\\c\nd")
  assert_eq(s.to_json_string(), "\"a\\\"b\\\\c\\nd\"")
}

///|
test "Value::parse_json returns Err on malformed JSON" {
  let res = @value.Value::parse_json("{invalid}")
  assert_true(res is Err(_))
}

///|
test "Value::object_get and object_with lookup and update keys" {
  let obj = @value.Value::Object([("k", @value.Value::Str("v1"))])
  assert_eq(obj.object_get("k"), Some(@value.Value::Str("v1")))
  assert_eq(obj.object_get("missing"), None)
  let updated = @value.Value::Object(
    @value.object_with(
      [("k", @value.Value::Str("v1"))],
      "k",
      @value.Value::Str("v2"),
    ),
  )
  assert_eq(updated.object_get("k"), Some(@value.Value::Str("v2")))
}

///|
test "Value::type_name covers all variants" {
  assert_eq(@value.Value::Undefined.type_name(), "undefined")
  assert_eq(@value.Value::Null.type_name(), "null")
  assert_eq(@value.Value::Bool(true).type_name(), "boolean")
  assert_eq(@value.Value::Number(1.0).type_name(), "number")
  assert_eq(@value.Value::Str("x").type_name(), "string")
  assert_eq(@value.Value::Array([]).type_name(), "array")
  assert_eq(@value.Value::Set([]).type_name(), "set")
  assert_eq(@value.Value::Object([]).type_name(), "object")
}
