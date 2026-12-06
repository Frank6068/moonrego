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

///|
test "facade lex tokenizes Rego snippet cleanly" {
  let res = @moonrego.lex("default allow := false")
  assert_eq(res.diagnostics.length(), 0)
  assert_eq(res.tokens.length(), 5)
}

///|
test "facade parse_module parses full Rego v1 policy" {
  let src =
    #|package authz
    #|default allow := false
    #|allow if {
    #|  input.role == "admin"
    #|}
  let res = @moonrego.parse_module(src)
  assert_true(res.is_ok())
  let m = res.value.unwrap()
  assert_eq(m.package_decl.path.to_rego(), "authz")
  assert_eq(m.rules.length(), 2)
}

///|
test "facade parse_query parses standalone query with mocking" {
  let res = @moonrego.parse_query(
    "data.authz.allow with input as {\"role\": \"admin\"}",
  )
  assert_true(res.is_ok())
  let body = res.value.unwrap()
  assert_eq(body.stmts.length(), 1)
  assert_eq(body.stmts[0].with_mods.length(), 1)
}

///|
test "facade parse_module reports accurate error span" {
  let res = @moonrego.parse_module("package authz\nallow {\n  true\n}")
  assert_eq(res.is_ok(), false)
  assert_eq(res.diagnostics[0].span.start_line, 2)
}

///|
test "facade check_module catches unsafe variable and cycle" {
  let m1 = @moonrego.parse_module("package p\nallow if { x != 1 }").value.unwrap()
  let c1 = @moonrego.check_module(m1)
  assert_eq(c1.is_ok(), false)

  let m2 = @moonrego.parse_module("package p\na if { b }\nb if { a }").value.unwrap()
  let c2 = @moonrego.check_module(m2)
  assert_eq(c2.is_ok(), false)
}

///|
test "facade Engine evaluates RBAC policy end-to-end with trace" {
  let src =
    #|package authz
    #|default allow := false
    #|allow if {
    #|  some r in input.roles
    #|  r == "admin"
    #|}
    #|allow if {
    #|  input.dept == "finance"
    #|  input.years >= 2
    #|  input.action != "delete"
    #|}
  let eng = @moonrego.new_engine().add_module(src)
  assert_true(eng.is_valid())
  let r1 = eng.eval_json(
    "data.authz.allow",
    "{\"roles\": [\"staff\"], \"dept\": \"finance\", \"years\": 3, \"action\": \"read\"}",
    "{}",
    trace=true,
  )
  assert_true(r1.is_ok())
  assert_eq(r1.value, Bool(true))
  assert_true(@moonrego.format_trace(r1.trace).contains("authz::allow"))

  let r2 = eng.eval_json(
    "data.authz.allow", "{\"roles\": [\"staff\"], \"dept\": \"finance\", \"years\": 3, \"action\": \"delete\"}",
    "{}",
  )
  assert_eq(r2.value, Bool(false))
}

///|
test "facade Engine::new().add_module().eval() works directly with Value API" {
  let src =
    #|package authz
    #|import rego.v1
    #|default allow := false
    #|allow if {
    #|  input.role == "admin"
    #|}
  let input = @moonrego.Value::Object([("role", @moonrego.Value::Str("admin"))])
  let data = @moonrego.Value::Object([])
  let res = @moonrego.Engine::new()
    .add_module(src)
    .eval("data.authz.allow", input, data)
  assert_true(res.is_ok())
  assert_eq(res.value, Bool(true))
}
