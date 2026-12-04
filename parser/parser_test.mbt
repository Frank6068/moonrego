///|
fn must_parse_module(src : String) -> @ast.Module raise {
  let res = @parser.parse_module(src)
  assert_true(res.is_ok())
  res.value.unwrap()
}

///|
fn must_parse_query(src : String) -> @ast.Body raise {
  let res = @parser.parse_query(src)
  assert_true(res.is_ok())
  res.value.unwrap()
}

///|
test "parse minimal package declaration" {
  let m = must_parse_module("package authz")
  assert_eq(m.package_decl.path.to_rego(), "authz")
  assert_eq(m.imports.length(), 0)
  assert_eq(m.rules.length(), 0)
}

///|
test "parse dotted and bracketed package paths" {
  let m = must_parse_module("package app.rbac[\"v1-beta\"].policy")
  assert_eq(m.package_decl.path.to_rego(), "app.rbac[\"v1-beta\"].policy")
}

///|
test "parse imports with aliases and keyword segments" {
  let src =
    #|package authz
    #|import rego.v1
    #|import future.keywords.in
    #|import future.keywords.if
    #|import future.keywords.contains
    #|import future.keywords.every
    #|import data.roles as r
  let m = must_parse_module(src)
  assert_eq(m.imports.length(), 6)
  assert_eq(m.imports[0].path.to_rego(), "rego.v1")
  assert_eq(m.imports[1].path.to_rego(), "future.keywords.in")
  assert_eq(m.imports[5].path.to_rego(), "data.roles")
  assert_eq(m.imports[5].alias_name, Some("r"))
}

///|
test "parse default rules with := and = and dotted ref head" {
  let src =
    #|package p
    #|default allow := false
    #|default tier = "free"
    #|default a.b.c := 0
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 3)
  assert_true(m.rules[0].kind is Default(Bool(false, _)))
  assert_true(m.rules[1].kind is Default(Str("free", _)))
  assert_eq(m.rules[2].head.to_rego(), "a.b.c")
  assert_true(m.rules[2].kind is Default(Number(0.0, "0", _)))
}

///|
test "parse complete rule with braced if body" {
  let src =
    #|package authz
    #|allow if {
    #|  input.user == "alice"
    #|  input.method == "GET"
    #|}
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 1)
  assert_eq(m.rules[0].head.to_rego(), "allow")
  assert_true(m.rules[0].kind is Complete(None))
  let body = m.rules[0].body.unwrap()
  assert_eq(body.stmts.length(), 2)
  assert_eq(body.stmts[0].to_rego(), "(input.user == \"alice\")")
}

///|
test "parse Rego v1 single-expression if body without braces" {
  let src =
    #|package authz
    #|allow if input.user.is_admin
    #|score := 100 if input.vip
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 2)
  assert_eq(m.rules[0].body.unwrap().stmts.length(), 1)
  assert_eq(m.rules[0].body.unwrap().stmts[0].to_rego(), "input.user.is_admin")
  assert_true(m.rules[1].kind is Complete(Some(Number(100.0, "100", _))))
}

///|
test "parse unconditional complete rules with := and =" {
  let src =
    #|package p
    #|pi := 3.14
    #|greeting = "hi"
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 2)
  assert_true(m.rules[0].kind is Complete(Some(Number(3.14, "3.14", _))))
  assert_eq(m.rules[0].body, None)
  assert_true(m.rules[1].kind is Complete(Some(Str("hi", _))))
}

///|
test "parse partial set rules with contains" {
  let src =
    #|package p
    #|deny contains "always"
    #|deny contains msg if {
    #|  input.blocked
    #|  msg := "blocked"
    #|}
    #|audit.warnings contains w if w := input.warn
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 3)
  assert_true(m.rules[0].kind is PartialSet(Str("always", _)))
  assert_eq(m.rules[0].body, None)
  assert_true(m.rules[1].kind is PartialSet(Var("msg", _)))
  assert_eq(m.rules[1].body.unwrap().stmts.length(), 2)
  assert_eq(m.rules[2].head.to_rego(), "audit.warnings")
}

///|
test "parse partial object rules including ref heads" {
  let src =
    #|package p
    #|headers["x-user"] := input.user
    #|config.limits[tier] := cap if {
    #|  some tier, cap in input.tiers
    #|}
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 2)
  assert_eq(m.rules[0].head.to_rego(), "headers")
  assert_true(m.rules[0].kind is PartialObject(Str("x-user", _), Ref(_)))
  assert_eq(m.rules[1].head.to_rego(), "config.limits")
  assert_true(m.rules[1].kind is PartialObject(Var("tier", _), Var("cap", _)))
}

///|
test "parse function rules with value, body, and pattern params" {
  let src =
    #|package p
    #|add(a, b) := a + b
    #|is_admin(user) if {
    #|  user.role == "admin"
    #|}
    #|double(x) := y if {
    #|  y := x * 2
    #|}
    #|first([x, _]) := x
    #|extract_role({"role": r}) := r
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 5)
  assert_true(m.rules[0].kind is Function([Var("a", _), Var("b", _)], Some(_)))
  assert_true(m.rules[1].kind is Function([Var("user", _)], None))
  assert_true(m.rules[2].kind is Function([Var("x", _)], Some(Var("y", _))))
  assert_true(m.rules[3].kind is Function([Array(_, _)], Some(Var("x", _))))
  assert_true(m.rules[4].kind is Function([Object(_, _)], Some(Var("r", _))))
}

///|
test "parse chained else branches on complete and function rules" {
  let src =
    #|package p
    #|tier := "gold" if {
    #|  input.points >= 1000
    #|} else := "silver" if {
    #|  input.points >= 500
    #|} else := "bronze"
    #|
    #|grade(s) := "A" if {
    #|  s >= 90
    #|} else := "B" if {
    #|  s >= 80
    #|} else := "C"
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 2)
  assert_eq(m.rules[0].else_branches.length(), 2)
  assert_true(m.rules[0].else_branches[0].value is Some(Str("silver", _)))
  assert_true(m.rules[0].else_branches[0].body is Some(_))
  assert_true(m.rules[0].else_branches[1].value is Some(Str("bronze", _)))
  assert_eq(m.rules[0].else_branches[1].body, None)
  assert_eq(m.rules[1].else_branches.length(), 2)
}

///|
test "parse some variable declarations and some..in iterations" {
  let src =
    #|package p
    #|r if {
    #|  some x
    #|  some a, b, c
    #|  some role in input.roles
    #|  some k, v in input.headers
    #|}
  let m = must_parse_module(src)
  let stmts = m.rules[0].body.unwrap().stmts
  assert_eq(stmts.length(), 4)
  assert_eq(stmts[0].to_rego(), "some x")
  assert_eq(stmts[1].to_rego(), "some a, b, c")
  assert_eq(stmts[2].to_rego(), "some role in input.roles")
  assert_eq(stmts[3].to_rego(), "some k, v in input.headers")
}

///|
test "parse every quantifier with single and key-value binders" {
  let src =
    #|package p
    #|all_safe if {
    #|  every c in input.containers {
    #|    not c.privileged
    #|  }
    #|  every idx, port in input.ports {
    #|    port >= 1024
    #|    idx >= 0
    #|  }
    #|}
  let m = must_parse_module(src)
  let stmts = m.rules[0].body.unwrap().stmts
  assert_eq(stmts.length(), 2)
  assert_true(stmts[0].kind is Every(None, Var("c", _), Ref(_), _))
  assert_true(stmts[1].kind is Every(Some(Var("idx", _)), Var("port", _), _, _))
}

///|
test "parse negation and chained with modifiers" {
  let src =
    #|package p
    #|test_admin if {
    #|  allow with input as {"role": "admin"} with data.roles as ["admin"]
    #|  not allow with input as {"role": "guest"}
    #|}
  let m = must_parse_module(src)
  let stmts = m.rules[0].body.unwrap().stmts
  assert_eq(stmts.length(), 2)
  assert_eq(stmts[0].with_mods.length(), 2)
  assert_eq(stmts[0].with_mods[0].target.to_rego(), "input")
  assert_eq(stmts[0].with_mods[1].target.to_rego(), "data.roles")
  assert_true(stmts[1].kind is NotStmt(Var("allow", _)))
  assert_eq(stmts[1].with_mods.length(), 1)
}

///|
test "parse arithmetic, set, comparison, and unary operator precedence" {
  let body = must_parse_query(
    "x := 1 + 2 * 3 - 4 / 2 % 2; y := a | b & c; z := -x",
  )
  assert_eq(body.stmts.length(), 3)
  assert_eq(body.stmts[0].to_rego(), "(x := ((1 + (2 * 3)) - ((4 / 2) % 2)))")
  assert_eq(body.stmts[1].to_rego(), "(y := (a | (b & c)))")
  assert_eq(body.stmts[2].to_rego(), "(z := -x)")
}

///|
test "parse parentheses override precedence and nested unary negation" {
  let body = must_parse_query("x := (1 + 2) * -(3 - 4)")
  assert_eq(body.stmts.length(), 1)
  assert_eq(body.stmts[0].to_rego(), "(x := ((1 + 2) * -(3 - 4)))")
}

///|
test "parse membership in and key-value in expressions" {
  let body = must_parse_query(
    "\"admin\" in input.roles; \"k\", \"v\" in input.map",
  )
  assert_eq(body.stmts.length(), 2)
  assert_eq(body.stmts[0].to_rego(), "(\"admin\" in input.roles)")
  assert_eq(body.stmts[1].to_rego(), "(\"k\", \"v\" in input.map)")
}

///|
test "parse empty and non-empty arrays, objects, and sets with trailing commas" {
  let body = must_parse_query(
    "a := []; b := [1, 2,]; c := {}; d := {\"k\": 1,}; e := set(); f := {1, 2,}",
  )
  assert_eq(body.stmts.length(), 6)
  assert_eq(body.stmts[0].to_rego(), "(a := [])")
  assert_eq(body.stmts[1].to_rego(), "(b := [1, 2])")
  assert_eq(body.stmts[2].to_rego(), "(c := {})")
  assert_eq(body.stmts[3].to_rego(), "(d := {\"k\": 1})")
  assert_eq(body.stmts[4].to_rego(), "(e := set())")
  assert_eq(body.stmts[5].to_rego(), "(f := {1, 2})")
}

///|
test "parse array, set, and object comprehensions" {
  let src =
    #|package p
    #|doubled := [x * 2 | some x in input.nums; x > 0]
    #|admins := {u.name | some u in input.users; u.role == "admin"}
    #|by_id := {u.id: u.name | some u in input.users}
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 3)
  assert_true(m.rules[0].kind is Complete(Some(ArrayComp(_, _, _))))
  assert_true(m.rules[1].kind is Complete(Some(SetComp(_, _, _))))
  assert_true(m.rules[2].kind is Complete(Some(ObjectComp(_, _, _, _))))
}

///|
test "parse set union inside parenthesized comprehension term" {
  let body = must_parse_query("xs := [(a | b) | a := {1}; b := {2}]")
  assert_eq(body.stmts.length(), 1)
  assert_true(
    body.stmts[0].kind is ExprStmt(Binary(Assign, _, ArrayComp(_, _, _), _)),
  )
}

///|
test "parse namespaced builtin calls, call result indexing, and keyword dot fields" {
  let body = must_parse_query(
    "strings.startswith(input.path, \"/api\"); split(s, \",\")[0]; obj.default; cfg.in",
  )
  assert_eq(body.stmts.length(), 4)
  assert_true(body.stmts[0].kind is ExprStmt(Call(_, _, _)))
  assert_true(
    body.stmts[1].kind is ExprStmt(Index(Call(_, _, _), Number(0.0, "0", _), _)),
  )
  assert_eq(body.stmts[2].to_rego(), "obj.default")
  assert_eq(body.stmts[3].to_rego(), "cfg.in")
}

///|
test "parse newline separates unary minus and array literal from previous stmt" {
  let src =
    #|package p
    #|r if {
    #|  a
    #|  -1 == x
    #|  b
    #|  [1, 2] == y
    #|}
  let m = must_parse_module(src)
  let stmts = m.rules[0].body.unwrap().stmts
  assert_eq(stmts.length(), 4)
  assert_eq(stmts[0].to_rego(), "a")
  assert_eq(stmts[1].to_rego(), "(-1 == x)")
  assert_eq(stmts[2].to_rego(), "b")
  assert_eq(stmts[3].to_rego(), "([1, 2] == y)")
}

///|
test "parse multiline expressions inside delimiters" {
  let src =
    #|package p
    #|total := (
    #|  1 +
    #|  2 -
    #|  3
    #|)
    #|items := [
    #|  "a",
    #|  "b",
    #|]
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 2)
  assert_eq(m.rules[0].head.to_rego(), "total")
  assert_true(
    m.rules[1].kind is Complete(Some(Array([Str("a", _), Str("b", _)], _))),
  )
}

///|
test "parse real-world Kubernetes deployment compliance policy" {
  let src =
    #|package k8s.admission
    #|
    #|import data.k8s.trusted_registries as registries
    #|
    #|default allow := false
    #|
    #|allow if {
    #|  count(deny) == 0
    #|}
    #|
    #|deny contains msg if {
    #|  input.kind == "Deployment"
    #|  some c in input.spec.template.spec.containers
    #|  c.securityContext.privileged == true
    #|  msg := sprintf("container %s must not run privileged", [c.name])
    #|}
    #|
    #|deny contains msg if {
    #|  input.kind == "Deployment"
    #|  some c in input.spec.template.spec.containers
    #|  not image_from_trusted_registry(c.image)
    #|  msg := sprintf("untrusted image: %s", [c.image])
    #|}
    #|
    #|image_from_trusted_registry(img) if {
    #|  some prefix in registries
    #|  startswith(img, prefix)
    #|}
  let m = must_parse_module(src)
  assert_eq(m.package_decl.path.to_rego(), "k8s.admission")
  assert_eq(m.imports.length(), 1)
  assert_eq(m.rules.length(), 5)
}

///|
test "parse real-world API gateway ABAC policy" {
  let src =
    #|package gateway.abac
    #|
    #|default decision := {"allow": false, "reason": "default deny"}
    #|
    #|decision := {"allow": true, "reason": "admin bypass"} if {
    #|  "admin" in input.jwt.roles
    #|} else := {"allow": true, "reason": "owner read"} if {
    #|  input.method == "GET"
    #|  input.jwt.sub == input.resource.owner
    #|  not input.resource.archived
    #|} else := {"allow": false, "reason": "forbidden"}
  let m = must_parse_module(src)
  assert_eq(m.rules.length(), 2)
  assert_eq(m.rules[1].else_branches.length(), 2)
}

///|
test "parse error: missing package declaration" {
  let res = @parser.parse_module("allow := true")
  assert_eq(res.is_ok(), false)
  assert_eq(res.diagnostics[0].phase, "parser")
  assert_eq(res.diagnostics[0].span.start_line, 1)
  assert_true(res.diagnostics[0].message.contains("package"))
}

///|
test "parse error: legacy Rego v0 rule body without explicit if" {
  let src =
    #|package p
    #|allow {
    #|  input.admin
    #|}
  let res = @parser.parse_module(src)
  assert_eq(res.is_ok(), false)
  assert_eq(res.diagnostics[0].span.start_line, 2)
  assert_true(res.diagnostics[0].message.contains("Rego v1"))
}

///|
test "parse error: import appearing after rule" {
  let src =
    #|package p
    #|allow := true
    #|import data.roles
  let res = @parser.parse_module(src)
  assert_eq(res.is_ok(), false)
  assert_eq(res.diagnostics[0].span.start_line, 3)
  assert_true(res.diagnostics[0].message.contains("import"))
}

///|
test "parse error: unclosed rule body brace" {
  let res = @parser.parse_module("package p\nallow if {\n  x == 1\n")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`}`"))
}

///|
test "parse error: unclosed array literal" {
  let res = @parser.parse_query("[1, 2")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`]`"))
}

///|
test "parse error: unclosed function call" {
  let res = @parser.parse_query("count(input.roles")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`)`"))
}

///|
test "parse error: missing as in with modifier" {
  let res = @parser.parse_query("allow with input {}")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`as`"))
}

///|
test "parse error: missing in in every quantifier" {
  let res = @parser.parse_query("every x input.items { x > 0 }")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`in`"))
}

///|
test "parse error: missing colon in object entry" {
  let res = @parser.parse_query("{\"a\": 1, \"b\" 2}")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`:`"))
}

///|
test "parse error: missing separator between statements on same line" {
  let res = @parser.parse_query("a == 1 b == 2")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`;`"))
}

///|
test "parse error: default rule without assignment operator" {
  let res = @parser.parse_module("package p\ndefault allow true")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("`:=`"))
}

///|
test "parse error: lexer diagnostics propagate through parse_module" {
  let res = @parser.parse_module("package p\nx := \"unterminated")
  assert_eq(res.is_ok(), false)
  assert_eq(res.diagnostics[0].phase, "lexer")
}

///|
test "parse query with empty input succeeds with empty body" {
  let b = must_parse_query("   # comment only")
  assert_eq(b.stmts.length(), 0)
}
