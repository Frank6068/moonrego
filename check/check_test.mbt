///|
fn parse_and_check(src : String) -> @check.CheckResult raise {
  let pr = @parser.parse_module(src)
  assert_true(pr.is_ok())
  @check.check_module(pr.value.unwrap())
}

///|
test "check passes valid RBAC policy with imports and some..in" {
  let src =
    #|package authz
    #|import data.roles as role_db
    #|default allow := false
    #|allow if {
    #|  some r in input.roles
    #|  r in role_db.admins
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check detects direct self-recursion cycle" {
  let src =
    #|package p
    #|a if {
    #|  a
    #|}
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("cyclic"))
}

///|
test "check detects mutual recursion cycle a -> b -> a" {
  let src =
    #|package p
    #|a if { b }
    #|b if { a }
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("cyclic"))
}

///|
test "check detects 3-node cycle a -> b -> c -> a" {
  let src =
    #|package p
    #|a if { b }
    #|b if { c }
    #|c if { a }
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("->"))
}

///|
test "check rejects unsafe unbound variable in rule body" {
  let src =
    #|package p
    #|allow if {
    #|  x != "admin"
    #|}
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("unsafe variable `x`"))
}

///|
test "check rejects unsafe variable in negation" {
  let src =
    #|package p
    #|allow if {
    #|  not secret_var == "ok"
    #|}
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("not"))
}

///|
test "check rejects unsafe variable in partial set rule head" {
  let src =
    #|package p
    #|deny contains msg if {
    #|  input.blocked == true
    #|}
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("unsafe variable `msg`"))
}

///|
test "check accepts variables grounded out-of-order via unification" {
  let src =
    #|package p
    #|r := x if {
    #|  x > 10
    #|  x = input.count
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check accepts variable grounded by bracket index on input" {
  let src =
    #|package p
    #|has_admin if {
    #|  input.roles[i] == "admin"
    #|  i >= 0
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check accepts function parameters and destructured patterns" {
  let src =
    #|package p
    #|first([x, _]) := x
    #|is_owner({"owner": o}, user) if {
    #|  o == user
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check isolates every quantifier bindings from outer scope" {
  let src =
    #|package p
    #|bad := item if {
    #|  every item in input.items {
    #|    item > 0
    #|  }
    #|}
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("unsafe variable `item`"))
}

///|
test "check verifies comprehensions ground their own terms cleanly" {
  let src =
    #|package p
    #|ok := [x * 2 | some x in input.nums; x > 0]
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check catches unsafe variable inside comprehension term" {
  let src =
    #|package p
    #|bad := [y | some x in input.nums; x > 0]
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("unsafe variable `y`"))
}

///|
test "check rejects duplicate default rules" {
  let src =
    #|package p
    #|default allow := false
    #|default allow := true
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("duplicate `default`"))
}

///|
test "check rejects conflicting rule kinds for same name" {
  let src =
    #|package p
    #|foo := 1
    #|foo contains 2
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("conflicting"))
}

///|
test "check rejects non-constant default rule referencing input" {
  let src =
    #|package p
    #|default allow := input.admin
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("input"))
}

///|
test "check builds accurate dependency graph edges" {
  let src =
    #|package p
    #|default allow := false
    #|allow if { is_admin }
    #|is_admin if { "admin" in input.roles }
    #|deny contains "no" if { not allow }
  let res = parse_and_check(src)
  assert_true(res.is_ok())
  let mut found_deny_dep = false
  for pair in res.dep_graph.edges {
    if pair.0 == "deny" {
      for d in pair.1 {
        if d == "allow" {
          found_deny_dep = true
        }
      }
    }
  }
  assert_true(found_deny_dep)
}

///|
test "check accepts bidirectional structural array unification" {
  let src =
    #|package p
    #|sum_pair := a + b if {
    #|  [a, 20] = [input.x, b]
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check accepts bidirectional structural object unification" {
  let src =
    #|package p
    #|sum_obj := a + b if {
    #|  {"x": a, "y": 10} = {"x": input.x, "y": b}
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check rejects unsafe variable in else branch value" {
  let src =
    #|package p
    #|tier := "gold" if {
    #|  input.vip
    #|} else := unknown_tier
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("unknown_tier"))
}

///|
test "check rejects unsafe variable in with override value" {
  let src =
    #|package p
    #|allow if { input.ok }
    #|t if { allow with input as bogus_var }
  let res = parse_and_check(src)
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("bogus_var"))
}

///|
test "check accepts some x followed by x in collection" {
  let src =
    #|package p
    #|found contains x if {
    #|  some x
    #|  x in input.items
    #|}
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}

///|
test "check allows constant default string containing word 'input'" {
  let src =
    #|package p
    #|default reason := "invalid input payload"
  let res = parse_and_check(src)
  assert_true(res.is_ok())
}
