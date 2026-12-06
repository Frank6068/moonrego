///|
fn eval_ok(
  eng : @eval.Engine,
  query : String,
  input_json : String,
  data_json~ : String = "{}",
) -> @value.Value raise {
  let res = eng.eval_json(query, input_json, data_json)
  assert_true(res.is_ok())
  res.value
}

///|
test "Env binding isolation preserves parent branch for backtracking" {
  let e0 = @eval.Env::empty()
  let e1 = e0.bind("x", Number(1.0))
  let e2 = e1.bind("x", Number(2.0))
  assert_eq(e0.get("x"), None)
  assert_eq(e1.get("x"), Some(Number(1.0)))
  assert_eq(e2.get("x"), Some(Number(2.0)))
}

///|
test "unify_pattern destructures nested arrays and objects" {
  let pr = @parser.parse_query("[a, [b, _]]")
  assert_true(pr.is_ok())
  let pat = match pr.value.unwrap().stmts[0].kind {
    ExprStmt(e) => e
    _ => panic()
  }
  let val = @value.Value::Array([Number(10.0), Array([Str("ok"), Bool(true)])])
  let env = @eval.unify_pattern(pat, val, @eval.Env::empty()).unwrap()
  assert_eq(env.get("a"), Some(Number(10.0)))
  assert_eq(env.get("b"), Some(Str("ok")))
}

///|
test "unify_pattern rejects mismatched types, lengths, or bound values" {
  let pr = @parser.parse_query("[a, a]")
  assert_true(pr.is_ok())
  let pat = match pr.value.unwrap().stmts[0].kind {
    ExprStmt(e) => e
    _ => panic()
  }
  assert_true(
    @eval.unify_pattern(
      pat,
      Array([Number(1.0), Number(1.0)]),
      @eval.Env::empty(),
    )
    is Some(_),
  )
  assert_eq(
    @eval.unify_pattern(
      pat,
      Array([Number(1.0), Number(2.0)]),
      @eval.Env::empty(),
    ),
    None,
  )
  assert_eq(
    @eval.unify_pattern(pat, Array([Number(1.0)]), @eval.Env::empty()),
    None,
  )
}

///|
test "eval arithmetic, unary minus, and division by zero -> undefined" {
  let eng = @eval.Engine::new()
  assert_eq(eval_ok(eng, "1 + 2 * 3 - 4 / 2", "{}"), Number(5.0))
  assert_eq(eval_ok(eng, "10 % 3", "{}"), Number(1.0))
  assert_eq(eval_ok(eng, "-(3 + 4)", "{}"), Number(-7.0))
  assert_eq(eval_ok(eng, "10 / 0", "{}"), Undefined)
  assert_eq(eval_ok(eng, "10 % 0", "{}"), Undefined)
}

///|
test "eval comparisons and order-independent set/object equality" {
  let eng = @eval.Engine::new()
  assert_eq(eval_ok(eng, "{1, 2} == {2, 1, 1}", "{}"), Bool(true))
  assert_eq(
    eval_ok(eng, "{\"a\": 1, \"b\": 2} == {\"b\": 2, \"a\": 1}", "{}"),
    Bool(true),
  )
  assert_eq(eval_ok(eng, "3 < 5", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "5 <= 5", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "\"z\" > \"aa\"", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "1 != 2", "{}"), Bool(true))
}

///|
test "eval set union, intersection, and difference" {
  let eng = @eval.Engine::new()
  assert_eq(eval_ok(eng, "{1, 2} | {2, 3}", "{}").to_repr(), "{1, 2, 3}")
  assert_eq(eval_ok(eng, "{1, 2, 3} & {2, 3, 4}", "{}").to_repr(), "{2, 3}")
  assert_eq(eval_ok(eng, "{1, 2, 3} - {2}", "{}").to_repr(), "{1, 3}")
  assert_eq(eval_ok(eng, "set() | {1}", "{}").to_repr(), "{1}")
}

///|
test "eval membership in and key-value in across arrays, objects, and sets" {
  let eng = @eval.Engine::new()
  assert_eq(
    eval_ok(eng, "\"admin\" in [\"user\", \"admin\"]", "{}"),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "\"root\" in [\"user\", \"admin\"]", "{}"),
    Bool(false),
  )
  assert_eq(
    eval_ok(eng, "1, \"admin\" in [\"user\", \"admin\"]", "{}"),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "0, \"admin\" in [\"user\", \"admin\"]", "{}"),
    Bool(false),
  )
  assert_eq(
    eval_ok(eng, "\"role\", \"admin\" in {\"role\": \"admin\"}", "{}"),
    Bool(true),
  )
  assert_eq(eval_ok(eng, "2 in {1, 2, 3}", "{}"), Bool(true))
}

///|
test "eval complete rule without default returns true or undefined" {
  let src =
    #|package authz
    #|allow if {
    #|  input.role == "admin"
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.authz.allow", "{\"role\": \"admin\"}"),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.authz.allow", "{\"role\": \"guest\"}"),
    Undefined,
  )
}

///|
test "eval default rule provides fallback only when no rule matches" {
  let src =
    #|package authz
    #|default allow := false
    #|allow if { input.role == "admin" }
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.authz.allow", "{\"role\": \"admin\"}"),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.authz.allow", "{\"role\": \"guest\"}"),
    Bool(false),
  )
}

///|
test "eval null and zero are truthy conditions in Rego rule bodies" {
  let src =
    #|package p
    #|default ok_null := false
    #|ok_null if { null }
    #|default ok_zero := false
    #|ok_zero if { 0 }
    #|default ok_empty_str := false
    #|ok_empty_str if { "" }
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.ok_null", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "data.p.ok_zero", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "data.p.ok_empty_str", "{}"), Bool(true))
}

///|
test "eval single-expression if body and unconditional rules" {
  let src =
    #|package p
    #|pi := 3.14
    #|default ok := false
    #|ok if input.flag
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.pi", "{}"), Number(3.14))
  assert_eq(eval_ok(eng, "data.p.ok", "{\"flag\": true}"), Bool(true))
  assert_eq(eval_ok(eng, "data.p.ok", "{\"flag\": false}"), Bool(false))
}

///|
test "eval multiple complete rules agreeing on same value succeed" {
  let src =
    #|package p
    #|allow if { input.a == 1 }
    #|allow if { input.b == 2 }
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.allow", "{\"a\": 1, \"b\": 2}"), Bool(true))
}

///|
test "eval complete rule conflict reports eval_conflict_error" {
  let src =
    #|package p
    #|tier := "gold" if { input.x > 0 }
    #|tier := "silver" if { input.x > 0 }
  let eng = @eval.Engine::new().add_module(src)
  let res = eng.eval_json("data.p.tier", "{\"x\": 5}", "{}")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("eval_conflict_error"))
}

///|
test "eval chained else branches pick first matching branch" {
  let src =
    #|package billing
    #|tier := "gold" if {
    #|  input.points >= 1000
    #|} else := "silver" if {
    #|  input.points >= 500
    #|} else := "bronze"
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.billing.tier", "{\"points\": 1500}"),
    Str("gold"),
  )
  assert_eq(
    eval_ok(eng, "data.billing.tier", "{\"points\": 650}"),
    Str("silver"),
  )
  assert_eq(
    eval_ok(eng, "data.billing.tier", "{\"points\": 10}"),
    Str("bronze"),
  )
}

///|
test "eval partial set rule collects all elements and returns empty set when unmatched" {
  let src =
    #|package policy
    #|deny contains "missing_auth" if {
    #|  not input.authenticated
    #|}
    #|deny contains msg if {
    #|  some r in input.risks
    #|  r.score >= 8
    #|  msg := sprintf("high risk: %s", [r.name])
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let empty = eval_ok(
    eng, "data.policy.deny", "{\"authenticated\": true, \"risks\": []}",
  )
  assert_eq(empty, Set([]))

  let hits = eval_ok(
    eng, "data.policy.deny", "{\"authenticated\": false, \"risks\": [{\"name\": \"rce\", \"score\": 9}, {\"name\": \"low\", \"score\": 2}, {\"name\": \"sqli\", \"score\": 8}]}",
  )
  assert_eq(
    hits.to_repr(),
    "{\"high risk: rce\", \"high risk: sqli\", \"missing_auth\"}",
  )
}

///|
test "eval partial set rule with contains() builtin call in same rule" {
  let src =
    #|package sec
    #|deny contains path if {
    #|  some path in input.paths
    #|  contains(path, "..")
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let hits = eval_ok(
    eng, "data.sec.deny", "{\"paths\": [\"/home/a\", \"/../etc/passwd\", \"/tmp/../var\"]}",
  )
  assert_eq(hits.to_repr(), "{\"/../etc/passwd\", \"/tmp/../var\"}")
}

///|
test "eval partial object rule builds dynamic map and detects key conflict" {
  let src1 =
    #|package p
    #|doubled[k] := v * 2 if {
    #|  some k, v in input.scores
    #|}
  let eng = @eval.Engine::new().add_module(src1)
  let res = eval_ok(eng, "data.p.doubled", "{\"scores\": {\"a\": 3, \"b\": 5}}")
  assert_eq(res.to_repr(), "{\"a\": 6, \"b\": 10}")

  let src2 =
    #|package p
    #|m["k"] := 1 if { input.on }
    #|m["k"] := 2 if { input.on }
  let conflict_eng = @eval.Engine::new().add_module(src2)
  let cres = conflict_eng.eval_json("data.p.m", "{\"on\": true}", "{}")
  assert_eq(cres.is_ok(), false)
  assert_true(cres.diagnostics[0].message.contains("eval_conflict_error"))
}

///|
test "eval partial object rule with zero matches evaluates to empty object" {
  let src =
    #|package p
    #|out[k] := v if {
    #|  some k, v in input.items
    #|  v > 100
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.out", "{\"items\": {\"a\": 1}}"), Object([]))
}

///|
test "eval some..in backtracking searches across arrays and objects" {
  let src =
    #|package authz
    #|default allow := false
    #|allow if {
    #|  some role in input.roles
    #|  role == "editor"
    #|  input.action != "delete"
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(
      eng, "data.authz.allow", "{\"roles\": [\"viewer\", \"editor\"], \"action\": \"publish\"}",
    ),
    Bool(true),
  )
  assert_eq(
    eval_ok(
      eng, "data.authz.allow", "{\"roles\": [\"viewer\", \"editor\"], \"action\": \"delete\"}",
    ),
    Bool(false),
  )
}

///|
test "eval some x followed by x in coll finds all matches" {
  let src =
    #|package p
    #|big contains x if {
    #|  some x
    #|  x in input.nums
    #|  x >= 10
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.p.big", "{\"nums\": [3, 10, 25, 4]}").to_repr(),
    "{10, 25}",
  )
}

///|
test "eval some..in with destructuring pattern" {
  let src =
    #|package p
    #|matched contains k if {
    #|  some [k, v] in input.pairs
    #|  v > 10
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let res = eval_ok(
    eng, "data.p.matched", "{\"pairs\": [[\"a\", 5], [\"b\", 12], [\"c\", 20]]}",
  )
  assert_eq(res.to_repr(), "{\"b\", \"c\"}")
}

///|
test "eval wildcard and named-variable ref bracket iteration" {
  let src =
    #|package p
    #|default has_admin := false
    #|has_admin if {
    #|  input.users[_].role == "admin"
    #|}
    #|senior_names contains name if {
    #|  input.users[i].years >= 3
    #|  name := input.users[i].name
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let inp = "{\"users\": [{\"name\": \"a\", \"role\": \"staff\", \"years\": 1}, {\"name\": \"b\", \"role\": \"admin\", \"years\": 4}]}"
  assert_eq(eval_ok(eng, "data.p.has_admin", inp), Bool(true))
  assert_eq(eval_ok(eng, "data.p.senior_names", inp).to_repr(), "{\"b\"}")
}

///|
test "eval multi-level nested backtracking across teams and members" {
  let src =
    #|package org
    #|owners contains team.name if {
    #|  some team in input.teams
    #|  some member in team.members
    #|  member == input.target
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let inp = "{\"target\": \"alice\", \"teams\": [{\"name\": \"core\", \"members\": [\"bob\", \"alice\"]}, {\"name\": \"ops\", \"members\": [\"carol\"]}, {\"name\": \"sec\", \"members\": [\"alice\"]}]}"
  assert_eq(
    eval_ok(eng, "data.org.owners", inp).to_repr(),
    "{\"core\", \"sec\"}",
  )
}

///|
test "eval declarative out-of-order statements via safety scheduler" {
  let src =
    #|package p
    #|default ok := false
    #|ok if {
    #|  x > 10
    #|  x = input.count
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.ok", "{\"count\": 15}"), Bool(true))
  assert_eq(eval_ok(eng, "data.p.ok", "{\"count\": 5}"), Bool(false))
}

///|
test "eval simultaneous bidirectional array and object unification" {
  let src =
    #|package p
    #|pair_sum := a + b if {
    #|  [a, 20] = [input.x, b]
    #|}
    #|obj_sum := p + q if {
    #|  {"left": p, "right": 7} = {"left": input.x, "right": q}
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.pair_sum", "{\"x\": 5}"), Number(25.0))
  assert_eq(eval_ok(eng, "data.p.obj_sum", "{\"x\": 5}"), Number(12.0))
}

///|
test "eval not negation handles false, undefined, and true accurately" {
  let src =
    #|package p
    #|is_blocked if { input.blocked }
    #|default can_enter := false
    #|can_enter if {
    #|  not is_blocked
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.p.can_enter", "{\"blocked\": false}"),
    Bool(true),
  )
  assert_eq(eval_ok(eng, "data.p.can_enter", "{}"), Bool(true))
  assert_eq(
    eval_ok(eng, "data.p.can_enter", "{\"blocked\": true}"),
    Bool(false),
  )
}

///|
test "eval every quantifier checks all items and is vacuously true on empty" {
  let src =
    #|package p
    #|default all_positive := false
    #|all_positive if {
    #|  every n in input.nums {
    #|    n > 0
    #|  }
    #|}
    #|default all_kv_ok := false
    #|all_kv_ok if {
    #|  every k, v in input.ports {
    #|    startswith(k, "svc_")
    #|    v >= 1024
    #|  }
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.p.all_positive", "{\"nums\": [1, 2, 3]}"),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.p.all_positive", "{\"nums\": [1, 0, 3]}"),
    Bool(false),
  )
  assert_eq(eval_ok(eng, "data.p.all_positive", "{\"nums\": []}"), Bool(true))
  assert_eq(
    eval_ok(
      eng, "data.p.all_kv_ok", "{\"ports\": {\"svc_api\": 8080, \"svc_web\": 3000}}",
    ),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.p.all_kv_ok", "{\"ports\": {\"svc_api\": 80}}"),
    Bool(false),
  )
}

///|
test "eval user-defined functions with patterns, multi-clause dispatch, and else chains" {
  let src =
    #|package fn_test
    #|add(a, b) := a + b
    #|first([x, _]) := x
    #|weight("admin") := 100
    #|weight("editor") := 50
    #|weight("viewer") := 10
    #|is_senior(u) if {
    #|  u.years >= 3
    #|}
    #|grade(s) := "A" if {
    #|  s >= 90
    #|} else := "B" if {
    #|  s >= 80
    #|} else := "C"
    #|
    #|res_sum := add(input.a, input.b)
    #|res_first := first(input.pair)
    #|res_weight := weight(input.role)
    #|res_grade := grade(input.score)
    #|default res_senior := false
    #|res_senior if { is_senior(input.user) }
  let eng = @eval.Engine::new().add_module(src)
  let inp = "{\"a\": 4, \"b\": 6, \"pair\": [99, 1], \"role\": \"editor\", \"score\": 85, \"user\": {\"years\": 4}}"
  assert_eq(eval_ok(eng, "data.fn_test.res_sum", inp), Number(10.0))
  assert_eq(eval_ok(eng, "data.fn_test.res_first", inp), Number(99.0))
  assert_eq(eval_ok(eng, "data.fn_test.res_weight", inp), Number(50.0))
  assert_eq(eval_ok(eng, "data.fn_test.res_grade", inp), Str("B"))
  assert_eq(eval_ok(eng, "data.fn_test.res_senior", inp), Bool(true))
}

///|
test "eval array, set, and object comprehensions including nested comprehension" {
  let src =
    #|package comp
    #|evens := [x * 2 | some x in input.nums; x > 0]
    #|depts := {u.dept | some u in input.users}
    #|active_map := {u.id: u.name | some u in input.users; u.active}
    #|grouped := {d: [u.name | some u in input.users; u.dept == d] | some d in depts}
  let eng = @eval.Engine::new().add_module(src)
  let inp = "{\"nums\": [-1, 2, 3], \"users\": [{\"id\": \"1\", \"name\": \"A\", \"dept\": \"eng\", \"active\": true}, {\"id\": \"2\", \"name\": \"B\", \"dept\": \"eng\", \"active\": false}, {\"id\": \"3\", \"name\": \"C\", \"dept\": \"fin\", \"active\": true}]}"
  assert_eq(eval_ok(eng, "data.comp.evens", inp).to_repr(), "[4, 6]")
  assert_eq(
    eval_ok(eng, "data.comp.depts", inp).to_repr(),
    "{\"eng\", \"fin\"}",
  )
  assert_eq(
    eval_ok(eng, "data.comp.active_map", inp).to_repr(),
    "{\"1\": \"A\", \"3\": \"C\"}",
  )
  assert_eq(
    eval_ok(eng, "data.comp.grouped", inp).to_repr(),
    "{\"eng\": [\"A\", \"B\"], \"fin\": [\"C\"]}",
  )
}

///|
test "eval with mocking overrides input, data, rules, and functions without cache leakage" {
  let src =
    #|package authz
    #|default allow := false
    #|is_admin if { "admin" in input.roles }
    #|check_ip(ip) if { startswith(ip, "10.") }
    #|allow if { is_admin }
    #|allow if { input.user in data.vip_users }
    #|allow if { check_ip(input.ip) }
    #|test_mock_rule if {
    #|  allow with is_admin as true
    #|}
    #|test_mock_fn if {
    #|  allow with check_ip as true
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let guest = "{\"user\": \"bob\", \"roles\": [], \"ip\": \"1.2.3.4\"}"
  assert_eq(eval_ok(eng, "data.authz.allow", guest), Bool(false))
  assert_eq(
    eval_ok(
      eng, "data.authz.allow with input as {\"roles\": [\"admin\"]}", guest,
    ),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.authz.allow with data.vip_users as [\"bob\"]", guest),
    Bool(true),
  )
  assert_eq(eval_ok(eng, "data.authz.test_mock_rule", guest), Bool(true))
  assert_eq(eval_ok(eng, "data.authz.test_mock_fn", guest), Bool(true))
  assert_eq(eval_ok(eng, "data.authz.allow", guest), Bool(false))
}

///|
test "eval chained multiple with modifiers in a single query" {
  let src =
    #|package p
    #|default ok := false
    #|ok if {
    #|  input.role in data.allowed_roles
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let q = "data.p.ok with input as {\"role\": \"ops\"} with data.allowed_roles as [\"ops\"]"
  assert_eq(eval_ok(eng, q, "{}"), Bool(true))
}

///|
test "eval multi-module imports, aliases, static data merge, and package materialization" {
  let mod_roles =
    #|package roles
    #|is_privileged(role) if {
    #|  role in data.privileged_roles
    #|}
  let mod_authz =
    #|package authz
    #|import data.roles as r
    #|default allow := false
    #|allow if {
    #|  some role in input.roles
    #|  r.is_privileged(role)
    #|}
    #|who := input.user
  let eng = @eval.Engine::new().add_module(mod_roles).add_module(mod_authz)
  assert_true(eng.is_valid())
  let data_json = "{\"privileged_roles\": [\"admin\", \"sre\"]}"
  let inp_json = "{\"user\": \"alice\", \"roles\": [\"dev\", \"sre\"]}"
  assert_eq(eval_ok(eng, "data.authz.allow", inp_json, data_json~), Bool(true))

  let pkg_doc = eval_ok(eng, "data.authz", inp_json, data_json~)
  assert_eq(pkg_doc.object_get("allow"), Some(Bool(true)))
  assert_eq(pkg_doc.object_get("who"), Some(Str("alice")))
}

///|
test "eval_with_trace emits structured decision events and formats cleanly" {
  let src =
    #|package authz
    #|default allow := false
    #|allow if { input.role == "admin" }
  let eng = @eval.Engine::new().add_module(src)
  let res = eng.eval_json(
    "data.authz.allow",
    "{\"role\": \"guest\"}",
    "{}",
    trace=true,
  )
  assert_true(res.is_ok())
  assert_eq(res.value, Bool(false))
  assert_true(res.trace.length() >= 3)
  let text = @eval.format_trace(res.trace)
  assert_true(text.contains("[ENTER]"))
  assert_true(text.contains("[DEFAULT]"))
  assert_true(text.contains("[RESULT]"))
}

///|
test "eval multi-statement query returns variable bindings" {
  let eng = @eval.Engine::new()
  let res = eng.eval_json(
    "x := input.a + 1; y := x * 2; y > 5", "{\"a\": 3}", "{}",
  )
  assert_true(res.is_ok())
  assert_eq(res.value, Bool(true))
  let mut found_y = false
  for b in res.bindings {
    if b.0 == "y" && b.1 == Number(8.0) {
      found_y = true
    }
  }
  assert_true(found_y)
}

///|
test "eval register_builtin extends engine with custom function" {
  let src =
    #|package custom
    #|msg := exclaim(input.word)
  let eng = @eval.Engine::new()
    .register_builtin("exclaim", fn(args) {
      match args {
        [Str(s)] => Str(s + "!")
        _ => Undefined
      }
    })
    .add_module(src)
  assert_eq(
    eval_ok(eng, "data.custom.msg", "{\"word\": \"moonrego\"}"),
    Str("moonrego!"),
  )
}

///|
test "eval core built-in functions (aggregates, strings, types, math, object.get)" {
  let eng = @eval.Engine::new()
  assert_eq(eval_ok(eng, "count([1, 2, 3])", "{}"), Number(3.0))
  assert_eq(eval_ok(eng, "count(\"策略\")", "{}"), Number(2.0))
  assert_eq(eval_ok(eng, "sum([1, 2, 3, 4])", "{}"), Number(10.0))
  assert_eq(eval_ok(eng, "max([3, 9, 2])", "{}"), Number(9.0))
  assert_eq(eval_ok(eng, "min([3, 9, 2])", "{}"), Number(2.0))
  assert_eq(eval_ok(eng, "startswith(\"/api/v1\", \"/api\")", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "endswith(\"app.rego\", \".rego\")", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "contains(\"moonrego\", \"rego\")", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "lower(\"Rego\")", "{}"), Str("rego"))
  assert_eq(eval_ok(eng, "upper(\"rego\")", "{}"), Str("REGO"))
  assert_eq(
    eval_ok(eng, "concat(\",\", [\"a\", \"b\", \"c\"])", "{}"),
    Str("a,b,c"),
  )
  assert_eq(eval_ok(eng, "split(\"a/b/c\", \"/\")[1]", "{}"), Str("b"))
  assert_eq(
    eval_ok(eng, "sprintf(\"user=%s age=%d\", [\"bob\", 25])", "{}"),
    Str("user=bob age=25"),
  )
  assert_eq(eval_ok(eng, "type_name([1])", "{}"), Str("array"))
  assert_eq(eval_ok(eng, "is_string(\"hi\")", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "is_number(42)", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "is_boolean(false)", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "is_array([])", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "is_set(set())", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "is_object({})", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "is_null(null)", "{}"), Bool(true))
  assert_eq(eval_ok(eng, "to_number(\"3.5\")", "{}"), Number(3.5))
  assert_eq(eval_ok(eng, "abs(-42)", "{}"), Number(42.0))
  assert_eq(
    eval_ok(eng, "object.get({\"a\": 1}, \"b\", 99)", "{}"),
    Number(99.0),
  )
}

///|
test "eval end-to-end Kubernetes deployment security compliance policy" {
  let policy =
    #|package k8s.admission
    #|
    #|default allow := false
    #|
    #|allow if {
    #|  count(deny) == 0
    #|}
    #|
    #|deny contains msg if {
    #|  input.kind == "Deployment"
    #|  some c in input.spec.containers
    #|  c.privileged == true
    #|  msg := sprintf("privileged container forbidden: %s", [c.name])
    #|}
    #|
    #|deny contains msg if {
    #|  input.kind == "Deployment"
    #|  some c in input.spec.containers
    #|  not trusted_image(c.image)
    #|  msg := sprintf("untrusted image: %s", [c.image])
    #|}
    #|
    #|trusted_image(img) if {
    #|  some prefix in data.trusted_registries
    #|  startswith(img, prefix)
    #|}

  let eng = @eval.Engine::new().add_module(policy)
  assert_true(eng.is_valid())
  let data_json = "{\"trusted_registries\": [\"ghcr.io/company/\", \"registry.internal/\"]}"

  let bad_deploy = "{\"kind\": \"Deployment\", \"spec\": {\"containers\": [{\"name\": \"web\", \"image\": \"docker.io/evil/app:latest\", \"privileged\": true}]}}"
  assert_eq(
    eval_ok(eng, "data.k8s.admission.allow", bad_deploy, data_json~),
    Bool(false),
  )
  let bad_denies = eval_ok(
    eng,
    "data.k8s.admission.deny",
    bad_deploy,
    data_json~,
  )
  assert_eq(
    bad_denies.to_repr(),
    "{\"privileged container forbidden: web\", \"untrusted image: docker.io/evil/app:latest\"}",
  )

  let good_deploy = "{\"kind\": \"Deployment\", \"spec\": {\"containers\": [{\"name\": \"api\", \"image\": \"ghcr.io/company/api:1.2\", \"privileged\": false}]}}"
  assert_eq(
    eval_ok(eng, "data.k8s.admission.allow", good_deploy, data_json~),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.k8s.admission.deny", good_deploy, data_json~),
    Set([]),
  )
}

///|
test "eval end-to-end API gateway ABAC policy with else chain" {
  let policy =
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

  let eng = @eval.Engine::new().add_module(policy)
  let admin_req = "{\"method\": \"DELETE\", \"jwt\": {\"sub\": \"u1\", \"roles\": [\"admin\"]}, \"resource\": {\"owner\": \"u2\", \"archived\": true}}"
  assert_eq(
    eval_ok(eng, "data.gateway.abac.decision", admin_req).object_get("reason"),
    Some(Str("admin bypass")),
  )

  let owner_req = "{\"method\": \"GET\", \"jwt\": {\"sub\": \"u2\", \"roles\": [\"user\"]}, \"resource\": {\"owner\": \"u2\", \"archived\": false}}"
  assert_eq(
    eval_ok(eng, "data.gateway.abac.decision", owner_req).object_get("reason"),
    Some(Str("owner read")),
  )

  let deny_req = "{\"method\": \"DELETE\", \"jwt\": {\"sub\": \"u2\", \"roles\": [\"user\"]}, \"resource\": {\"owner\": \"u2\", \"archived\": false}}"
  assert_eq(
    eval_ok(eng, "data.gateway.abac.decision", deny_req).object_get("allow"),
    Some(Bool(false)),
  )
}

///|
test "eval rejects invalid module diagnostics cleanly before query execution" {
  let eng = @eval.Engine::new().add_module("package p\na if { a }")
  assert_eq(eng.is_valid(), false)
  let res = eng.eval_json("data.p.a", "{}", "{}")
  assert_eq(res.is_ok(), false)
  assert_true(res.diagnostics[0].message.contains("cyclic"))
}

///|
test "eval reports undefined function and invalid JSON errors cleanly" {
  let eng = @eval.Engine::new()
  let res1 = eng.eval_json("no_such_fn(1)", "{}", "{}")
  assert_eq(res1.is_ok(), false)
  assert_true(res1.diagnostics[0].message.contains("undefined function"))

  let res2 = eng.eval_json("1 + 1", "{bad json", "{}")
  assert_eq(res2.is_ok(), false)
  assert_eq(res2.diagnostics[0].phase, "json")
}

///|
test "eval out-of-order negation waits for grounding variable first" {
  let src =
    #|package p
    #|blocked("evil") := true
    #|default ok := false
    #|ok if {
    #|  not blocked(u)
    #|  u := input.user
    #|}
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.ok", "{\"user\": \"alice\"}"), Bool(true))
  assert_eq(eval_ok(eng, "data.p.ok", "{\"user\": \"evil\"}"), Bool(false))
}

///|
test "eval ref indexing into nested arrays and objects with dynamic key" {
  let src =
    #|package p
    #|val := input.matrix[input.row][input.col]
  let eng = @eval.Engine::new().add_module(src)
  let inp = "{\"matrix\": [[10, 20], [30, 40]], \"row\": 1, \"col\": 0}"
  assert_eq(eval_ok(eng, "data.p.val", inp), Number(30.0))
}

///|
test "eval set membership lookup via bracket index s[elem]" {
  let src =
    #|package p
    #|roles := {"admin", "editor"}
    #|default has := false
    #|has if { roles[input.role] }
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "data.p.has", "{\"role\": \"editor\"}"), Bool(true))
  assert_eq(eval_ok(eng, "data.p.has", "{\"role\": \"guest\"}"), Bool(false))
}

///|
test "eval function returning bool predicate fails cleanly when body unmatched" {
  let src =
    #|package p
    #|is_even(n) if { n % 2 == 0 }
    #|evens := [x | some x in input.nums; is_even(x)]
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(
    eval_ok(eng, "data.p.evens", "{\"nums\": [1, 2, 3, 4, 5, 6]}").to_repr(),
    "[2, 4, 6]",
  )
}

///|
test "eval empty package materialization returns empty object" {
  let eng = @eval.Engine::new().add_module("package empty_pkg")
  assert_eq(eval_ok(eng, "data.empty_pkg", "{}"), Object([]))
}

///|
test "eval standalone query handles bare rule name in single-module engine" {
  let src =
    #|package solo
    #|default ok := false
    #|ok if { input.pass }
  let eng = @eval.Engine::new().add_module(src)
  assert_eq(eval_ok(eng, "ok", "{\"pass\": true}"), Bool(true))
  assert_eq(eval_ok(eng, "ok", "{\"pass\": false}"), Bool(false))
}

///|
test "eval supports import rego.v1 and unaliased module import data.roles" {
  let mod_roles =
    #|package roles
    #|import rego.v1
    #|is_admin(role) if { role == "admin" }
  let mod_authz =
    #|package authz
    #|import rego.v1
    #|import data.roles
    #|default allow := false
    #|allow if { roles.is_admin(input.role) }
  let eng = @eval.Engine::new().add_module(mod_roles).add_module(mod_authz)
  assert_true(eng.is_valid())
  assert_eq(
    eval_ok(eng, "data.authz.allow", "{\"role\": \"admin\"}"),
    Bool(true),
  )
  assert_eq(
    eval_ok(eng, "data.authz.allow", "{\"role\": \"guest\"}"),
    Bool(false),
  )
}

///|
test "eval_with_trace includes bound variable snapshots during backtracking" {
  let src =
    #|package authz
    #|default allow := false
    #|allow if {
    #|  some role in input.roles
    #|  role == "admin"
    #|}
  let eng = @eval.Engine::new().add_module(src)
  let res = eng.eval_json(
    "data.authz.allow",
    "{\"roles\": [\"viewer\", \"admin\"]}",
    "{}",
    trace=true,
  )
  assert_true(res.is_ok())
  let trace_txt = @eval.format_trace(res.trace)
  assert_true(trace_txt.contains("role=\"viewer\""))
  assert_true(trace_txt.contains("role=\"admin\""))
}
