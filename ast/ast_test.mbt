///|
test "Span::merge combines start and end spans" {
  let a : @ast.Span = { start_line: 1, start_col: 2, end_line: 1, end_col: 5, }
  let b : @ast.Span = { start_line: 3, start_col: 1, end_line: 3, end_col: 8, }
  let merged = @ast.Span::merge(a, b)
  assert_eq(merged.start_line, 1)
  assert_eq(merged.start_col, 2)
  assert_eq(merged.end_line, 3)
  assert_eq(merged.end_col, 8)
}

///|
test "Diagnostic::format includes phase, line, col, and message" {
  let d : @ast.Diagnostic = {
    phase: "parser",
    message: "expected `if`",
    span: { start_line: 4, start_col: 7, end_line: 4, end_col: 8, },
  }
  assert_eq(d.format(), "[parser] 4:7: expected `if`")
}

///|
test "Ref::to_rego formats dotted and bracketed paths" {
  let s : @ast.Span = { start_line: 1, start_col: 1, end_line: 1, end_col: 1, }
  let r : @ast.Ref = {
    head: "data",
    head_span: s,
    parts: [Dot("authz", s), Bracket(Str("v1-beta", s), s), Dot("allow", s)],
    span: s,
  }
  assert_eq(r.to_rego(), "data.authz[\"v1-beta\"].allow")
}

///|
test "Expr::to_rego formats empty set, non-empty set, object, and index" {
  let s : @ast.Span = { start_line: 1, start_col: 1, end_line: 1, end_col: 1, }
  assert_eq(@ast.Expr::Set([], s).to_rego(), "set()")
  assert_eq(
    @ast.Expr::Set([Number(1.0, "1", s), Number(2.0, "2", s)], s).to_rego(),
    "{1, 2}",
  )
  assert_eq(
    @ast.Expr::Object([{ key: Str("a", s), value: Bool(true, s), span: s, }], s).to_rego(),
    "{\"a\": true}",
  )
  assert_eq(
    @ast.Expr::Index(Var("arr", s), Number(0.0, "0", s), s).to_rego(),
    "arr[0]",
  )
}

///|
test "Stmt::to_rego formats with modifiers and quantifiers" {
  let s : @ast.Span = { start_line: 1, start_col: 1, end_line: 1, end_col: 1, }
  let st : @ast.Stmt = {
    kind: NotStmt(Var("allow", s)),
    with_mods: [
      {
        target: { head: "input", head_span: s, parts: [], span: s, },
        value: Object([], s),
        span: s,
      },
    ],
    span: s,
  }
  assert_eq(st.to_rego(), "not allow with input as {}")
}
