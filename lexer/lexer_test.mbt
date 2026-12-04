///|
fn kinds(src : String) -> Array[@lexer.TokenKind] raise {
  let res = @lexer.tokenize(src)
  assert_eq(res.diagnostics.length(), 0)
  res.tokens.map(fn(t) { t.kind })
}

///|
test "lex empty and whitespace-only sources" {
  assert_eq(kinds(""), [Eof])
  assert_eq(kinds("   \t\r\n\n  "), [Eof])
}

///|
test "lex skips line comments including comment at EOF" {
  let src =
    #|# leading comment
    #|package authz # inline comment
    #|# trailing comment without newline
  assert_eq(kinds(src), [KwPackage, Ident("authz"), Eof])
}

///|
test "lex all Rego v1 keywords" {
  let src = "package import as default if else contains some in every not with true false null"
  assert_eq(kinds(src), [
    KwPackage,
    KwImport,
    KwAs,
    KwDefault,
    KwIf,
    KwElse,
    KwContains,
    KwSome,
    KwIn,
    KwEvery,
    KwNot,
    KwWith,
    KwTrue,
    KwFalse,
    KwNull,
    Eof,
  ])
}

///|
test "lex identifiers, underscores, and wildcard" {
  assert_eq(kinds("_ foo_1 bar2 _internal"), [
    Ident("_"),
    Ident("foo_1"),
    Ident("bar2"),
    Ident("_internal"),
    Eof,
  ])
}

///|
test "lex all comparison, assignment, arithmetic, and set operators" {
  let src = ":= = == != < <= > >= + - * / % & |"
  assert_eq(kinds(src), [
    Assign,
    Unify,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Eof,
  ])
}

///|
test "lex all delimiters and punctuation" {
  assert_eq(kinds("()[]{},;:."), [
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Semicolon,
    Colon,
    Dot,
    Eof,
  ])
}

///|
test "lex integers, decimals, and scientific notation" {
  let res = @lexer.tokenize("0 42 3.14 1e10 2.5E-3 7e+2")
  assert_eq(res.diagnostics.length(), 0)
  assert_eq(res.tokens.length(), 7)
  assert_eq(res.tokens[0].kind, Number(0.0, "0"))
  assert_eq(res.tokens[1].kind, Number(42.0, "42"))
  assert_eq(res.tokens[2].kind, Number(3.14, "3.14"))
  assert_eq(res.tokens[3].kind, Number(1.0e10, "1e10"))
  assert_eq(res.tokens[4].kind, Number(0.0025, "2.5E-3"))
  assert_eq(res.tokens[5].kind, Number(700.0, "7e+2"))
}

///|
test "lex double-quoted strings and escape sequences" {
  let res = @lexer.tokenize("\"hello\" \"\" \"a\\nb\\tc\\\"\\\\\\/\\r\\b\"")
  assert_eq(res.diagnostics.length(), 0)
  assert_eq(res.tokens[0].kind, Str("hello"))
  assert_eq(res.tokens[1].kind, Str(""))
  assert_eq(res.tokens[2].kind, Str("a\nb\tc\"\\/\r\b"))
}

///|
test "lex unicode escapes and direct UTF-8 characters in strings" {
  let res = @lexer.tokenize("\"\\u0041\\u4E2D\" \"策略引擎\"")
  assert_eq(res.diagnostics.length(), 0)
  assert_eq(res.tokens[0].kind, Str("A中"))
  assert_eq(res.tokens[1].kind, Str("策略引擎"))
}

///|
test "lex single-line and multi-line raw backtick strings" {
  let src = "`^[a-z]+\\d+$` `line1\nline2\\n`"
  let res = @lexer.tokenize(src)
  assert_eq(res.diagnostics.length(), 0)
  assert_eq(res.tokens[0].kind, RawStr("^[a-z]+\\d+$"))
  assert_eq(res.tokens[1].kind, RawStr("line1\nline2\\n"))
}

///|
test "lex preserves accurate 1-based line and column spans" {
  let src = "package authz\n  allow := true"
  let res = @lexer.tokenize(src)
  assert_eq(res.diagnostics.length(), 0)
  // `package` at 1:1..1:7
  assert_eq(res.tokens[0].span, {
    start_line: 1,
    start_col: 1,
    end_line: 1,
    end_col: 7,
  })
  // `authz` at 1:9..1:13
  assert_eq(res.tokens[1].span, {
    start_line: 1,
    start_col: 9,
    end_line: 1,
    end_col: 13,
  })
  // `allow` at 2:3..2:7
  assert_eq(res.tokens[2].span, {
    start_line: 2,
    start_col: 3,
    end_line: 2,
    end_col: 7,
  })
  // `:=` at 2:9..2:10
  assert_eq(res.tokens[3].span, {
    start_line: 2,
    start_col: 9,
    end_line: 2,
    end_col: 10,
  })
}

///|
test "lex reports unterminated string at newline" {
  let res = @lexer.tokenize("\"unclosed\nallow")
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].phase, "lexer")
  assert_eq(res.diagnostics[0].span.start_line, 1)
  assert_eq(res.diagnostics[0].span.start_col, 1)
}

///|
test "lex reports unterminated raw string at EOF" {
  let res = @lexer.tokenize("`never closes")
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].span.start_line, 1)
  assert_eq(res.diagnostics[0].span.start_col, 1)
}

///|
test "lex reports invalid escape sequence" {
  let res = @lexer.tokenize("\"bad\\qescape\"")
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].span.start_col, 5)
}

///|
test "lex reports incomplete unicode escape" {
  let res = @lexer.tokenize("\"\\u12\"")
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].phase, "lexer")
}

///|
test "lex reports invalid leading zero number" {
  let res = @lexer.tokenize("0123")
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].span.start_col, 1)
}

///|
test "lex reports malformed exponent number" {
  let res = @lexer.tokenize("1e 2E+")
  assert_eq(res.diagnostics.length(), 2)
}

///|
test "lex reports standalone bang with helpful suggestion" {
  let res = @lexer.tokenize("!allow")
  assert_eq(res.diagnostics.length(), 1)
  assert_true(res.diagnostics[0].message.contains("not"))
}

///|
test "lex reports unexpected illegal characters and continues scanning" {
  let res = @lexer.tokenize("a @ $ b")
  assert_eq(res.diagnostics.length(), 2)
  assert_eq(res.tokens.length(), 3)
  assert_eq(res.tokens[0].kind, Ident("a"))
  assert_eq(res.tokens[1].kind, Ident("b"))
}

///|
test "lex TokenKind::describe produces readable descriptions" {
  assert_eq(@lexer.TokenKind::KwIf.describe(), "`if`")
  assert_eq(@lexer.TokenKind::Assign.describe(), "`:=`")
  assert_eq(@lexer.TokenKind::Eof.describe(), "end of input")
}
