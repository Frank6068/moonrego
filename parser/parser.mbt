///|
/// Structured result returned by `parse_module` and `parse_query`.
#derive(Eq, Debug)
pub(all) struct ParseResult[T] {
  value : T?
  diagnostics : Array[@ast.Diagnostic]
}

///|
/// Return true if parsing succeeded with no diagnostics and a valid value.
pub fn[T] ParseResult::is_ok(self : ParseResult[T]) -> Bool {
  self.value is Some(_) && self.diagnostics.is_empty()
}

///|
priv struct Parser {
  tokens : Array[@lexer.Token]
  mut pos : Int32
  diagnostics : Array[@ast.Diagnostic]
  mut delim_depth : Int32
}

///|
fn Parser::new(lex_res : @lexer.LexResult) -> Parser {
  let diagnostics : Array[@ast.Diagnostic] = []
  for d in lex_res.diagnostics {
    diagnostics.push(d)
  }
  { tokens: lex_res.tokens, pos: 0, diagnostics, delim_depth: 0, }
}

///|
fn Parser::peek(self : Parser) -> @lexer.Token {
  if self.pos < self.tokens.length() {
    self.tokens[self.pos]
  } else {
    self.tokens[self.tokens.length() - 1]
  }
}

///|
fn Parser::peek_at(self : Parser, offset : Int32) -> @lexer.Token {
  let idx = self.pos + offset
  if idx >= 0 && idx < self.tokens.length() {
    self.tokens[idx]
  } else {
    self.tokens[self.tokens.length() - 1]
  }
}

///|
fn Parser::prev(self : Parser) -> @lexer.Token {
  if self.pos > 0 {
    self.tokens[self.pos - 1]
  } else {
    self.tokens[0]
  }
}

///|
fn Parser::is_eof(self : Parser) -> Bool {
  self.peek().kind is Eof
}

///|
fn Parser::advance(self : Parser) -> @lexer.Token {
  let tok = self.peek()
  if !(tok.kind is Eof) {
    self.pos = self.pos + 1
  }
  tok
}

///|
fn Parser::same_line_as_prev(self : Parser) -> Bool {
  if self.pos == 0 {
    return true
  }
  self.prev().span.end_line == self.peek().span.start_line
}

///|
fn Parser::add_error(self : Parser, message : String, span : @ast.Span) -> Unit {
  self.diagnostics.push({ phase: "parser", message, span, })
}

///|
fn Parser::expect_ident(
  self : Parser,
  context : String,
) -> (String, @ast.Span)? {
  let tok = self.peek()
  match tok.kind {
    Ident(name) => {
      let _ = self.advance()
      Some((name, tok.span))
    }
    _ => {
      self.add_error(
        "expected identifier \{context}, found \{tok.kind.describe()}",
        tok.span,
      )
      None
    }
  }
}

///|
/// After `.`, Rego allows keywords such as `in`, `if`, `contains`, `every`, `default` as field/path names
/// (e.g. `import future.keywords.in`, `obj.default`).
fn token_as_dot_name(kind : @lexer.TokenKind) -> String? {
  match kind {
    Ident(s) => Some(s)
    KwPackage => Some("package")
    KwImport => Some("import")
    KwAs => Some("as")
    KwDefault => Some("default")
    KwIf => Some("if")
    KwElse => Some("else")
    KwContains => Some("contains")
    KwSome => Some("some")
    KwIn => Some("in")
    KwEvery => Some("every")
    KwNot => Some("not")
    KwWith => Some("with")
    KwTrue => Some("true")
    KwFalse => Some("false")
    KwNull => Some("null")
    _ => None
  }
}

///|
fn Parser::consume_semicolons(self : Parser) -> Unit {
  while self.peek().kind is Semicolon {
    let _ = self.advance()
  }
}

///|
/// Parse a dotted/bracketed reference starting from an identifier (e.g. `data.authz["v1"].allow`).
fn Parser::parse_ref(self : Parser, context : String) -> @ast.Ref? {
  match self.expect_ident(context) {
    None => None
    Some((head, head_span)) => {
      let parts : Array[@ast.RefPart] = []
      let mut end_span = head_span
      while true {
        match self.peek().kind {
          Dot => {
            let _ = self.advance()
            let next_tok = self.peek()
            match token_as_dot_name(next_tok.kind) {
              Some(field) => {
                let _ = self.advance()
                parts.push(Dot(field, next_tok.span))
                end_span = next_tok.span
              }
              None => {
                self.add_error(
                  "expected field name after `.`, found \{next_tok.kind.describe()}",
                  next_tok.span,
                )
                break
              }
            }
          }
          LBracket if self.same_line_as_prev() || self.delim_depth > 0 => {
            let lb = self.advance()
            self.delim_depth = self.delim_depth + 1
            let idx_opt = self.parse_expr(true)
            self.delim_depth = self.delim_depth - 1
            let rb = if self.peek().kind is RBracket {
              self.advance()
            } else {
              self.add_error(
                "expected `]` to close bracket index, found \{self.peek().kind.describe()}",
                self.peek().span,
              )
              lb
            }
            match idx_opt {
              Some(idx_expr) => {
                let bspan = @ast.Span::merge(lb.span, rb.span)
                parts.push(Bracket(idx_expr, bspan))
                end_span = rb.span
              }
              None => break
            }
          }
          _ => break
        }
      }
      Some({
        head,
        head_span,
        parts,
        span: @ast.Span::merge(head_span, end_span),
      })
    }
  }
}

///|
/// Parse an entire Rego v1 module (`.rego` source).
pub fn parse_module(source : String) -> ParseResult[@ast.Module] {
  let lex_res = @lexer.tokenize(source)
  let p = Parser::new(lex_res)
  p.consume_semicolons()

  // 1. Required `package <ref>` declaration
  let pkg_decl = match p.parse_package_decl() {
    Some(decl) => decl
    None => return { value: None, diagnostics: p.diagnostics, }
  }
  let start_span = pkg_decl.span
  let mut end_span = pkg_decl.span

  // 2. Zero or more `import` declarations
  let imports : Array[@ast.ImportDecl] = []
  while !p.is_eof() {
    p.consume_semicolons()
    if p.peek().kind is KwImport {
      match p.parse_import_decl() {
        Some(imp) => {
          end_span = imp.span
          imports.push(imp)
        }
        None => p.sync_top_level()
      }
    } else {
      break
    }
  }

  // 3. Zero or more rules
  let rules : Array[@ast.Rule] = []
  while !p.is_eof() {
    p.consume_semicolons()
    if p.is_eof() {
      break
    }
    if p.peek().kind is KwImport {
      p.add_error(
        "`import` declarations must appear before rules",
        p.peek().span,
      )
      let _ = p.parse_import_decl()
      continue
    }
    let before = p.pos
    match p.parse_rule() {
      Some(rule) => {
        end_span = rule.span
        rules.push(rule)
      }
      None => {
        if p.pos == before {
          let _ = p.advance()
        }
        p.sync_top_level()
      }
    }
  }

  if p.diagnostics.is_empty() {
    {
      value: Some({
        package_decl: pkg_decl,
        imports,
        rules,
        span: @ast.Span::merge(start_span, end_span),
      }),
      diagnostics: p.diagnostics,
    }
  } else {
    { value: None, diagnostics: p.diagnostics, }
  }
}

///|
/// Parse a standalone Rego query (e.g. `data.authz.allow` or `x := 1 + 2; x > 2`).
pub fn parse_query(source : String) -> ParseResult[@ast.Body] {
  let lex_res = @lexer.tokenize(source)
  let p = Parser::new(lex_res)
  let body = p.parse_body_until_eof()
  if p.diagnostics.is_empty() {
    { value: Some(body), diagnostics: p.diagnostics, }
  } else {
    { value: None, diagnostics: p.diagnostics, }
  }
}

///|
fn Parser::sync_top_level(self : Parser) -> Unit {
  while !self.is_eof() {
    match self.peek().kind {
      KwImport | KwDefault => break
      Ident(_) if !self.same_line_as_prev() => break
      _ => {
        let _ = self.advance()
      }
    }
  }
}

///|
fn Parser::parse_package_decl(self : Parser) -> @ast.PackageDecl? {
  let tok = self.peek()
  if !(tok.kind is KwPackage) {
    self.add_error(
      "expected `package` declaration at start of module, found \{tok.kind.describe()}",
      tok.span,
    )
    return None
  }
  let kw = self.advance()
  match self.parse_ref("in package declaration") {
    Some(path) => Some({ path, span: @ast.Span::merge(kw.span, path.span), })
    None => None
  }
}

///|
fn Parser::parse_import_decl(self : Parser) -> @ast.ImportDecl? {
  let kw = self.advance() // `import`
  match self.parse_ref("in import declaration") {
    None => None
    Some(path) => {
      let mut alias_name : String? = None
      let mut end_span = path.span
      if self.peek().kind is KwAs && self.same_line_as_prev() {
        let _ = self.advance()
        match self.expect_ident("after `as` in import") {
          Some((name, nspan)) => {
            alias_name = Some(name)
            end_span = nspan
          }
          None => ()
        }
      }
      Some({ path, alias_name, span: @ast.Span::merge(kw.span, end_span), })
    }
  }
}

///|
fn Parser::parse_rule(self : Parser) -> @ast.Rule? {
  // Default rule: `default <ref> := <expr>` (or `=`)
  if self.peek().kind is KwDefault {
    let kw = self.advance()
    let head = match self.parse_ref("after `default`") {
      Some(r) => r
      None => return None
    }
    match self.peek().kind {
      Assign | Unify => {
        let _ = self.advance()
      }
      _ => {
        self.add_error(
          "expected `:=` or `=` in default rule, found \{self.peek().kind.describe()}",
          self.peek().span,
        )
        return None
      }
    }
    let val = match self.parse_expr(true) {
      Some(v) => v
      None => return None
    }
    return Some({
      head,
      kind: Default(val),
      body: None,
      else_branches: [],
      span: @ast.Span::merge(kw.span, val.span()),
    })
  }

  // Standard / Function / Partial Set / Partial Object rule
  let head = match self.parse_ref("at start of rule") {
    Some(r) => r
    None => return None
  }
  let start_span = head.span

  // 1. Function rule: `f(args...) [:= val] [if ...] [else ...]`
  if self.peek().kind is LParen && self.same_line_as_prev() {
    let _ = self.advance()
    self.delim_depth = self.delim_depth + 1
    let params : Array[@ast.Expr] = []
    if !(self.peek().kind is RParen) {
      while true {
        match self.parse_expr(true) {
          Some(param) => params.push(param)
          None => break
        }
        if self.peek().kind is Comma {
          let _ = self.advance()
          if self.peek().kind is RParen {
            break
          }
        } else {
          break
        }
      }
    }
    self.delim_depth = self.delim_depth - 1
    let rp = if self.peek().kind is RParen {
      self.advance()
    } else {
      self.add_error(
        "expected `)` after function parameters, found \{self.peek().kind.describe()}",
        self.peek().span,
      )
      return None
    }
    let mut end_span = rp.span
    let val_opt = self.parse_optional_rule_value()
    match val_opt {
      Some(v) => end_span = v.span()
      None => ()
    }
    let body_opt = self.parse_optional_rule_body()
    match body_opt {
      Some(b) => end_span = b.span
      None => ()
    }
    if val_opt is None && body_opt is None {
      self.add_error(
        "function rule `\{head.to_rego()}` requires a return value (`:=`) or an `if` body",
        self.peek().span,
      )
      return None
    }
    let else_branches = self.parse_else_branches()
    if !else_branches.is_empty() {
      end_span = else_branches[else_branches.length() - 1].span
    }
    return Some({
      head,
      kind: Function(params, val_opt),
      body: body_opt,
      else_branches,
      span: @ast.Span::merge(start_span, end_span),
    })
  }

  // 2. Partial Set rule: `head contains elem [if ...]`
  if self.peek().kind is KwContains {
    let _ = self.advance()
    let elem = match self.parse_expr(true) {
      Some(e) => e
      None => return None
    }
    let mut end_span = elem.span()
    let body_opt = self.parse_optional_rule_body()
    match body_opt {
      Some(b) => end_span = b.span
      None => ()
    }
    return Some({
      head,
      kind: PartialSet(elem),
      body: body_opt,
      else_branches: [],
      span: @ast.Span::merge(start_span, end_span),
    })
  }

  // 3. Partial Object rule: `head[key] := value [if ...]`
  let last_is_bracket = if !head.parts.is_empty() {
    head.parts[head.parts.length() - 1] is Bracket(_, _)
  } else {
    false
  }
  if last_is_bracket &&
    (self.peek().kind is Assign || self.peek().kind is Unify) {
    let _ = self.advance()
    let val = match self.parse_expr(true) {
      Some(v) => v
      None => return None
    }
    let mut end_span = val.span()
    let body_opt = self.parse_optional_rule_body()
    match body_opt {
      Some(b) => end_span = b.span
      None => ()
    }
    let base_parts : Array[@ast.RefPart] = []
    for i = 0; i < head.parts.length() - 1; i = i + 1 {
      base_parts.push(head.parts[i])
    }
    let key_expr = match head.parts[head.parts.length() - 1] {
      Bracket(k, _) => k
      Dot(_, s) => @ast.Expr::Null(s)
    }
    let base_end = if base_parts.is_empty() {
      head.head_span
    } else {
      match base_parts[base_parts.length() - 1] {
        Dot(_, s) | Bracket(_, s) => s
      }
    }
    let base_head : @ast.Ref = {
      head: head.head,
      head_span: head.head_span,
      parts: base_parts,
      span: @ast.Span::merge(head.head_span, base_end),
    }
    return Some({
      head: base_head,
      kind: PartialObject(key_expr, val),
      body: body_opt,
      else_branches: [],
      span: @ast.Span::merge(start_span, end_span),
    })
  }

  // 4. Complete rule: `head [:= val] [if ...] [else ...]`
  let mut end_span = head.span
  let val_opt = self.parse_optional_rule_value()
  match val_opt {
    Some(v) => end_span = v.span()
    None => ()
  }

  // Helpful Rego v1 diagnostic if user writes legacy v0 `allow { ... }` without `if`
  if self.peek().kind is LBrace {
    self.add_error(
      "Rego v1 requires explicit `if` before rule body `{ ... }`",
      self.peek().span,
    )
    let _ = self.parse_braced_body()
    return None
  }

  let body_opt = self.parse_optional_rule_body()
  match body_opt {
    Some(b) => end_span = b.span
    None => ()
  }
  if val_opt is None && body_opt is None {
    self.add_error(
      "rule `\{head.to_rego()}` must specify `:=`, `=`, `contains`, or `if`",
      self.peek().span,
    )
    return None
  }
  let else_branches = self.parse_else_branches()
  if !else_branches.is_empty() {
    end_span = else_branches[else_branches.length() - 1].span
  }
  Some({
    head,
    kind: Complete(val_opt),
    body: body_opt,
    else_branches,
    span: @ast.Span::merge(start_span, end_span),
  })
}

///|
fn Parser::parse_optional_rule_value(self : Parser) -> @ast.Expr? {
  match self.peek().kind {
    Assign | Unify => {
      let _ = self.advance()
      self.parse_expr(true)
    }
    _ => None
  }
}

///|
fn Parser::parse_optional_rule_body(self : Parser) -> @ast.Body? {
  if !(self.peek().kind is KwIf) {
    return None
  }
  let _ = self.advance() // consume `if`
  if self.peek().kind is LBrace {
    self.parse_braced_body()
  } else {
    // Rego v1 single-statement rule body: `allow if input.is_admin`
    match self.parse_stmt() {
      Some(stmt) => Some({ stmts: [stmt], span: stmt.span, })
      None => None
    }
  }
}

///|
fn Parser::parse_else_branches(self : Parser) -> Array[@ast.ElseBranch] {
  let branches : Array[@ast.ElseBranch] = []
  while self.peek().kind is KwElse {
    let kw = self.advance()
    let mut end_span = kw.span
    let val_opt = self.parse_optional_rule_value()
    match val_opt {
      Some(v) => end_span = v.span()
      None => ()
    }
    let body_opt = if self.peek().kind is KwIf {
      self.parse_optional_rule_body()
    } else if self.peek().kind is LBrace {
      self.parse_braced_body()
    } else {
      None
    }
    match body_opt {
      Some(b) => end_span = b.span
      None => ()
    }
    if val_opt is None && body_opt is None {
      self.add_error(
        "`else` branch must specify a value (`:=`), `if`, or `{ ... }` body",
        self.peek().span,
      )
      break
    }
    branches.push({
      value: val_opt,
      body: body_opt,
      span: @ast.Span::merge(kw.span, end_span),
    })
  }
  branches
}

///|
fn Parser::parse_braced_body(self : Parser) -> @ast.Body? {
  if !(self.peek().kind is LBrace) {
    self.add_error(
      "expected `{` to start rule body, found \{self.peek().kind.describe()}",
      self.peek().span,
    )
    return None
  }
  let lb = self.advance()
  let stmts = self.parse_stmt_list(false)
  let rb = if self.peek().kind is RBrace {
    self.advance()
  } else {
    self.add_error(
      "expected `}` to close rule body, found \{self.peek().kind.describe()}",
      self.peek().span,
    )
    self.prev()
  }
  Some({ stmts, span: @ast.Span::merge(lb.span, rb.span), })
}

///|
fn Parser::parse_body_until_eof(self : Parser) -> @ast.Body {
  let start = self.peek().span
  let stmts : Array[@ast.Stmt] = []
  while !self.is_eof() {
    self.consume_semicolons()
    if self.is_eof() {
      break
    }
    let before = self.pos
    match self.parse_stmt() {
      Some(st) => stmts.push(st)
      None => if self.pos == before { let _ = self.advance() }
    }
    if !self.is_eof() &&
      !(self.peek().kind is Semicolon) &&
      self.same_line_as_prev() {
      self.add_error(
        "expected `;` or newline between statements, found \{self.peek().kind.describe()}",
        self.peek().span,
      )
    }
  }
  let span = if stmts.is_empty() {
    start
  } else {
    @ast.Span::merge(stmts[0].span, stmts[stmts.length() - 1].span)
  }
  { stmts, span, }
}

///|
/// Parse statements inside `{ ... }` (`stop_on_rbracket = false`) or `[ ... | body ]` (`stop_on_rbracket = true`).
fn Parser::parse_stmt_list(
  self : Parser,
  stop_on_rbracket : Bool,
) -> Array[@ast.Stmt] {
  let stmts : Array[@ast.Stmt] = []
  while !self.is_eof() {
    self.consume_semicolons()
    if self.is_eof() {
      break
    }
    if stop_on_rbracket && self.peek().kind is RBracket {
      break
    }
    if !stop_on_rbracket && self.peek().kind is RBrace {
      break
    }
    let before = self.pos
    match self.parse_stmt() {
      Some(st) => stmts.push(st)
      None => if self.pos == before { let _ = self.advance() }
    }
    let at_end = self.is_eof() ||
      (stop_on_rbracket && self.peek().kind is RBracket) ||
      (!stop_on_rbracket && self.peek().kind is RBrace)
    if !at_end && !(self.peek().kind is Semicolon) && self.same_line_as_prev() {
      self.add_error(
        "expected `;` or newline between statements, found \{self.peek().kind.describe()}",
        self.peek().span,
      )
    }
  }
  stmts
}

///|
fn Parser::parse_stmt(self : Parser) -> @ast.Stmt? {
  let start_span = self.peek().span
  let kind_opt : (@ast.StmtKind, @ast.Span)? = match self.peek().kind {
    KwSome => self.parse_some_stmt()
    KwEvery => self.parse_every_stmt()
    KwNot => {
      let kw = self.advance()
      match self.parse_expr(true) {
        Some(e) => Some((NotStmt(e), @ast.Span::merge(kw.span, e.span())))
        None => None
      }
    }
    _ =>
      match self.parse_expr_or_in_kv(true) {
        Some(e) => Some((ExprStmt(e), e.span()))
        None => None
      }
  }

  match kind_opt {
    None => None
    Some((kind, base_span)) => {
      let with_mods : Array[@ast.WithModifier] = []
      let mut end_span = base_span
      while self.peek().kind is KwWith {
        let wkw = self.advance()
        let target = match self.parse_ref("after `with`") {
          Some(r) => r
          None => break
        }
        if !(self.peek().kind is KwAs) {
          self.add_error(
            "expected `as` after `with` target, found \{self.peek().kind.describe()}",
            self.peek().span,
          )
          break
        }
        let _ = self.advance()
        match self.parse_expr(true) {
          Some(val) => {
            let wspan = @ast.Span::merge(wkw.span, val.span())
            with_mods.push({ target, value: val, span: wspan, })
            end_span = val.span()
          }
          None => break
        }
      }
      Some({ kind, with_mods, span: @ast.Span::merge(start_span, end_span), })
    }
  }
}

///|
fn Parser::parse_some_stmt(self : Parser) -> (@ast.StmtKind, @ast.Span)? {
  let kw = self.advance() // `some`
  let first = match self.parse_bitwise_or(true) {
    Some(e) => e
    None => return None
  }
  // `some v in coll`
  if self.peek().kind is KwIn {
    let _ = self.advance()
    match self.parse_expr(true) {
      Some(coll) =>
        return Some(
          (SomeIn(None, first, coll), @ast.Span::merge(kw.span, coll.span())),
        )
      None => return None
    }
  }
  // `some k, v in coll` OR `some x, y, z`
  if self.peek().kind is Comma {
    let _ = self.advance()
    let second = match self.parse_bitwise_or(true) {
      Some(e) => e
      None => return None
    }
    if self.peek().kind is KwIn {
      let _ = self.advance()
      match self.parse_expr(true) {
        Some(coll) =>
          return Some(
            (
              SomeIn(Some(first), second, coll),
              @ast.Span::merge(kw.span, coll.span()),
            ),
          )
        None => return None
      }
    }
    // Plain `some x, y, ...`
    let vars : Array[String] = []
    let mut end_span = second.span()
    match first {
      Var(n, _) => vars.push(n)
      _ => {
        self.add_error(
          "expected variable identifier in `some` declaration",
          first.span(),
        )
        return None
      }
    }
    match second {
      Var(n, _) => vars.push(n)
      _ => {
        self.add_error(
          "expected variable identifier in `some` declaration",
          second.span(),
        )
        return None
      }
    }
    while self.peek().kind is Comma {
      let _ = self.advance()
      match self.expect_ident("in `some` declaration") {
        Some((n, nspan)) => {
          vars.push(n)
          end_span = nspan
        }
        None => return None
      }
    }
    return Some((SomeDecl(vars), @ast.Span::merge(kw.span, end_span)))
  }
  // Single `some x`
  match first {
    Var(n, s) => Some((SomeDecl([n]), @ast.Span::merge(kw.span, s)))
    _ => {
      self.add_error(
        "expected variable identifier or `in` clause after `some`",
        first.span(),
      )
      None
    }
  }
}

///|
fn Parser::parse_every_stmt(self : Parser) -> (@ast.StmtKind, @ast.Span)? {
  let kw = self.advance() // `every`
  let first = match self.parse_bitwise_or(true) {
    Some(e) => e
    None => return None
  }
  let (k_opt, v) : (@ast.Expr?, @ast.Expr) = if self.peek().kind is Comma {
    let _ = self.advance()
    match self.parse_bitwise_or(true) {
      Some(second) => (Some(first), second)
      None => return None
    }
  } else {
    (None, first)
  }
  if !(self.peek().kind is KwIn) {
    self.add_error(
      "expected `in` in `every` quantifier, found \{self.peek().kind.describe()}",
      self.peek().span,
    )
    return None
  }
  let _ = self.advance()
  let coll = match self.parse_expr(true) {
    Some(c) => c
    None => return None
  }
  match self.parse_braced_body() {
    Some(body) =>
      Some((Every(k_opt, v, coll, body), @ast.Span::merge(kw.span, body.span)))
    None => None
  }
}

///|
/// Parse an expression that may also be a `k, v in coll` membership check.
fn Parser::parse_expr_or_in_kv(self : Parser, allow_pipe : Bool) -> @ast.Expr? {
  let first = match self.parse_expr(allow_pipe) {
    Some(e) => e
    None => return None
  }
  if self.peek().kind is Comma && self.same_line_as_prev() {
    let saved_pos = self.pos
    let saved_diags = self.diagnostics.length()
    let _ = self.advance() // `,`
    match self.parse_bitwise_or(allow_pipe) {
      Some(second) if self.peek().kind is KwIn => {
        let _ = self.advance() // `in`
        match self.parse_bitwise_or(allow_pipe) {
          Some(coll) =>
            return Some(
              InKeyVal(
                first,
                second,
                coll,
                @ast.Span::merge(first.span(), coll.span()),
              ),
            )
          None => return None
        }
      }
      _ => {
        self.pos = saved_pos
        while self.diagnostics.length() > saved_diags {
          let _ = self.diagnostics.pop()
        }
      }
    }
  }
  Some(first)
}

///|
/// Top-level expression precedence: Assignment / Unification (`:=`, `=`).
fn Parser::parse_expr(self : Parser, allow_pipe : Bool) -> @ast.Expr? {
  let lhs = match self.parse_comparison(allow_pipe) {
    Some(e) => e
    None => return None
  }
  match self.peek().kind {
    Assign => {
      let _ = self.advance()
      match self.parse_expr(allow_pipe) {
        Some(rhs) =>
          Some(
            Binary(Assign, lhs, rhs, @ast.Span::merge(lhs.span(), rhs.span())),
          )
        None => None
      }
    }
    Unify => {
      let _ = self.advance()
      match self.parse_expr(allow_pipe) {
        Some(rhs) =>
          Some(
            Binary(Unify, lhs, rhs, @ast.Span::merge(lhs.span(), rhs.span())),
          )
        None => None
      }
    }
    _ => Some(lhs)
  }
}

///|
/// Comparison & membership (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`).
fn Parser::parse_comparison(self : Parser, allow_pipe : Bool) -> @ast.Expr? {
  let mut lhs = match self.parse_bitwise_or(allow_pipe) {
    Some(e) => e
    None => return None
  }
  while true {
    let op_opt : @ast.BinOp? = match self.peek().kind {
      Eq => Some(Eq)
      Neq => Some(Neq)
      Lt => Some(Lt)
      Lte => Some(Lte)
      Gt => Some(Gt)
      Gte => Some(Gte)
      KwIn => Some(In)
      _ => None
    }
    match op_opt {
      Some(op) => {
        let _ = self.advance()
        match self.parse_bitwise_or(allow_pipe) {
          Some(rhs) =>
            lhs = Binary(op, lhs, rhs, @ast.Span::merge(lhs.span(), rhs.span()))
          None => return None
        }
      }
      None => break
    }
  }
  Some(lhs)
}

///|
/// Set union (`|`), disabled at top level of comprehensions (`allow_pipe = false`).
fn Parser::parse_bitwise_or(self : Parser, allow_pipe : Bool) -> @ast.Expr? {
  let mut lhs = match self.parse_bitwise_and() {
    Some(e) => e
    None => return None
  }
  while allow_pipe && self.peek().kind is Pipe {
    let _ = self.advance()
    match self.parse_bitwise_and() {
      Some(rhs) =>
        lhs = Binary(BitOr, lhs, rhs, @ast.Span::merge(lhs.span(), rhs.span()))
      None => return None
    }
  }
  Some(lhs)
}

///|
/// Set intersection (`&`).
fn Parser::parse_bitwise_and(self : Parser) -> @ast.Expr? {
  let mut lhs = match self.parse_additive() {
    Some(e) => e
    None => return None
  }
  while self.peek().kind is Amp {
    let _ = self.advance()
    match self.parse_additive() {
      Some(rhs) =>
        lhs = Binary(BitAnd, lhs, rhs, @ast.Span::merge(lhs.span(), rhs.span()))
      None => return None
    }
  }
  Some(lhs)
}

///|
/// Additive (`+`, `-`).
fn Parser::parse_additive(self : Parser) -> @ast.Expr? {
  let mut lhs = match self.parse_multiplicative() {
    Some(e) => e
    None => return None
  }
  while true {
    match self.peek().kind {
      Plus => {
        let _ = self.advance()
        match self.parse_multiplicative() {
          Some(rhs) =>
            lhs = Binary(
              Add,
              lhs,
              rhs,
              @ast.Span::merge(lhs.span(), rhs.span()),
            )
          None => return None
        }
      }
      Minus if self.same_line_as_prev() || self.delim_depth > 0 => {
        let _ = self.advance()
        match self.parse_multiplicative() {
          Some(rhs) =>
            lhs = Binary(
              Sub,
              lhs,
              rhs,
              @ast.Span::merge(lhs.span(), rhs.span()),
            )
          None => return None
        }
      }
      _ => break
    }
  }
  Some(lhs)
}

///|
/// Multiplicative (`*`, `/`, `%`).
fn Parser::parse_multiplicative(self : Parser) -> @ast.Expr? {
  let mut lhs = match self.parse_unary() {
    Some(e) => e
    None => return None
  }
  while true {
    let op_opt : @ast.BinOp? = match self.peek().kind {
      Star => Some(Mul)
      Slash => Some(Div)
      Percent => Some(Mod)
      _ => None
    }
    match op_opt {
      Some(op) => {
        let _ = self.advance()
        match self.parse_unary() {
          Some(rhs) =>
            lhs = Binary(op, lhs, rhs, @ast.Span::merge(lhs.span(), rhs.span()))
          None => return None
        }
      }
      None => break
    }
  }
  Some(lhs)
}

///|
/// Unary negation (`-expr`).
fn Parser::parse_unary(self : Parser) -> @ast.Expr? {
  if self.peek().kind is Minus {
    let m = self.advance()
    match self.parse_unary() {
      Some(inner) =>
        Some(Unary(Neg, inner, @ast.Span::merge(m.span, inner.span())))
      None => None
    }
  } else {
    self.parse_postfix()
  }
}

///|
/// Postfix chain: `.field`, `[index]`, and `(args...)` calls.
fn Parser::parse_postfix(self : Parser) -> @ast.Expr? {
  let mut expr = match self.parse_primary() {
    Some(e) => e
    None => return None
  }
  while true {
    match self.peek().kind {
      Dot => {
        let _ = self.advance()
        let next_tok = self.peek()
        match token_as_dot_name(next_tok.kind) {
          Some(field) => {
            let _ = self.advance()
            expr = match expr {
              Var(head, hspan) =>
                Ref({
                  head,
                  head_span: hspan,
                  parts: [Dot(field, next_tok.span)],
                  span: @ast.Span::merge(hspan, next_tok.span),
                })
              Ref(r) => {
                let parts = r.parts
                parts.push(Dot(field, next_tok.span))
                Ref({
                  head: r.head,
                  head_span: r.head_span,
                  parts,
                  span: @ast.Span::merge(r.span, next_tok.span),
                })
              }
              other =>
                Index(
                  other,
                  Str(field, next_tok.span),
                  @ast.Span::merge(other.span(), next_tok.span),
                )
            }
          }
          None => {
            self.add_error(
              "expected field name after `.`, found \{next_tok.kind.describe()}",
              next_tok.span,
            )
            return None
          }
        }
      }
      LBracket if self.same_line_as_prev() || self.delim_depth > 0 => {
        let lb = self.advance()
        self.delim_depth = self.delim_depth + 1
        let idx = match self.parse_expr(true) {
          Some(i) => i
          None => {
            self.delim_depth = self.delim_depth - 1
            return None
          }
        }
        self.delim_depth = self.delim_depth - 1
        let rb = if self.peek().kind is RBracket {
          self.advance()
        } else {
          self.add_error(
            "expected `]` after index expression, found \{self.peek().kind.describe()}",
            self.peek().span,
          )
          return None
        }
        let bspan = @ast.Span::merge(lb.span, rb.span)
        expr = match expr {
          Var(head, hspan) =>
            Ref({
              head,
              head_span: hspan,
              parts: [Bracket(idx, bspan)],
              span: @ast.Span::merge(hspan, rb.span),
            })
          Ref(r) => {
            let parts = r.parts
            parts.push(Bracket(idx, bspan))
            Ref({
              head: r.head,
              head_span: r.head_span,
              parts,
              span: @ast.Span::merge(r.span, rb.span),
            })
          }
          other => Index(other, idx, @ast.Span::merge(other.span(), rb.span))
        }
      }
      LParen if self.same_line_as_prev() => {
        let callee_opt : @ast.Ref? = match expr {
          Var(head, hspan) =>
            Some({ head, head_span: hspan, parts: [], span: hspan, })
          Ref(r) => Some(r)
          _ => None
        }
        match callee_opt {
          None => {
            self.add_error(
              "only identifiers or dotted references can be called as functions",
              self.peek().span,
            )
            return None
          }
          Some(callee) => {
            let _ = self.advance() // `(`
            self.delim_depth = self.delim_depth + 1
            let args : Array[@ast.Expr] = []
            if !(self.peek().kind is RParen) {
              while true {
                match self.parse_expr(true) {
                  Some(arg) => args.push(arg)
                  None => {
                    self.delim_depth = self.delim_depth - 1
                    return None
                  }
                }
                if self.peek().kind is Comma {
                  let _ = self.advance()
                  if self.peek().kind is RParen {
                    break
                  }
                } else {
                  break
                }
              }
            }
            self.delim_depth = self.delim_depth - 1
            let rp = if self.peek().kind is RParen {
              self.advance()
            } else {
              self.add_error(
                "expected `)` after call arguments, found \{self.peek().kind.describe()}",
                self.peek().span,
              )
              return None
            }
            expr = Call(callee, args, @ast.Span::merge(callee.span, rp.span))
          }
        }
      }
      _ => break
    }
  }
  Some(expr)
}

///|
/// Primary terms: literals, variables, `set()`, `(expr)`, `[...]`, `{...}`, and comprehensions.
fn Parser::parse_primary(self : Parser) -> @ast.Expr? {
  let tok = self.peek()
  match tok.kind {
    KwNull => {
      let _ = self.advance()
      Some(Null(tok.span))
    }
    KwTrue => {
      let _ = self.advance()
      Some(Bool(true, tok.span))
    }
    KwFalse => {
      let _ = self.advance()
      Some(Bool(false, tok.span))
    }
    Number(v, raw) => {
      let _ = self.advance()
      Some(Number(v, raw, tok.span))
    }
    Str(s) | RawStr(s) => {
      let _ = self.advance()
      Some(Str(s, tok.span))
    }
    Ident("_") => {
      let _ = self.advance()
      Some(Wildcard(tok.span))
    }
    KwContains if self.peek_at(1).kind is LParen &&
      tok.span.end_line == self.peek_at(1).span.start_line => {
      let _ = self.advance()
      Some(Var("contains", tok.span))
    }
    Ident("set") if self.peek_at(1).kind is LParen &&
      self.peek_at(2).kind is RParen &&
      tok.span.end_line == self.peek_at(1).span.start_line => {
      let _ = self.advance() // `set`
      let _ = self.advance() // `(`
      let rp = self.advance() // `)`
      Some(Set([], @ast.Span::merge(tok.span, rp.span)))
    }
    Ident(name) => {
      let _ = self.advance()
      Some(Var(name, tok.span))
    }
    LParen => {
      let _ = self.advance()
      self.delim_depth = self.delim_depth + 1
      let inner = self.parse_expr(true)
      self.delim_depth = self.delim_depth - 1
      if self.peek().kind is RParen {
        let _ = self.advance()
        inner
      } else {
        self.add_error(
          "expected `)` to close parenthesized expression, found \{self.peek().kind.describe()}",
          self.peek().span,
        )
        None
      }
    }
    LBracket => self.parse_array_or_comp()
    LBrace => self.parse_brace_literal_or_comp()
    _ => {
      self.add_error(
        "expected expression, found \{tok.kind.describe()}",
        tok.span,
      )
      None
    }
  }
}

///|
fn Parser::parse_array_or_comp(self : Parser) -> @ast.Expr? {
  let lb = self.advance() // `[`
  if self.peek().kind is RBracket {
    let rb = self.advance()
    return Some(Array([], @ast.Span::merge(lb.span, rb.span)))
  }
  self.delim_depth = self.delim_depth + 1
  let first = match self.parse_expr(false) {
    Some(e) => e
    None => {
      self.delim_depth = self.delim_depth - 1
      return None
    }
  }
  // Array comprehension: `[term | body]`
  if self.peek().kind is Pipe {
    let _ = self.advance()
    self.delim_depth = self.delim_depth - 1
    let body_start = self.peek().span
    let stmts = self.parse_stmt_list(true)
    let rb = if self.peek().kind is RBracket {
      self.advance()
    } else {
      self.add_error(
        "expected `]` to close array comprehension, found \{self.peek().kind.describe()}",
        self.peek().span,
      )
      return None
    }
    let body_span = if stmts.is_empty() {
      body_start
    } else {
      @ast.Span::merge(stmts[0].span, stmts[stmts.length() - 1].span)
    }
    return Some(
      ArrayComp(
        first,
        { stmts, span: body_span, },
        @ast.Span::merge(lb.span, rb.span),
      ),
    )
  }
  // Array literal: `[e1, e2, ...]`
  let items : Array[@ast.Expr] = [first]
  while self.peek().kind is Comma {
    let _ = self.advance()
    if self.peek().kind is RBracket {
      break
    }
    match self.parse_expr(true) {
      Some(e) => items.push(e)
      None => {
        self.delim_depth = self.delim_depth - 1
        return None
      }
    }
  }
  self.delim_depth = self.delim_depth - 1
  let rb = if self.peek().kind is RBracket {
    self.advance()
  } else {
    self.add_error(
      "expected `]` to close array literal, found \{self.peek().kind.describe()}",
      self.peek().span,
    )
    return None
  }
  Some(Array(items, @ast.Span::merge(lb.span, rb.span)))
}

///|
fn Parser::parse_brace_literal_or_comp(self : Parser) -> @ast.Expr? {
  let lb = self.advance() // `{`
  if self.peek().kind is RBrace {
    let rb = self.advance()
    return Some(Object([], @ast.Span::merge(lb.span, rb.span)))
  }
  self.delim_depth = self.delim_depth + 1
  let first = match self.parse_expr(false) {
    Some(e) => e
    None => {
      self.delim_depth = self.delim_depth - 1
      return None
    }
  }

  // Object literal or Object comprehension: `{k: v, ...}` / `{k: v | body}`
  if self.peek().kind is Colon {
    let _ = self.advance()
    let first_val = match self.parse_expr(false) {
      Some(v) => v
      None => {
        self.delim_depth = self.delim_depth - 1
        return None
      }
    }
    if self.peek().kind is Pipe {
      let _ = self.advance()
      self.delim_depth = self.delim_depth - 1
      let body_start = self.peek().span
      let stmts = self.parse_stmt_list(false)
      let rb = if self.peek().kind is RBrace {
        self.advance()
      } else {
        self.add_error(
          "expected `}` to close object comprehension, found \{self.peek().kind.describe()}",
          self.peek().span,
        )
        return None
      }
      let body_span = if stmts.is_empty() {
        body_start
      } else {
        @ast.Span::merge(stmts[0].span, stmts[stmts.length() - 1].span)
      }
      return Some(
        ObjectComp(
          first,
          first_val,
          { stmts, span: body_span, },
          @ast.Span::merge(lb.span, rb.span),
        ),
      )
    }
    let entries : Array[@ast.ObjectEntry] = [
      {
        key: first,
        value: first_val,
        span: @ast.Span::merge(first.span(), first_val.span()),
      },
    ]
    while self.peek().kind is Comma {
      let _ = self.advance()
      if self.peek().kind is RBrace {
        break
      }
      let k = match self.parse_expr(true) {
        Some(ke) => ke
        None => {
          self.delim_depth = self.delim_depth - 1
          return None
        }
      }
      if !(self.peek().kind is Colon) {
        self.add_error(
          "expected `:` after object key, found \{self.peek().kind.describe()}",
          self.peek().span,
        )
        self.delim_depth = self.delim_depth - 1
        return None
      }
      let _ = self.advance()
      let v = match self.parse_expr(true) {
        Some(ve) => ve
        None => {
          self.delim_depth = self.delim_depth - 1
          return None
        }
      }
      entries.push({
        key: k,
        value: v,
        span: @ast.Span::merge(k.span(), v.span()),
      })
    }
    self.delim_depth = self.delim_depth - 1
    let rb = if self.peek().kind is RBrace {
      self.advance()
    } else {
      self.add_error(
        "expected `}` to close object literal, found \{self.peek().kind.describe()}",
        self.peek().span,
      )
      return None
    }
    return Some(Object(entries, @ast.Span::merge(lb.span, rb.span)))
  }

  // Set comprehension: `{term | body}`
  if self.peek().kind is Pipe {
    let _ = self.advance()
    self.delim_depth = self.delim_depth - 1
    let body_start = self.peek().span
    let stmts = self.parse_stmt_list(false)
    let rb = if self.peek().kind is RBrace {
      self.advance()
    } else {
      self.add_error(
        "expected `}` to close set comprehension, found \{self.peek().kind.describe()}",
        self.peek().span,
      )
      return None
    }
    let body_span = if stmts.is_empty() {
      body_start
    } else {
      @ast.Span::merge(stmts[0].span, stmts[stmts.length() - 1].span)
    }
    return Some(
      SetComp(
        first,
        { stmts, span: body_span, },
        @ast.Span::merge(lb.span, rb.span),
      ),
    )
  }

  // Set literal: `{e1, e2, ...}`
  let items : Array[@ast.Expr] = [first]
  while self.peek().kind is Comma {
    let _ = self.advance()
    if self.peek().kind is RBrace {
      break
    }
    match self.parse_expr(true) {
      Some(e) => items.push(e)
      None => {
        self.delim_depth = self.delim_depth - 1
        return None
      }
    }
  }
  self.delim_depth = self.delim_depth - 1
  let rb = if self.peek().kind is RBrace {
    self.advance()
  } else {
    self.add_error(
      "expected `}` to close set literal, found \{self.peek().kind.describe()}",
      self.peek().span,
    )
    return None
  }
  Some(Set(items, @ast.Span::merge(lb.span, rb.span)))
}
