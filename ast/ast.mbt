///|
/// Source span (1-based line and column, inclusive start and end).
#derive(Eq, Debug)
pub(all) struct Span {
  start_line : Int32
  start_col : Int32
  end_line : Int32
  end_col : Int32
}

///|
/// Construct a `Span` covering from `start` through `end`.
pub fn Span::merge(start : Span, end : Span) -> Span {
  {
    start_line: start.start_line,
    start_col: start.start_col,
    end_line: end.end_line,
    end_col: end.end_col,
  }
}

///|
/// Structured diagnostic reported by lexer, parser, or static checker.
#derive(Eq, Debug)
pub(all) struct Diagnostic {
  phase : String
  message : String
  span : Span
}

///|
/// Format diagnostic as `[phase] line:col: message`.
pub fn Diagnostic::format(self : Diagnostic) -> String {
  "[\{self.phase}] \{self.span.start_line}:\{self.span.start_col}: \{self.message}"
}

///|
/// A reference segment following the root identifier (e.g. `.user` or `["x-id"]`).
#derive(Eq, Debug)
pub(all) enum RefPart {
  Dot(String, Span)
  Bracket(Expr, Span)
}

///|
/// A dotted/bracketed reference such as `data.authz.roles[0]` or `input.user.name`.
#derive(Eq, Debug)
pub(all) struct Ref {
  head : String
  head_span : Span
  parts : Array[RefPart]
  span : Span
}

///|
/// Binary operators supported in Rego v1 expressions.
#derive(Eq, Debug)
pub(all) enum BinOp {
  Assign // :=
  Unify // =
  Eq // ==
  Neq // !=
  Lt // <
  Lte // <=
  Gt // >
  Gte // >=
  In // in
  Add // +
  Sub // -
  Mul // *
  Div // /
  Mod // %
  BitAnd // & (set intersection)
  BitOr // | (set union)
}

///|
/// Unary operators supported in Rego v1 expressions.
#derive(Eq, Debug)
pub(all) enum UnaryOp {
  Neg // -x
}

///|
/// Object literal entry `key: value`.
#derive(Eq, Debug)
pub(all) struct ObjectEntry {
  key : Expr
  value : Expr
  span : Span
}

///|
/// Expression / Term node in Rego v1.
#derive(Eq, Debug)
pub(all) enum Expr {
  Null(Span)
  Bool(Bool, Span)
  Number(Double, String, Span)
  Str(String, Span)
  Wildcard(Span)
  Var(String, Span)
  Ref(Ref)
  Array(Array[Expr], Span)
  Set(Array[Expr], Span)
  Object(Array[ObjectEntry], Span)
  ArrayComp(Expr, Body, Span)
  SetComp(Expr, Body, Span)
  ObjectComp(Expr, Expr, Body, Span)
  Call(Ref, Array[Expr], Span)
  Index(Expr, Expr, Span)
  Unary(UnaryOp, Expr, Span)
  Binary(BinOp, Expr, Expr, Span)
  InKeyVal(Expr, Expr, Expr, Span) // k, v in collection
}

///|
/// Extract source span of an expression.
pub fn Expr::span(self : Expr) -> Span {
  match self {
    Null(s)
    | Bool(_, s)
    | Number(_, _, s)
    | Str(_, s)
    | Wildcard(s)
    | Var(_, s)
    | Array(_, s)
    | Set(_, s)
    | Object(_, s)
    | ArrayComp(_, _, s)
    | SetComp(_, _, s)
    | ObjectComp(_, _, _, s)
    | Call(_, _, s)
    | Index(_, _, s)
    | Unary(_, _, s)
    | Binary(_, _, _, s)
    | InKeyVal(_, _, _, s) => s
    Ref(r) => r.span
  }
}

///|
/// `with <target> as <value>` mocking modifier attached to a statement.
#derive(Eq, Debug)
pub(all) struct WithModifier {
  target : Ref
  value : Expr
  span : Span
}

///|
/// Statement kinds inside a Rego rule body or query.
#derive(Eq, Debug)
pub(all) enum StmtKind {
  ExprStmt(Expr)
  NotStmt(Expr)
  SomeDecl(Array[String]) // some x, y
  SomeIn(Expr?, Expr, Expr) // some [k,] v in coll
  Every(Expr?, Expr, Expr, Body) // every [k,] v in coll { body }
}

///|
/// A statement in a rule body or query, with optional `with` modifiers.
#derive(Eq, Debug)
pub(all) struct Stmt {
  kind : StmtKind
  with_mods : Array[WithModifier]
  span : Span
}

///|
/// A Rego rule body or standalone query (ordered list of statements).
#derive(Eq, Debug)
pub(all) struct Body {
  stmts : Array[Stmt]
  span : Span
}

///|
/// `package <path>` declaration.
#derive(Eq, Debug)
pub(all) struct PackageDecl {
  path : Ref
  span : Span
}

///|
/// `import <path> [as <alias>]` declaration.
#derive(Eq, Debug)
pub(all) struct ImportDecl {
  path : Ref
  alias_name : String?
  span : Span
}

///|
/// Kind of rule head in Rego v1.
#derive(Eq, Debug)
pub(all) enum RuleKind {
  Default(Expr) // default name := value
  Complete(Expr?) // allow [:= value] [if ...]
  PartialSet(Expr) // deny contains elem [if ...]
  PartialObject(Expr, Expr) // obj[key] := value [if ...]
  Function(Array[Expr], Expr?) // f(p1, p2) [:= value] [if ...]
}

///|
/// Chained `else` branch attached to a complete or function rule.
#derive(Eq, Debug)
pub(all) struct ElseBranch {
  value : Expr?
  body : Body?
  span : Span
}

///|
/// Top-level rule declaration in a Rego v1 module.
#derive(Eq, Debug)
pub(all) struct Rule {
  head : Ref
  kind : RuleKind
  body : Body?
  else_branches : Array[ElseBranch]
  span : Span
}

///|
/// A complete parsed Rego v1 module (`.rego` file).
#derive(Eq, Debug)
pub(all) struct Module {
  package_decl : PackageDecl
  imports : Array[ImportDecl]
  rules : Array[Rule]
  span : Span
}

///|
/// Render a `Ref` back to human-readable Rego notation (e.g. `data.authz["v1"].allow`).
pub fn Ref::to_rego(self : Ref) -> String {
  let buf = StringBuilder()
  buf.write_string(self.head)
  for part in self.parts {
    match part {
      Dot(name, _) => {
        buf.write_char('.')
        buf.write_string(name)
      }
      Bracket(expr, _) => {
        buf.write_char('[')
        buf.write_string(expr.to_rego())
        buf.write_char(']')
      }
    }
  }
  buf.to_string()
}

///|
/// Render a `BinOp` as its Rego source operator token.
pub fn BinOp::to_rego(self : BinOp) -> String {
  match self {
    Assign => ":="
    Unify => "="
    Eq => "=="
    Neq => "!="
    Lt => "<"
    Lte => "<="
    Gt => ">"
    Gte => ">="
    In => "in"
    Add => "+"
    Sub => "-"
    Mul => "*"
    Div => "/"
    Mod => "%"
    BitAnd => "&"
    BitOr => "|"
  }
}

///|
/// Render an `Expr` into canonical, deterministic Rego source notation (useful for diagnostics & snapshot tests).
pub fn Expr::to_rego(self : Expr) -> String {
  match self {
    Null(_) => "null"
    Bool(true, _) => "true"
    Bool(false, _) => "false"
    Number(_, raw, _) => raw
    Str(s, _) => "\"\{s}\""
    Wildcard(_) => "_"
    Var(name, _) => name
    Ref(r) => r.to_rego()
    Array(items, _) => {
      let buf = StringBuilder()
      buf.write_char('[')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(items[i].to_rego())
      }
      buf.write_char(']')
      buf.to_string()
    }
    Set(items, _) =>
      if items.is_empty() {
        "set()"
      } else {
        let buf = StringBuilder()
        buf.write_char('{')
        for i = 0; i < items.length(); i = i + 1 {
          if i > 0 {
            buf.write_string(", ")
          }
          buf.write_string(items[i].to_rego())
        }
        buf.write_char('}')
        buf.to_string()
      }
    Object(entries, _) => {
      let buf = StringBuilder()
      buf.write_char('{')
      for i = 0; i < entries.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(entries[i].key.to_rego())
        buf.write_string(": ")
        buf.write_string(entries[i].value.to_rego())
      }
      buf.write_char('}')
      buf.to_string()
    }
    ArrayComp(term, body, _) => "[\{term.to_rego()} | \{body.to_rego_inline()}]"
    SetComp(term, body, _) => "{\{term.to_rego()} | \{body.to_rego_inline()}}"
    ObjectComp(k, v, body, _) =>
      "{\{k.to_rego()}: \{v.to_rego()} | \{body.to_rego_inline()}}"
    Call(callee, args, _) => {
      let buf = StringBuilder()
      buf.write_string(callee.to_rego())
      buf.write_char('(')
      for i = 0; i < args.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(args[i].to_rego())
      }
      buf.write_char(')')
      buf.to_string()
    }
    Index(target, idx, _) => "\{target.to_rego()}[\{idx.to_rego()}]"
    Unary(Neg, e, _) => "-\{e.to_rego()}"
    Binary(op, lhs, rhs, _) =>
      "(\{lhs.to_rego()} \{op.to_rego()} \{rhs.to_rego()})"
    InKeyVal(k, v, coll, _) =>
      "(\{k.to_rego()}, \{v.to_rego()} in \{coll.to_rego()})"
  }
}

///|
/// Render a `Stmt` into concise Rego notation.
pub fn Stmt::to_rego(self : Stmt) -> String {
  let base = match self.kind {
    ExprStmt(e) => e.to_rego()
    NotStmt(e) => "not \{e.to_rego()}"
    SomeDecl(vars) => {
      let buf = StringBuilder()
      buf.write_string("some ")
      for i = 0; i < vars.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(vars[i])
      }
      buf.to_string()
    }
    SomeIn(k_opt, v, coll) =>
      match k_opt {
        Some(k) => "some \{k.to_rego()}, \{v.to_rego()} in \{coll.to_rego()}"
        None => "some \{v.to_rego()} in \{coll.to_rego()}"
      }
    Every(k_opt, v, coll, body) =>
      match k_opt {
        Some(k) =>
          "every \{k.to_rego()}, \{v.to_rego()} in \{coll.to_rego()} { \{body.to_rego_inline()} }"
        None =>
          "every \{v.to_rego()} in \{coll.to_rego()} { \{body.to_rego_inline()} }"
      }
  }
  if self.with_mods.is_empty() {
    base
  } else {
    let buf = StringBuilder()
    buf.write_string(base)
    for wm in self.with_mods {
      buf.write_string(" with ")
      buf.write_string(wm.target.to_rego())
      buf.write_string(" as ")
      buf.write_string(wm.value.to_rego())
    }
    buf.to_string()
  }
}

///|
/// Render a `Body` inline with `; ` separators.
pub fn Body::to_rego_inline(self : Body) -> String {
  let buf = StringBuilder()
  for i = 0; i < self.stmts.length(); i = i + 1 {
    if i > 0 {
      buf.write_string("; ")
    }
    buf.write_string(self.stmts[i].to_rego())
  }
  buf.to_string()
}
