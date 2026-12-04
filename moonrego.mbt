///|
/// Re-export shared source span and diagnostic types from `@ast`.
pub using @ast {type Span, type Diagnostic}

///|
/// Core runtime value representation for Rego evaluation.
/// Follows the JSON-superset data model of OPA Rego (including `Undefined` and `Set`).
#derive(Eq, Debug)
pub(all) enum Value {
  Undefined
  Null
  Bool(Bool)
  Number(Double)
  Str(String)
  Array(Array[Value])
  Set(Array[Value])
  Object(Array[(String, Value)])
}

///|
/// Return the semantic version of `moonrego`.
pub fn version() -> String {
  "0.1.0-dev"
}

///|
/// Tokenize a Rego v1 source string.
pub fn lex(source : String) -> @lexer.LexResult {
  @lexer.tokenize(source)
}

///|
/// Parse a complete Rego v1 module (`.rego` file) into an AST `Module`.
pub fn parse_module(source : String) -> @parser.ParseResult[@ast.Module] {
  @parser.parse_module(source)
}

///|
/// Parse a standalone Rego query expression/body.
pub fn parse_query(source : String) -> @parser.ParseResult[@ast.Body] {
  @parser.parse_query(source)
}

///|
/// Check whether a Rego runtime value is considered truthy under Rego semantics.
/// In Rego, `Undefined` and `Bool(false)` fail a condition; all other defined values succeed.
pub fn Value::is_truthy(self : Value) -> Bool {
  match self {
    Undefined => false
    Bool(false) => false
    _ => true
  }
}

///|
/// Render a `Value` into a compact, deterministic human-readable representation.
pub fn Value::to_repr(self : Value) -> String {
  match self {
    Undefined => "undefined"
    Null => "null"
    Bool(true) => "true"
    Bool(false) => "false"
    Number(n) => n.to_string()
    Str(s) => "\"\{s}\""
    Array(items) => {
      let buf = StringBuilder()
      buf.write_char('[')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(items[i].to_repr())
      }
      buf.write_char(']')
      buf.to_string()
    }
    Set(items) => {
      let buf = StringBuilder()
      buf.write_char('{')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(items[i].to_repr())
      }
      buf.write_char('}')
      buf.to_string()
    }
    Object(entries) => {
      let buf = StringBuilder()
      buf.write_char('{')
      for i = 0; i < entries.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        let (k, v) = entries[i]
        buf.write_string("\"\{k}\": ")
        buf.write_string(v.to_repr())
      }
      buf.write_char('}')
      buf.to_string()
    }
  }
}
