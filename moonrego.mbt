///|
/// Re-export shared AST, Value, Check, and Eval types from subpackages.
pub using @ast {type Span, type Diagnostic}

///|
pub using @value {type Value}

///|
pub using @check {type CheckResult, type DepGraph}

///|
pub using @eval {type Engine, type EvalResult, type TraceEvent, type TraceKind}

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
/// Run static dependency graph and unsafe-variable safety analysis on a parsed module.
pub fn check_module(m : @ast.Module) -> @check.CheckResult {
  @check.check_module(m)
}

///|
/// Create a new Rego v1 policy evaluation engine.
pub fn new_engine() -> @eval.Engine {
  @eval.Engine::new()
}

///|
/// Format trace events into an indented decision explanation string.
pub fn format_trace(events : Array[@eval.TraceEvent]) -> String {
  @eval.format_trace(events)
}
