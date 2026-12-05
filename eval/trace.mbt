///|
/// Structured event emitted during `eval_with_trace` for Explain/Trace debugging.
#derive(Eq, Debug)
pub(all) enum TraceKind {
  EnterRule
  EvalStmt
  RuleResult
  DefaultFallback
  WithOverride
  Fail
}

///|
/// Single trace record capturing evaluation depth, phase kind, target location, and detail.
#derive(Eq, Debug)
pub(all) struct TraceEvent {
  depth : Int32
  kind : TraceKind
  target : String
  detail : String
}

///|
/// Format a single `TraceEvent` as an indented human-readable trace line.
pub fn TraceEvent::format(self : TraceEvent) -> String {
  let buf = StringBuilder()
  for i = 0; i < self.depth; i = i + 1 {
    buf.write_string("  ")
  }
  let tag = match self.kind {
    EnterRule => "ENTER"
    EvalStmt => "EVAL"
    RuleResult => "RESULT"
    DefaultFallback => "DEFAULT"
    WithOverride => "WITH"
    Fail => "FAIL"
  }
  buf.write_string("[\{tag}] \{self.target}: \{self.detail}")
  buf.to_string()
}

///|
/// Format an array of trace events into a multi-line decision explanation report.
pub fn format_trace(events : Array[TraceEvent]) -> String {
  let buf = StringBuilder()
  for i = 0; i < events.length(); i = i + 1 {
    if i > 0 {
      buf.write_char('\n')
    }
    buf.write_string(events[i].format())
  }
  buf.to_string()
}
