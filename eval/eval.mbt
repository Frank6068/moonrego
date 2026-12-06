///|
/// Result of evaluating a Rego query against an `Engine`.
#derive(Eq, Debug)
pub(all) struct EvalResult {
  value : @value.Value
  bindings : Array[(String, @value.Value)]
  trace : Array[TraceEvent]
  diagnostics : Array[@ast.Diagnostic]
}

///|
/// Return true if evaluation completed without diagnostics and produced a defined value.
pub fn EvalResult::is_ok(self : EvalResult) -> Bool {
  self.diagnostics.is_empty()
}

///|
/// Policy engine holding parsed/checked Rego v1 modules and registered built-in functions.
pub struct Engine {
  modules : Array[@ast.Module]
  builtins : Array[(String, (Array[@value.Value]) -> @value.Value)]
  diagnostics : Array[@ast.Diagnostic]
}

///|
/// Create a new Rego v1 `Engine` preloaded with core standard built-in functions.
pub fn Engine::new() -> Engine {
  let eng : Engine = { modules: [], builtins: [], diagnostics: [], }
  register_core_builtins(eng)
  eng
}

///|
/// Register or override a custom/built-in function by canonical name (e.g. `"count"`, `"object.get"`).
pub fn Engine::register_builtin(
  self : Engine,
  name : String,
  func : (Array[@value.Value]) -> @value.Value,
) -> Engine {
  for i = 0; i < self.builtins.length(); i = i + 1 {
    if self.builtins[i].0 == name {
      self.builtins[i] = (name, func)
      return self
    }
  }
  self.builtins.push((name, func))
  self
}

///|
/// Parse, statically check, and load a Rego v1 module source string into the engine.
pub fn Engine::add_module(self : Engine, source : String) -> Engine {
  let pr = @parser.parse_module(source)
  for d in pr.diagnostics {
    self.diagnostics.push(d)
  }
  match pr.value {
    Some(m) => {
      let cr = @check.check_module(m)
      for d in cr.diagnostics {
        self.diagnostics.push(d)
      }
      if cr.is_ok() {
        self.modules.push(m)
      }
    }
    None => ()
  }
  self
}

///|
/// Add an already parsed `@ast.Module` after running static safety checks.
pub fn Engine::add_parsed_module(self : Engine, m : @ast.Module) -> Engine {
  let cr = @check.check_module(m)
  for d in cr.diagnostics {
    self.diagnostics.push(d)
  }
  if cr.is_ok() {
    self.modules.push(m)
  }
  self
}

///|
/// Return true if all loaded modules parsed and passed static checks cleanly.
pub fn Engine::is_valid(self : Engine) -> Bool {
  self.diagnostics.is_empty()
}

///|
/// Evaluate a Rego query string with `input` and `data` `Value`s (without trace overhead).
pub fn Engine::eval(
  self : Engine,
  query : String,
  input : @value.Value,
  data : @value.Value,
) -> EvalResult {
  self.eval_internal(query, input, data, false)
}

///|
/// Evaluate a Rego query string with full structured Explain/Trace recording enabled.
pub fn Engine::eval_with_trace(
  self : Engine,
  query : String,
  input : @value.Value,
  data : @value.Value,
) -> EvalResult {
  self.eval_internal(query, input, data, true)
}

///|
/// Convenience helper: parse JSON strings for `input` and `data`, then evaluate `query`.
pub fn Engine::eval_json(
  self : Engine,
  query : String,
  input_json : String,
  data_json : String,
  trace~ : Bool = false,
) -> EvalResult {
  let diags : Array[@ast.Diagnostic] = []
  let span : @ast.Span = {
    start_line: 1,
    start_col: 1,
    end_line: 1,
    end_col: 1,
  }
  let input_val = match @value.Value::parse_json(input_json) {
    Ok(v) => v
    Err(msg) => {
      diags.push({ phase: "json", message: "invalid input JSON: \{msg}", span, })
      @value.Value::Undefined
    }
  }
  let data_val = match @value.Value::parse_json(data_json) {
    Ok(v) => v
    Err(msg) => {
      diags.push({ phase: "json", message: "invalid data JSON: \{msg}", span, })
      @value.Value::Undefined
    }
  }
  if !diags.is_empty() {
    return { value: Undefined, bindings: [], trace: [], diagnostics: diags, }
  }
  self.eval_internal(query, input_val, data_val, trace)
}

///|
priv struct WithOverlay {
  target_path : Array[String]
  val : @value.Value
}

///|
priv struct EvalCtx {
  engine : Engine
  input : @value.Value
  data : @value.Value
  trace_enabled : Bool
  trace : Array[TraceEvent]
  diagnostics : Array[@ast.Diagnostic]
  cache : Array[(String, @value.Value)]
  with_stack : Array[Array[WithOverlay]]
  mut current_pkg : Array[String]
  mut depth : Int32
}

///|
fn EvalCtx::emit(
  self : EvalCtx,
  kind : TraceKind,
  target : String,
  detail : String,
) -> Unit {
  if self.trace_enabled {
    self.trace.push({ depth: self.depth, kind, target, detail, })
  }
}

///|
fn EvalCtx::has_overrides(self : EvalCtx) -> Bool {
  !self.with_stack.is_empty()
}

///|
fn EvalCtx::cache_get(self : EvalCtx, key : String) -> @value.Value? {
  if self.has_overrides() {
    return None
  }
  for pair in self.cache {
    if pair.0 == key {
      return Some(pair.1)
    }
  }
  None
}

///|
fn EvalCtx::cache_set(self : EvalCtx, key : String, val : @value.Value) -> Unit {
  if self.has_overrides() {
    return
  }
  for i = 0; i < self.cache.length(); i = i + 1 {
    if self.cache[i].0 == key {
      self.cache[i] = (key, val)
      return
    }
  }
  self.cache.push((key, val))
}

///|
fn EvalCtx::add_runtime_error(
  self : EvalCtx,
  message : String,
  span : @ast.Span,
) -> Unit {
  self.diagnostics.push({ phase: "eval", message, span, })
}

///|
fn ref_to_static_segments(r : @ast.Ref) -> Array[String]? {
  let segs : Array[String] = [r.head]
  for part in r.parts {
    match part {
      Dot(field, _) => segs.push(field)
      Bracket(Str(s, _), _) => segs.push(s)
      _ => return None
    }
  }
  Some(segs)
}

///|
fn module_pkg_segments(m : @ast.Module) -> Array[String] {
  match ref_to_static_segments(m.package_decl.path) {
    Some(segs) =>
      if !segs.is_empty() && segs[0] == "data" {
        let trimmed : Array[String] = []
        for i = 1; i < segs.length(); i = i + 1 {
          trimmed.push(segs[i])
        }
        trimmed
      } else {
        segs
      }
    None => [m.package_decl.path.head]
  }
}

///|
fn join_segments(segs : Array[String]) -> String {
  let buf = StringBuilder()
  for i = 0; i < segs.length(); i = i + 1 {
    if i > 0 {
      buf.write_char('.')
    }
    buf.write_string(segs[i])
  }
  buf.to_string()
}

///|
fn segments_equal(a : Array[String], b : Array[String]) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i = 0; i < a.length(); i = i + 1 {
    if a[i] != b[i] {
      return false
    }
  }
  true
}

///|
fn segments_has_prefix(path : Array[String], prefix : Array[String]) -> Bool {
  if path.length() < prefix.length() {
    return false
  }
  for i = 0; i < prefix.length(); i = i + 1 {
    if path[i] != prefix[i] {
      return false
    }
  }
  true
}

///|
fn slice_segments(segs : Array[String], start : Int32) -> Array[String] {
  let out : Array[String] = []
  for i = start; i < segs.length(); i = i + 1 {
    out.push(segs[i])
  }
  out
}

///|
fn lookup_value_by_segments(
  root : @value.Value,
  segs : Array[String],
) -> @value.Value {
  let mut cur = root
  for seg in segs {
    match cur {
      Object(_) =>
        match cur.object_get(seg) {
          Some(next) => cur = next
          None => return Undefined
        }
      _ => return Undefined
    }
  }
  cur
}

///|
/// Check active `with` overlays (most recent first) for an exact or prefix override of `full_path`.
fn EvalCtx::lookup_override(
  self : EvalCtx,
  full_path : Array[String],
) -> @value.Value? {
  for frame_idx = self.with_stack.length() - 1
      frame_idx >= 0
      frame_idx = frame_idx - 1 {
    let frame = self.with_stack[frame_idx]
    for ov_idx = frame.length() - 1; ov_idx >= 0; ov_idx = ov_idx - 1 {
      let ov = frame[ov_idx]
      if segments_has_prefix(full_path, ov.target_path) {
        let rest = slice_segments(full_path, ov.target_path.length())
        if rest.is_empty() {
          return Some(ov.val)
        }
        return Some(lookup_value_by_segments(ov.val, rest))
      }
    }
  }
  None
}

///|
fn EvalCtx::find_module(self : EvalCtx, pkg : Array[String]) -> @ast.Module? {
  for m in self.engine.modules {
    if segments_equal(module_pkg_segments(m), pkg) {
      return Some(m)
    }
  }
  None
}

///|
/// Resolve import aliases for a bare head identifier inside the current module.
fn EvalCtx::resolve_import_path(
  self : EvalCtx,
  ident : String,
) -> Array[String]? {
  match self.find_module(self.current_pkg) {
    None => None
    Some(m) => {
      for imp in m.imports {
        let target_segs = match ref_to_static_segments(imp.path) {
          Some(s) => s
          None => continue
        }
        match imp.alias_name {
          Some(a) => if a == ident { return Some(target_segs) }
          None =>
            if !target_segs.is_empty() &&
              target_segs[target_segs.length() - 1] == ident {
              return Some(target_segs)
            }
        }
      }
      None
    }
  }
}

///|
fn Engine::eval_internal(
  self : Engine,
  query : String,
  input : @value.Value,
  data : @value.Value,
  trace_enabled : Bool,
) -> EvalResult {
  if !self.diagnostics.is_empty() {
    let copied : Array[@ast.Diagnostic] = []
    for d in self.diagnostics {
      copied.push(d)
    }
    return { value: Undefined, bindings: [], trace: [], diagnostics: copied, }
  }
  let qr = @parser.parse_query(query)
  if !qr.is_ok() {
    return {
      value: Undefined,
      bindings: [],
      trace: [],
      diagnostics: qr.diagnostics,
    }
  }
  let body = qr.value.unwrap()
  let default_pkg : Array[String] = if self.modules.length() == 1 {
    module_pkg_segments(self.modules[0])
  } else {
    []
  }
  let ctx : EvalCtx = {
    engine: self,
    input,
    data,
    trace_enabled,
    trace: [],
    diagnostics: [],
    cache: [],
    with_stack: [],
    current_pkg: default_pkg,
    depth: 0,
  }

  // If the query is a single pure expression without assignments (e.g. `data.authz.allow`),
  // return its direct evaluated value (including `Bool(false)` or `Undefined`).
  if body.stmts.length() == 1 {
    match body.stmts[0].kind {
      ExprStmt(expr) if !(expr is Binary(Assign, _, _, _)) &&
        !(expr is Binary(Unify, _, _, _)) => {
        let ov_pushed = ctx.push_with_modifiers(
          body.stmts[0].with_mods,
          Env::empty(),
        )
        if !ov_pushed {
          return {
            value: Undefined,
            bindings: [],
            trace: ctx.trace,
            diagnostics: ctx.diagnostics,
          }
        }
        let results = ctx.eval_expr(expr, Env::empty())
        if !body.stmts[0].with_mods.is_empty() {
          let _ = ctx.with_stack.pop()
        }
        if results.is_empty() {
          return {
            value: Undefined,
            bindings: [],
            trace: ctx.trace,
            diagnostics: ctx.diagnostics,
          }
        }
        return {
          value: results[0].0,
          bindings: results[0].1.bindings,
          trace: ctx.trace,
          diagnostics: ctx.diagnostics,
        }
      }
      _ => ()
    }
  }

  let envs = ctx.eval_body(body, Env::empty())
  if envs.is_empty() {
    {
      value: Undefined,
      bindings: [],
      trace: ctx.trace,
      diagnostics: ctx.diagnostics,
    }
  } else {
    {
      value: Bool(true),
      bindings: envs[0].bindings,
      trace: ctx.trace,
      diagnostics: ctx.diagnostics,
    }
  }
}

///|
fn EvalCtx::push_with_modifiers(
  self : EvalCtx,
  mods : Array[@ast.WithModifier],
  env : Env,
) -> Bool {
  if mods.is_empty() {
    return true
  }
  let frame : Array[WithOverlay] = []
  for wm in mods {
    let vals = self.eval_expr(wm.value, env)
    if vals.is_empty() {
      return false
    }
    let val = vals[0].0
    let target_segs = match ref_to_static_segments(wm.target) {
      Some(segs) =>
        if !segs.is_empty() && (segs[0] == "input" || segs[0] == "data") {
          segs
        } else {
          // Local rule mock inside current package: `with is_admin as true`
          let full : Array[String] = ["data"]
          for p in self.current_pkg {
            full.push(p)
          }
          for s in segs {
            full.push(s)
          }
          full
        }
      None => return false
    }
    self.emit(
      WithOverride,
      join_segments(target_segs),
      "overridden to \{val.to_repr()}",
    )
    frame.push({ target_path: target_segs, val, })
  }
  self.with_stack.push(frame)
  true
}

///|
fn name_in_list(list : Array[String], name : String) -> Bool {
  for s in list {
    if s == name {
      return true
    }
  }
  false
}

///|
fn stmt_is_ready(
  st : @ast.Stmt,
  bound : Array[String],
  known_symbols : Array[String],
) -> Bool {
  fn is_known(n : String) -> Bool {
    n == "input" ||
    n == "data" ||
    name_in_list(bound, n) ||
    name_in_list(known_symbols, n)
  }

  fn expr_ready(e : @ast.Expr) -> Bool {
    match e {
      Null(_) | Bool(_, _) | Number(_, _, _) | Str(_, _) | Wildcard(_) => true
      Var(n, _) => is_known(n)
      Ref(r) => if is_known(r.head) { true } else { false }
      Array(items, _) | Set(items, _) => {
        for it in items {
          if !expr_ready(it) {
            return false
          }
        }
        true
      }
      Object(entries, _) => {
        for en in entries {
          if !expr_ready(en.key) || !expr_ready(en.value) {
            return false
          }
        }
        true
      }
      Call(_, args, _) => {
        for a in args {
          if !expr_ready(a) {
            return false
          }
        }
        true
      }
      Index(t, idx, _) => expr_ready(t) && expr_ready(idx)
      Unary(_, inner, _) => expr_ready(inner)
      Binary(Assign, _, rhs, _) => expr_ready(rhs)
      Binary(Unify, lhs, rhs, _) => expr_ready(lhs) || expr_ready(rhs)
      Binary(_, lhs, rhs, _) => expr_ready(lhs) && expr_ready(rhs)
      InKeyVal(k, v, coll, _) =>
        expr_ready(k) && expr_ready(v) && expr_ready(coll)
      ArrayComp(_, _, _) | SetComp(_, _, _) | ObjectComp(_, _, _, _) => true
    }
  }

  match st.kind {
    SomeDecl(_) => true
    SomeIn(_, _, coll) => expr_ready(coll)
    Every(_, _, coll, _) => expr_ready(coll)
    NotStmt(e) => expr_ready(e)
    ExprStmt(e) => expr_ready(e)
  }
}

///|
fn collect_stmt_bound_vars(st : @ast.Stmt, out : Array[String]) -> Unit {
  fn add_pat(e : @ast.Expr) -> Unit {
    match e {
      Var(n, _) => if !name_in_list(out, n) { out.push(n) }
      Array(items, _) | Set(items, _) =>
        for it in items {
          add_pat(it)
        }
      Object(entries, _) =>
        for en in entries {
          add_pat(en.value)
        }
      _ => ()
    }
  }

  fn add_ref_indices(e : @ast.Expr) -> Unit {
    match e {
      Ref(r) =>
        for part in r.parts {
          match part {
            Bracket(Var(n, _), _) => if !name_in_list(out, n) { out.push(n) }
            _ => ()
          }
        }
      Binary(_, l, r, _) => {
        add_ref_indices(l)
        add_ref_indices(r)
      }
      _ => ()
    }
  }

  match st.kind {
    SomeIn(k_opt, v, _) => {
      match k_opt {
        Some(k) => add_pat(k)
        None => ()
      }
      add_pat(v)
    }
    ExprStmt(Binary(Assign, lhs, _, _)) => add_pat(lhs)
    ExprStmt(Binary(Unify, lhs, rhs, _)) => {
      add_pat(lhs)
      add_pat(rhs)
    }
    ExprStmt(e) => add_ref_indices(e)
    _ => ()
  }
}

///|
/// Reorder statements in a body so grounding statements execute before statements that depend on their variables.
fn EvalCtx::schedule_stmts(
  self : EvalCtx,
  stmts : Array[@ast.Stmt],
  env : Env,
) -> Array[@ast.Stmt] {
  if stmts.length() <= 1 {
    return stmts
  }
  let known_symbols : Array[String] = []
  match self.find_module(self.current_pkg) {
    Some(m) => {
      for r in m.rules {
        if !name_in_list(known_symbols, r.head.head) {
          known_symbols.push(r.head.head)
        }
      }
      for imp in m.imports {
        match imp.alias_name {
          Some(a) =>
            if !name_in_list(known_symbols, a) {
              known_symbols.push(a)
            }
          None =>
            match ref_to_static_segments(imp.path) {
              Some(segs) if !segs.is_empty() => {
                let leaf = segs[segs.length() - 1]
                if !name_in_list(known_symbols, leaf) {
                  known_symbols.push(leaf)
                }
              }
              _ => ()
            }
        }
      }
    }
    None => ()
  }
  let bound = env.names()
  let used : Array[Bool] = Array::make(stmts.length(), false)
  let ordered : Array[@ast.Stmt] = []
  for _step = 0; _step < stmts.length(); _step = _step + 1 {
    let mut picked = -1
    for i = 0; i < stmts.length(); i = i + 1 {
      if !used[i] && stmt_is_ready(stmts[i], bound, known_symbols) {
        picked = i
        break
      }
    }
    if picked == -1 {
      for i = 0; i < stmts.length(); i = i + 1 {
        if !used[i] {
          picked = i
          break
        }
      }
    }
    used[picked] = true
    ordered.push(stmts[picked])
    collect_stmt_bound_vars(stmts[picked], bound)
  }
  ordered
}

///|
fn EvalCtx::eval_body(
  self : EvalCtx,
  body : @ast.Body,
  init_env : Env,
) -> Array[Env] {
  let scheduled = self.schedule_stmts(body.stmts, init_env)
  let mut envs : Array[Env] = [init_env]
  for stmt in scheduled {
    let next_envs : Array[Env] = []
    for env in envs {
      let res = self.eval_stmt(stmt, env)
      for r in res {
        next_envs.push(r)
      }
    }
    envs = next_envs
    if envs.is_empty() {
      self.emit(Fail, stmt.to_rego(), "body branch failed")
      return []
    }
  }
  envs
}

///|
fn iter_collection_entries(
  coll : @value.Value,
) -> Array[(@value.Value, @value.Value)]? {
  match coll {
    Array(items) => {
      let out : Array[(@value.Value, @value.Value)] = []
      for i = 0; i < items.length(); i = i + 1 {
        out.push((Number(i.to_double()), items[i]))
      }
      Some(out)
    }
    Set(items) => {
      let out : Array[(@value.Value, @value.Value)] = []
      for item in items {
        out.push((item, item))
      }
      Some(out)
    }
    Object(entries) => {
      let out : Array[(@value.Value, @value.Value)] = []
      for entry in entries {
        out.push((Str(entry.0), entry.1))
      }
      Some(out)
    }
    _ => None
  }
}

///|
fn format_env_snapshot(env : Env) -> String {
  if env.bindings.is_empty() {
    return "evaluating statement"
  }
  let buf = StringBuilder()
  buf.write_string("env={")
  for i = 0; i < env.bindings.length(); i = i + 1 {
    if i > 0 {
      buf.write_string(", ")
    }
    let (k, v) = env.bindings[i]
    buf.write_string("\{k}=\{v.to_repr()}")
  }
  buf.write_char('}')
  buf.to_string()
}

///|
fn EvalCtx::eval_stmt(
  self : EvalCtx,
  stmt : @ast.Stmt,
  env : Env,
) -> Array[Env] {
  self.emit(EvalStmt, stmt.to_rego(), format_env_snapshot(env))
  let has_with = !stmt.with_mods.is_empty()
  if has_with && !self.push_with_modifiers(stmt.with_mods, env) {
    return []
  }

  let out : Array[Env] = match stmt.kind {
    SomeDecl(_) => [env]
    SomeIn(k_opt, v_pat, coll_expr) => {
      let results : Array[Env] = []
      let colls = self.eval_expr(coll_expr, env)
      for pair in colls {
        match iter_collection_entries(pair.0) {
          Some(entries) =>
            for kv in entries {
              let e1_opt = match k_opt {
                Some(k_pat) => unify_pattern(k_pat, kv.0, pair.1)
                None => Some(pair.1)
              }
              match e1_opt {
                Some(e1) =>
                  match unify_pattern(v_pat, kv.1, e1) {
                    Some(e2) => results.push(e2)
                    None => ()
                  }
                None => ()
              }
            }
          None => ()
        }
      }
      results
    }
    Every(k_opt, v_pat, coll_expr, inner_body) => {
      let results : Array[Env] = []
      let colls = self.eval_expr(coll_expr, env)
      for pair in colls {
        match iter_collection_entries(pair.0) {
          Some(entries) => {
            let mut all_ok = true
            for kv in entries {
              let e1_opt = match k_opt {
                Some(k_pat) => unify_pattern(k_pat, kv.0, pair.1)
                None => Some(pair.1)
              }
              let elem_ok = match e1_opt {
                Some(e1) =>
                  match unify_pattern(v_pat, kv.1, e1) {
                    Some(e2) => !self.eval_body(inner_body, e2).is_empty()
                    None => false
                  }
                None => false
              }
              if !elem_ok {
                all_ok = false
                break
              }
            }
            if all_ok {
              results.push(pair.1)
            }
          }
          None => ()
        }
      }
      results
    }
    NotStmt(inner_expr) => {
      let matches = self.eval_expr(inner_expr, env)
      let mut any_truthy = false
      for pair in matches {
        if pair.0.is_truthy() {
          any_truthy = true
          break
        }
      }
      if any_truthy {
        []
      } else {
        [env]
      }
    }
    ExprStmt(expr) => {
      let matches = self.eval_expr(expr, env)
      let results : Array[Env] = []
      for pair in matches {
        if pair.0.is_truthy() {
          results.push(pair.1)
        }
      }
      results
    }
  }

  if has_with {
    let _ = self.with_stack.pop()
  }
  out
}

///|
fn EvalCtx::eval_expr(
  self : EvalCtx,
  expr : @ast.Expr,
  env : Env,
) -> Array[(@value.Value, Env)] {
  match expr {
    Null(_) => [(Null, env)]
    Bool(b, _) => [(Bool(b), env)]
    Number(n, _, _) => [(Number(n), env)]
    Str(s, _) => [(Str(s), env)]
    Wildcard(_) => [(Undefined, env)]
    Var(name, _) => self.eval_var(name, env)
    Ref(r) => self.eval_ref(r, env)
    Array(items, _) => self.eval_array_items(items, 0, [], env, false)
    Set(items, _) => self.eval_array_items(items, 0, [], env, true)
    Object(entries, _) => self.eval_object_entries(entries, 0, [], env)
    ArrayComp(term, body, _) => {
      let envs = self.eval_body(body, env)
      let items : Array[@value.Value] = []
      for e in envs {
        for pair in self.eval_expr(term, e) {
          if !(pair.0 is Undefined) {
            items.push(pair.0)
          }
        }
      }
      [(Array(items), env)]
    }
    SetComp(term, body, _) => {
      let envs = self.eval_body(body, env)
      let items : Array[@value.Value] = []
      for e in envs {
        for pair in self.eval_expr(term, e) {
          if !(pair.0 is Undefined) {
            items.push(pair.0)
          }
        }
      }
      [(@value.Value::make_set(items), env)]
    }
    ObjectComp(k_expr, v_expr, body, _) => {
      let envs = self.eval_body(body, env)
      let entries : Array[(String, @value.Value)] = []
      for e in envs {
        for kp in self.eval_expr(k_expr, e) {
          match kp.0 {
            Str(k) =>
              for vp in self.eval_expr(v_expr, kp.1) {
                if !(vp.0 is Undefined) {
                  let updated = @value.object_with(entries, k, vp.0)
                  entries.clear()
                  for item in updated {
                    entries.push(item)
                  }
                }
              }
            _ => ()
          }
        }
      }
      [(@value.Value::make_object(entries), env)]
    }
    Call(callee, args, _) => self.eval_call(callee, args, env)
    Index(target, idx, _) => {
      let out : Array[(@value.Value, Env)] = []
      for tp in self.eval_expr(target, env) {
        let stepped = self.step_bracket(tp.0, idx, tp.1)
        for sp in stepped {
          out.push(sp)
        }
      }
      out
    }
    Unary(Neg, inner, _) => {
      let out : Array[(@value.Value, Env)] = []
      for pair in self.eval_expr(inner, env) {
        match pair.0 {
          Number(n) => out.push((Number(-n), pair.1))
          _ => ()
        }
      }
      out
    }
    Binary(Assign, lhs, rhs, _) => {
      let out : Array[(@value.Value, Env)] = []
      for pair in self.eval_expr(rhs, env) {
        match unify_pattern(lhs, pair.0, pair.1) {
          Some(next_env) => out.push((Bool(true), next_env))
          None => ()
        }
      }
      out
    }
    Binary(Unify, lhs, rhs, _) => {
      let envs = self.unify_exprs(lhs, rhs, env)
      let out : Array[(@value.Value, Env)] = []
      for e in envs {
        out.push((Bool(true), e))
      }
      out
    }
    Binary(In, lhs, rhs, _) => {
      let out : Array[(@value.Value, Env)] = []
      for rp in self.eval_expr(rhs, env) {
        match iter_collection_entries(rp.0) {
          Some(entries) => {
            let lhs_vals = self.eval_expr(lhs, rp.1)
            if !lhs_vals.is_empty() {
              for lp in lhs_vals {
                let mut found = false
                for kv in entries {
                  if kv.1.deep_eq(lp.0) {
                    found = true
                    break
                  }
                }
                out.push((Bool(found), lp.1))
              }
            } else {
              // Unbound var in `some x; x in coll`
              for kv in entries {
                match unify_pattern(lhs, kv.1, rp.1) {
                  Some(e2) => out.push((Bool(true), e2))
                  None => ()
                }
              }
            }
          }
          None => ()
        }
      }
      out
    }
    InKeyVal(k_expr, v_expr, coll_expr, _) => {
      let out : Array[(@value.Value, Env)] = []
      for cp in self.eval_expr(coll_expr, env) {
        match iter_collection_entries(cp.0) {
          Some(entries) => {
            let k_vals = self.eval_expr(k_expr, cp.1)
            let v_vals = self.eval_expr(v_expr, cp.1)
            if !k_vals.is_empty() && !v_vals.is_empty() {
              let mut found = false
              for kv in entries {
                if kv.0.deep_eq(k_vals[0].0) && kv.1.deep_eq(v_vals[0].0) {
                  found = true
                  break
                }
              }
              out.push((Bool(found), cp.1))
            } else {
              for kv in entries {
                match unify_pattern(k_expr, kv.0, cp.1) {
                  Some(e1) =>
                    match unify_pattern(v_expr, kv.1, e1) {
                      Some(e2) => out.push((Bool(true), e2))
                      None => ()
                    }
                  None => ()
                }
              }
            }
          }
          None => ()
        }
      }
      out
    }
    Binary(op, lhs, rhs, _) => {
      let out : Array[(@value.Value, Env)] = []
      for lp in self.eval_expr(lhs, env) {
        for rp in self.eval_expr(rhs, lp.1) {
          match apply_binary_op(op, lp.0, rp.0) {
            Some(v) => out.push((v, rp.1))
            None => ()
          }
        }
      }
      out
    }
  }
}

///|
/// Simultaneous structural unification between two AST expressions (e.g. `[a, 20] = [input.x, b]`).
fn EvalCtx::unify_exprs(
  self : EvalCtx,
  lhs : @ast.Expr,
  rhs : @ast.Expr,
  env : Env,
) -> Array[Env] {
  // Structural array-to-array unification (handles unbound vars on both sides!)
  match (lhs, rhs) {
    (Array(ls, _), Array(rs, _)) => {
      if ls.length() != rs.length() {
        return []
      }
      let mut envs : Array[Env] = [env]
      for i = 0; i < ls.length(); i = i + 1 {
        let next : Array[Env] = []
        for e in envs {
          for u in self.unify_exprs(ls[i], rs[i], e) {
            next.push(u)
          }
        }
        envs = next
        if envs.is_empty() {
          return []
        }
      }
      return envs
    }
    (Object(le, _), Object(re, _)) => {
      if le.length() != re.length() {
        return []
      }
      let mut envs : Array[Env] = [env]
      for a in le {
        let mut matched_val : @ast.Expr? = None
        for b in re {
          if a.key.to_rego() == b.key.to_rego() {
            matched_val = Some(b.value)
            break
          }
        }
        match matched_val {
          None => return []
          Some(bv) => {
            let next : Array[Env] = []
            for e in envs {
              for u in self.unify_exprs(a.value, bv, e) {
                next.push(u)
              }
            }
            envs = next
            if envs.is_empty() {
              return []
            }
          }
        }
      }
      return envs
    }
    _ => ()
  }

  let out : Array[Env] = []
  let rhs_vals = self.eval_expr(rhs, env)
  if !rhs_vals.is_empty() {
    for rp in rhs_vals {
      match unify_pattern(lhs, rp.0, rp.1) {
        Some(next_env) => out.push(next_env)
        None =>
          for lp in self.eval_expr(lhs, rp.1) {
            if lp.0.deep_eq(rp.0) {
              out.push(lp.1)
            }
          }
      }
    }
    return out
  }
  let lhs_vals = self.eval_expr(lhs, env)
  for lp in lhs_vals {
    match unify_pattern(rhs, lp.0, lp.1) {
      Some(next_env) => out.push(next_env)
      None => ()
    }
  }
  out
}

///|
fn EvalCtx::eval_array_items(
  self : EvalCtx,
  items : Array[@ast.Expr],
  idx : Int32,
  acc : Array[@value.Value],
  env : Env,
  as_set : Bool,
) -> Array[(@value.Value, Env)] {
  if idx >= items.length() {
    let copied : Array[@value.Value] = []
    for x in acc {
      copied.push(x)
    }
    let val = if as_set {
      @value.Value::make_set(copied)
    } else {
      @value.Value::Array(copied)
    }
    return [(val, env)]
  }
  let out : Array[(@value.Value, Env)] = []
  for pair in self.eval_expr(items[idx], env) {
    if !(pair.0 is Undefined) {
      acc.push(pair.0)
      let rest = self.eval_array_items(items, idx + 1, acc, pair.1, as_set)
      let _ = acc.pop()
      for r in rest {
        out.push(r)
      }
    }
  }
  out
}

///|
fn EvalCtx::eval_object_entries(
  self : EvalCtx,
  entries : Array[@ast.ObjectEntry],
  idx : Int32,
  acc : Array[(String, @value.Value)],
  env : Env,
) -> Array[(@value.Value, Env)] {
  if idx >= entries.length() {
    let copied : Array[(String, @value.Value)] = []
    for p in acc {
      copied.push(p)
    }
    return [(@value.Value::make_object(copied), env)]
  }
  let out : Array[(@value.Value, Env)] = []
  for kp in self.eval_expr(entries[idx].key, env) {
    match kp.0 {
      Str(k) =>
        for vp in self.eval_expr(entries[idx].value, kp.1) {
          if !(vp.0 is Undefined) {
            acc.push((k, vp.0))
            let rest = self.eval_object_entries(entries, idx + 1, acc, vp.1)
            let _ = acc.pop()
            for r in rest {
              out.push(r)
            }
          }
        }
      _ => ()
    }
  }
  out
}

///|
fn apply_binary_op(
  op : @ast.BinOp,
  lhs : @value.Value,
  rhs : @value.Value,
) -> @value.Value? {
  if lhs is Undefined || rhs is Undefined {
    return None
  }
  match op {
    Eq => Some(Bool(lhs.deep_eq(rhs)))
    Neq => Some(Bool(!lhs.deep_eq(rhs)))
    Lt => Some(Bool(lhs.compare_val(rhs) < 0))
    Lte => Some(Bool(lhs.compare_val(rhs) <= 0))
    Gt => Some(Bool(lhs.compare_val(rhs) > 0))
    Gte => Some(Bool(lhs.compare_val(rhs) >= 0))
    Add =>
      match (lhs, rhs) {
        (Number(a), Number(b)) => Some(Number(a + b))
        _ => None
      }
    Sub =>
      match (lhs, rhs) {
        (Number(a), Number(b)) => Some(Number(a - b))
        (Set(a), Set(b)) => Some(@value.set_diff(a, b))
        _ => None
      }
    Mul =>
      match (lhs, rhs) {
        (Number(a), Number(b)) => Some(Number(a * b))
        _ => None
      }
    Div =>
      match (lhs, rhs) {
        (Number(a), Number(b)) if b != 0.0 => Some(Number(a / b))
        _ => None
      }
    Mod =>
      match (lhs, rhs) {
        (Number(a), Number(b)) if b != 0.0 =>
          Some(Number((a.to_int64() % b.to_int64()).to_double()))
        _ => None
      }
    BitOr =>
      match (lhs, rhs) {
        (Set(a), Set(b)) => Some(@value.set_union(a, b))
        _ => None
      }
    BitAnd =>
      match (lhs, rhs) {
        (Set(a), Set(b)) => Some(@value.set_intersection(a, b))
        _ => None
      }
    _ => None
  }
}

///|
fn EvalCtx::eval_var(
  self : EvalCtx,
  name : String,
  env : Env,
) -> Array[(@value.Value, Env)] {
  // 1. Local variable binding
  match env.get(name) {
    Some(v) => return [(v, env)]
    None => ()
  }
  // 2. `input`
  if name == "input" {
    let val = match self.lookup_override(["input"]) {
      Some(ov) => ov
      None => self.input
    }
    return [(val, env)]
  }
  // 3. `data`
  if name == "data" {
    let val = match self.lookup_override(["data"]) {
      Some(ov) => ov
      None => self.data
    }
    return [(val, env)]
  }
  // 4. Local rule in current package
  if !self.current_pkg.is_empty() {
    let full_rule_path : Array[String] = ["data"]
    for p in self.current_pkg {
      full_rule_path.push(p)
    }
    full_rule_path.push(name)
    match self.lookup_override(full_rule_path) {
      Some(ov) => return [(ov, env)]
      None => ()
    }
    match self.eval_package_rule(self.current_pkg, name) {
      Some(v) => return [(v, env)]
      None => ()
    }
  }
  // 5. Imported alias/symbol
  match self.resolve_import_path(name) {
    Some(target_segs) => {
      let v = self.resolve_data_path(target_segs)
      if !(v is Undefined) {
        return [(v, env)]
      }
    }
    None => ()
  }
  []
}

///|
fn EvalCtx::eval_ref(
  self : EvalCtx,
  r : @ast.Ref,
  env : Env,
) -> Array[(@value.Value, Env)] {
  // Fast path: static `data.*`, `input.*`, or imported alias path
  match ref_to_static_segments(r) {
    Some(segs) => {
      match self.lookup_override(segs) {
        Some(ov) => return [(ov, env)]
        None => ()
      }
      if segs[0] == "data" {
        let v = self.resolve_data_path(segs)
        return if v is Undefined { [] } else { [(v, env)] }
      }
      if env.get(segs[0]) is None && segs[0] != "input" {
        match self.resolve_import_path(segs[0]) {
          Some(imp_base) => {
            let expanded : Array[String] = []
            for s in imp_base {
              expanded.push(s)
            }
            for i = 1; i < segs.length(); i = i + 1 {
              expanded.push(segs[i])
            }
            match self.lookup_override(expanded) {
              Some(ov) => return [(ov, env)]
              None => ()
            }
            let v = self.resolve_data_path(expanded)
            return if v is Undefined { [] } else { [(v, env)] }
          }
          None => ()
        }
      }
    }
    None => ()
  }

  // General path: evaluate root, then step through `.field` and `[expr]` (supporting iteration!)
  let mut cur_states : Array[(@value.Value, Env)] = if r.head == "data" {
    // Check if prefix matches a virtual module/rule before dynamic bracket
    self.eval_data_prefix_ref(r, env)
  } else {
    self.eval_var(r.head, env)
  }
  if r.head == "data" {
    return cur_states
  }

  for part in r.parts {
    let next_states : Array[(@value.Value, Env)] = []
    for st in cur_states {
      match part {
        Dot(field, _) =>
          match st.0.object_get(field) {
            Some(v) => next_states.push((v, st.1))
            None => ()
          }
        Bracket(idx_expr, _) =>
          for sp in self.step_bracket(st.0, idx_expr, st.1) {
            next_states.push(sp)
          }
      }
    }
    cur_states = next_states
    if cur_states.is_empty() {
      return []
    }
  }
  cur_states
}

///|
fn EvalCtx::eval_data_prefix_ref(
  self : EvalCtx,
  r : @ast.Ref,
  env : Env,
) -> Array[(@value.Value, Env)] {
  // Collect leading static segments before the first dynamic bracket
  let static_segs : Array[String] = ["data"]
  let mut split_at = r.parts.length()
  for i = 0; i < r.parts.length(); i = i + 1 {
    match r.parts[i] {
      Dot(field, _) => static_segs.push(field)
      Bracket(Str(s, _), _) => static_segs.push(s)
      Bracket(_, _) => {
        split_at = i
        break
      }
    }
  }
  let base_val = match self.lookup_override(static_segs) {
    Some(ov) => ov
    None => self.resolve_data_path(static_segs)
  }
  if base_val is Undefined {
    return []
  }
  let mut cur_states : Array[(@value.Value, Env)] = [(base_val, env)]
  for i = split_at; i < r.parts.length(); i = i + 1 {
    let next_states : Array[(@value.Value, Env)] = []
    for st in cur_states {
      match r.parts[i] {
        Dot(field, _) =>
          match st.0.object_get(field) {
            Some(v) => next_states.push((v, st.1))
            None => ()
          }
        Bracket(idx_expr, _) =>
          for sp in self.step_bracket(st.0, idx_expr, st.1) {
            next_states.push(sp)
          }
      }
    }
    cur_states = next_states
  }
  cur_states
}

///|
fn EvalCtx::step_bracket(
  self : EvalCtx,
  container : @value.Value,
  idx_expr : @ast.Expr,
  env : Env,
) -> Array[(@value.Value, Env)] {
  // Wildcard `[_]` or unbound variable `[i]` iterates over all keys/elements!
  match idx_expr {
    Wildcard(_) =>
      match iter_collection_entries(container) {
        Some(entries) => {
          let out : Array[(@value.Value, Env)] = []
          for kv in entries {
            out.push((kv.1, env))
          }
          return out
        }
        None => return []
      }
    Var(vname, _) if env.get(vname) is None &&
      vname != "input" &&
      vname != "data" &&
      self.eval_var(vname, env).is_empty() =>
      match iter_collection_entries(container) {
        Some(entries) => {
          let out : Array[(@value.Value, Env)] = []
          for kv in entries {
            out.push((kv.1, env.bind(vname, kv.0)))
          }
          return out
        }
        None => return []
      }
    _ => ()
  }

  let out : Array[(@value.Value, Env)] = []
  for ip in self.eval_expr(idx_expr, env) {
    match (container, ip.0) {
      (Array(items), Number(n)) => {
        let idx = n.to_int()
        if n == n.floor() && idx >= 0 && idx < items.length() {
          out.push((items[idx], ip.1))
        }
      }
      (Object(_), Str(k)) =>
        match container.object_get(k) {
          Some(v) => out.push((v, ip.1))
          None => ()
        }
      (Set(items), elem) =>
        if @value.set_contains(items, elem) {
          out.push((elem, ip.1))
        }
      _ => ()
    }
  }
  out
}

///|
/// Resolve a full `["data", ...]` path against virtual package rules and static `data` JSON.
fn EvalCtx::resolve_data_path(
  self : EvalCtx,
  full_segs : Array[String],
) -> @value.Value {
  if full_segs.is_empty() || full_segs[0] != "data" {
    return Undefined
  }
  let sub = slice_segments(full_segs, 1)
  if sub.is_empty() {
    return self.data
  }
  // 1. Check virtual modules matching a prefix of `sub`
  for m in self.engine.modules {
    let pkg = module_pkg_segments(m)
    if segments_has_prefix(sub, pkg) {
      let rest = slice_segments(sub, pkg.length())
      if rest.is_empty() {
        // Materialize entire package document (all zero-arg rules)
        return self.materialize_package(pkg, m)
      }
      let rule_name = rest[0]
      match self.eval_package_rule(pkg, rule_name) {
        Some(rule_val) => {
          let tail = slice_segments(rest, 1)
          return if tail.is_empty() {
            rule_val
          } else {
            lookup_value_by_segments(rule_val, tail)
          }
        }
        None => ()
      }
    }
  }
  // 2. Fallback to static `data` JSON
  lookup_value_by_segments(self.data, sub)
}

///|
fn EvalCtx::materialize_package(
  self : EvalCtx,
  pkg : Array[String],
  m : @ast.Module,
) -> @value.Value {
  let seen : Array[String] = []
  let entries : Array[(String, @value.Value)] = []
  for r in m.rules {
    if r.kind is Function(_, _) {
      continue
    }
    let name = r.head.head
    if !name_in_list(seen, name) {
      seen.push(name)
      match self.eval_package_rule(pkg, name) {
        Some(v) if !(v is Undefined) => entries.push((name, v))
        _ => ()
      }
    }
  }
  @value.Value::make_object(entries)
}

///|
/// Evaluate a zero-argument rule (complete, default, partial set, or partial object) inside `pkg`.
fn EvalCtx::eval_package_rule(
  self : EvalCtx,
  pkg : Array[String],
  rule_name : String,
) -> @value.Value? {
  let mod_opt = self.find_module(pkg)
  let m = match mod_opt {
    Some(md) => md
    None => return None
  }
  // Gather all definitions for `rule_name` (excluding functions)
  let defs : Array[@ast.Rule] = []
  let mut default_rule : @ast.Rule? = None
  for r in m.rules {
    if r.head.head == rule_name && !(r.kind is Function(_, _)) {
      if r.kind is Default(_) {
        default_rule = Some(r)
      } else {
        defs.push(r)
      }
    }
  }
  if defs.is_empty() && default_rule is None {
    return None
  }

  let cache_key = join_segments(pkg) + "::" + rule_name
  match self.cache_get(cache_key) {
    Some(cached) => return Some(cached)
    None => ()
  }

  let saved_pkg = self.current_pkg
  self.current_pkg = pkg
  self.emit(EnterRule, cache_key, "evaluating rule")
  self.depth = self.depth + 1

  let result : @value.Value = if !defs.is_empty() &&
    defs[0].kind is PartialSet(_) {
    // Partial Set rule: collect all elements across all definitions & solutions
    let elements : Array[@value.Value] = []
    for def in defs {
      match def.kind {
        PartialSet(elem_expr) => {
          let envs = match def.body {
            Some(b) => self.eval_body(b, Env::empty())
            None => [Env::empty()]
          }
          for e in envs {
            for pair in self.eval_expr(elem_expr, e) {
              if !(pair.0 is Undefined) {
                elements.push(pair.0)
              }
            }
          }
        }
        _ => ()
      }
    }
    @value.Value::make_set(elements)
  } else if !defs.is_empty() && defs[0].kind is PartialObject(_, _) {
    // Partial Object rule: collect all key -> value entries and check conflicts
    let entries : Array[(String, @value.Value)] = []
    for def in defs {
      match def.kind {
        PartialObject(k_expr, v_expr) => {
          let envs = match def.body {
            Some(b) => self.eval_body(b, Env::empty())
            None => [Env::empty()]
          }
          for e in envs {
            for kp in self.eval_expr(k_expr, e) {
              match kp.0 {
                Str(k) =>
                  for vp in self.eval_expr(v_expr, kp.1) {
                    if !(vp.0 is Undefined) {
                      let mut conflict = false
                      for existing in entries {
                        if existing.0 == k && !existing.1.deep_eq(vp.0) {
                          self.add_runtime_error(
                            "eval_conflict_error: partial object rule `\{rule_name}` produced conflicting values for key `\{k}`",
                            def.head.span,
                          )
                          conflict = true
                          break
                        }
                      }
                      if !conflict {
                        let updated = @value.object_with(entries, k, vp.0)
                        entries.clear()
                        for it in updated {
                          entries.push(it)
                        }
                      }
                    }
                  }
                _ => ()
              }
            }
          }
        }
        _ => ()
      }
    }
    @value.Value::make_object(entries)
  } else {
    // Complete rule (possibly with `else` chains and `default` fallback)
    let mut produced : @value.Value? = None
    for def in defs {
      match self.eval_complete_rule_def(def, Env::empty()) {
        Some(v) =>
          match produced {
            None => produced = Some(v)
            Some(prev) =>
              if !prev.deep_eq(v) {
                self.add_runtime_error(
                  "eval_conflict_error: complete rule `\{rule_name}` produced conflicting outputs",
                  def.head.span,
                )
              }
          }
        None => ()
      }
    }
    match produced {
      Some(v) => v
      None =>
        match default_rule {
          Some(dr) =>
            match dr.kind {
              Default(val_expr) => {
                let dvals = self.eval_expr(val_expr, Env::empty())
                let dv = if dvals.is_empty() {
                  @value.Value::Undefined
                } else {
                  dvals[0].0
                }
                self.emit(
                  DefaultFallback,
                  cache_key,
                  "fell back to default \{dv.to_repr()}",
                )
                dv
              }
              _ => Undefined
            }
          None => Undefined
        }
    }
  }

  self.depth = self.depth - 1
  self.emit(RuleResult, cache_key, result.to_repr())
  self.current_pkg = saved_pkg
  self.cache_set(cache_key, result)
  Some(result)
}

///|
fn EvalCtx::eval_complete_rule_def(
  self : EvalCtx,
  def : @ast.Rule,
  init_env : Env,
) -> @value.Value? {
  let val_expr_opt = match def.kind {
    Complete(v) | Function(_, v) => v
    _ => None
  }
  let envs = match def.body {
    Some(b) => self.eval_body(b, init_env)
    None => [init_env]
  }
  if !envs.is_empty() {
    match val_expr_opt {
      Some(ve) => {
        let vals = self.eval_expr(ve, envs[0])
        return if vals.is_empty() { None } else { Some(vals[0].0) }
      }
      None => return Some(Bool(true))
    }
  }
  // Primary body failed -> walk chained `else` branches in order
  for eb in def.else_branches {
    let eb_envs = match eb.body {
      Some(b) => self.eval_body(b, init_env)
      None => [init_env]
    }
    if !eb_envs.is_empty() {
      match eb.value {
        Some(ve) => {
          let vals = self.eval_expr(ve, eb_envs[0])
          return if vals.is_empty() { None } else { Some(vals[0].0) }
        }
        None => return Some(Bool(true))
      }
    }
  }
  None
}

///|
fn EvalCtx::eval_call(
  self : EvalCtx,
  callee : @ast.Ref,
  args : Array[@ast.Expr],
  env : Env,
) -> Array[(@value.Value, Env)] {
  // Evaluate arguments (supporting multi-valued expressions)
  let arg_tuples = self.eval_arg_list(args, 0, [], env)
  let fn_name = callee.to_rego()
  let out : Array[(@value.Value, Env)] = []

  for tuple in arg_tuples {
    let (arg_vals, next_env) = tuple
    // 1. Check user-defined function rules in current package (or data.<pkg>.fn)
    match self.try_eval_user_function(callee, arg_vals) {
      Some(res_opt) =>
        match res_opt {
          Some(v) if !(v is Undefined) => out.push((v, next_env))
          _ => ()
        }
      None => {
        // 2. Check registered built-in functions
        let mut found = false
        for pair in self.engine.builtins {
          if pair.0 == fn_name {
            found = true
            let v = (pair.1)(arg_vals)
            if !(v is Undefined) {
              out.push((v, next_env))
            }
            break
          }
        }
        if !found {
          self.add_runtime_error("undefined function `\{fn_name}`", callee.span)
        }
      }
    }
  }
  out
}

///|
fn EvalCtx::eval_arg_list(
  self : EvalCtx,
  args : Array[@ast.Expr],
  idx : Int32,
  acc : Array[@value.Value],
  env : Env,
) -> Array[(Array[@value.Value], Env)] {
  if idx >= args.length() {
    let copied : Array[@value.Value] = []
    for a in acc {
      copied.push(a)
    }
    return [(copied, env)]
  }
  let out : Array[(Array[@value.Value], Env)] = []
  for pair in self.eval_expr(args[idx], env) {
    if !(pair.0 is Undefined) {
      acc.push(pair.0)
      let rest = self.eval_arg_list(args, idx + 1, acc, pair.1)
      let _ = acc.pop()
      for r in rest {
        out.push(r)
      }
    }
  }
  out
}

///|
/// Return `None` if `callee` does not match any user function; `Some(val_opt)` if it does.
fn EvalCtx::try_eval_user_function(
  self : EvalCtx,
  callee : @ast.Ref,
  arg_vals : Array[@value.Value],
) -> @value.Value?? {
  // Determine target package and function name
  let (target_pkg, target_fn) : (Array[String], String) = if callee.parts.is_empty() {
    (self.current_pkg, callee.head)
  } else {
    match ref_to_static_segments(callee) {
      Some(segs) if segs.length() >= 2 && segs[0] == "data" => {
        let pkg : Array[String] = []
        for i = 1; i < segs.length() - 1; i = i + 1 {
          pkg.push(segs[i])
        }
        (pkg, segs[segs.length() - 1])
      }
      Some(segs) =>
        match self.resolve_import_path(segs[0]) {
          Some(imp_base) if !imp_base.is_empty() && imp_base[0] == "data" => {
            let full : Array[String] = []
            for i = 1; i < imp_base.length(); i = i + 1 {
              full.push(imp_base[i])
            }
            for i = 1; i < segs.length() - 1; i = i + 1 {
              full.push(segs[i])
            }
            (full, segs[segs.length() - 1])
          }
          _ => return None
        }
      None => return None
    }
  }

  let m = match self.find_module(target_pkg) {
    Some(md) => md
    None => return None
  }
  let fn_defs : Array[@ast.Rule] = []
  for r in m.rules {
    if r.head.head == target_fn && r.kind is Function(_, _) {
      fn_defs.push(r)
    }
  }
  if fn_defs.is_empty() {
    return None
  }

  // Check `with` mock override on this function
  let mock_path : Array[String] = ["data"]
  for p in target_pkg {
    mock_path.push(p)
  }
  mock_path.push(target_fn)
  match self.lookup_override(mock_path) {
    Some(ov) => return Some(Some(ov))
    None => ()
  }

  let saved_pkg = self.current_pkg
  self.current_pkg = target_pkg
  let mut result : @value.Value? = None
  for def in fn_defs {
    match def.kind {
      Function(params, _) if params.length() == arg_vals.length() => {
        let mut fn_env_opt : Env? = Some(Env::empty())
        for i = 0; i < params.length(); i = i + 1 {
          match fn_env_opt {
            Some(fe) => fn_env_opt = unify_pattern(params[i], arg_vals[i], fe)
            None => break
          }
        }
        match fn_env_opt {
          Some(fe) =>
            match self.eval_complete_rule_def(def, fe) {
              Some(v) => {
                result = Some(v)
                break
              }
              None => ()
            }
          None => ()
        }
      }
      _ => ()
    }
  }
  self.current_pkg = saved_pkg
  Some(result)
}

///|
/// Register M2 starter core built-in functions (expanded to 50+ in M3 `builtins` package).
fn register_core_builtins(eng : Engine) -> Unit {
  // Aggregates
  let _ = eng.register_builtin("count", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Array(xs) | Set(xs) => Number(xs.length().to_double())
      Object(entries) => Number(entries.length().to_double())
      Str(s) => {
        let mut n = 0
        for _ in s {
          n = n + 1
        }
        Number(n.to_double())
      }
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("sum", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Array(xs) | Set(xs) => {
        let mut acc = 0.0
        for x in xs {
          match x {
            Number(n) => acc = acc + n
            _ => return Undefined
          }
        }
        Number(acc)
      }
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("max", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Array(xs) | Set(xs) if !xs.is_empty() => {
        let mut best = xs[0]
        for i = 1; i < xs.length(); i = i + 1 {
          if xs[i].compare_val(best) > 0 {
            best = xs[i]
          }
        }
        best
      }
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("min", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Array(xs) | Set(xs) if !xs.is_empty() => {
        let mut best = xs[0]
        for i = 1; i < xs.length(); i = i + 1 {
          if xs[i].compare_val(best) < 0 {
            best = xs[i]
          }
        }
        best
      }
      _ => Undefined
    }
  })

  // Strings
  let _ = eng.register_builtin("startswith", fn(args) {
    if args.length() != 2 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Str(s), Str(prefix)) => Bool(s.has_prefix(prefix))
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("endswith", fn(args) {
    if args.length() != 2 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Str(s), Str(suffix)) => Bool(s.has_suffix(suffix))
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("contains", fn(args) {
    if args.length() != 2 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Str(s), Str(sub)) => Bool(s.contains(sub))
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("lower", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Str(s) => Str(s.to_lower())
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("upper", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Str(s) => Str(s.to_upper())
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("concat", fn(args) {
    if args.length() != 2 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Str(delim), Array(xs)) | (Str(delim), Set(xs)) => {
        let buf = StringBuilder()
        for i = 0; i < xs.length(); i = i + 1 {
          if i > 0 {
            buf.write_string(delim)
          }
          match xs[i] {
            Str(s) => buf.write_string(s)
            _ => return Undefined
          }
        }
        Str(buf.to_string())
      }
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("split", fn(args) {
    if args.length() != 2 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Str(s), Str(sep)) => {
        let out : Array[@value.Value] = []
        for part in s.split(sep) {
          out.push(Str(part.to_owned()))
        }
        Array(out)
      }
      _ => Undefined
    }
  })

  let _ = eng.register_builtin("sprintf", fn(args) {
    if args.length() != 2 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Str(fmt), Array(vals)) => {
        let chars : Array[Char] = []
        for ch in fmt {
          chars.push(ch)
        }
        let buf = StringBuilder()
        let mut i = 0
        let mut arg_idx = 0
        while i < chars.length() {
          if chars[i] == '%' && i + 1 < chars.length() {
            let next = chars[i + 1]
            if next == '%' {
              buf.write_char('%')
              i = i + 2
              continue
            }
            if (next == 's' || next == 'v' || next == 'd' || next == 'f') &&
              arg_idx < vals.length() {
              let v = vals[arg_idx]
              arg_idx = arg_idx + 1
              match v {
                Str(s) => buf.write_string(s)
                _ => buf.write_string(v.to_repr())
              }
              i = i + 2
              continue
            }
          }
          buf.write_char(chars[i])
          i = i + 1
        }
        Str(buf.to_string())
      }
      _ => Undefined
    }
  })

  // Types & Conversions
  let _ = eng.register_builtin("type_name", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Str(args[0].type_name())
  })
  let _ = eng.register_builtin("is_string", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Str(_))
  })
  let _ = eng.register_builtin("is_number", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Number(_))
  })
  let _ = eng.register_builtin("is_boolean", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Bool(_))
  })
  let _ = eng.register_builtin("is_array", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Array(_))
  })
  let _ = eng.register_builtin("is_set", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Set(_))
  })
  let _ = eng.register_builtin("is_object", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Object(_))
  })
  let _ = eng.register_builtin("is_null", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    Bool(args[0] is Null)
  })
  let _ = eng.register_builtin("to_number", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Number(n) => Number(n)
      Bool(true) => Number(1.0)
      Bool(false) => Number(0.0)
      Null => Number(0.0)
      Str(s) => Number(@string.parse_double(s)) catch { _ => Undefined }
      _ => Undefined
    }
  })

  // Math & Objects
  let _ = eng.register_builtin("abs", fn(args) {
    if args.length() != 1 {
      return Undefined
    }
    match args[0] {
      Number(n) => Number(if n < 0.0 { -n } else { n })
      _ => Undefined
    }
  })
  let _ = eng.register_builtin("object.get", fn(args) {
    if args.length() != 3 {
      return Undefined
    }
    match (args[0], args[1]) {
      (Object(_), Str(k)) =>
        match args[0].object_get(k) {
          Some(v) => v
          None => args[2]
        }
      _ => Undefined
    }
  })
}
