///|
/// Dependency graph mapping each rule name to the list of local rules it references.
#derive(Eq, Debug)
pub(all) struct DepGraph {
  edges : Array[(String, Array[String])]
}

///|
/// Result of static analysis (dependency graph + safety & structural diagnostics).
#derive(Eq, Debug)
pub(all) struct CheckResult {
  dep_graph : DepGraph
  diagnostics : Array[@ast.Diagnostic]
}

///|
/// Return true if static analysis completed with zero errors.
pub fn CheckResult::is_ok(self : CheckResult) -> Bool {
  self.diagnostics.is_empty()
}

///|
fn str_in(list : Array[String], target : String) -> Bool {
  for s in list {
    if s == target {
      return true
    }
  }
  false
}

///|
fn add_unique(list : Array[String], item : String) -> Bool {
  if !str_in(list, item) {
    list.push(item)
    true
  } else {
    false
  }
}

///|
fn copy_strings(list : Array[String]) -> Array[String] {
  let out : Array[String] = []
  for s in list {
    out.push(s)
  }
  out
}

///|
fn rule_key(head : @ast.Ref) -> String {
  head.head
}

///|
fn rule_kind_tag(kind : @ast.RuleKind) -> String {
  match kind {
    Default(_) => "default"
    Complete(_) => "complete"
    PartialSet(_) => "partial_set"
    PartialObject(_, _) => "partial_object"
    Function(_, _) => "function"
  }
}

///|
/// Collect all variable identifiers referenced inside an expression (excluding `_`, `input`, `data`).
fn collect_expr_vars(
  expr : @ast.Expr,
  out : Array[(String, @ast.Span)],
) -> Unit {
  match expr {
    Null(_) | Bool(_, _) | Number(_, _, _) | Str(_, _) | Wildcard(_) => ()
    Var(name, span) =>
      if name != "input" && name != "data" {
        out.push((name, span))
      }
    Ref(r) => {
      if r.head != "input" && r.head != "data" {
        out.push((r.head, r.head_span))
      }
      for part in r.parts {
        match part {
          Dot(_, _) => ()
          Bracket(idx, _) => collect_expr_vars(idx, out)
        }
      }
    }
    Array(items, _) | Set(items, _) =>
      for it in items {
        collect_expr_vars(it, out)
      }
    Object(entries, _) =>
      for e in entries {
        collect_expr_vars(e.key, out)
        collect_expr_vars(e.value, out)
      }
    Call(_, args, _) =>
      for a in args {
        collect_expr_vars(a, out)
      }
    Index(target, idx, _) => {
      collect_expr_vars(target, out)
      collect_expr_vars(idx, out)
    }
    Unary(_, e, _) => collect_expr_vars(e, out)
    Binary(_, lhs, rhs, _) => {
      collect_expr_vars(lhs, out)
      collect_expr_vars(rhs, out)
    }
    InKeyVal(k, v, coll, _) => {
      collect_expr_vars(k, out)
      collect_expr_vars(v, out)
      collect_expr_vars(coll, out)
    }
    ArrayComp(_, _, _) | SetComp(_, _, _) | ObjectComp(_, _, _, _) => ()
  }
}

///|
/// Collect all pattern variable names bound when unifying/destructuring a pattern expression.
fn collect_pattern_vars(expr : @ast.Expr, out : Array[String]) -> Unit {
  match expr {
    Var(name, _) =>
      if name != "input" && name != "data" {
        let _ = add_unique(out, name)
      }
    Array(items, _) | Set(items, _) =>
      for it in items {
        collect_pattern_vars(it, out)
      }
    Object(entries, _) =>
      for e in entries {
        collect_pattern_vars(e.value, out)
      }
    _ => ()
  }
}

///|
/// Collect all references to local module rules inside an expression.
fn collect_expr_rule_deps(
  expr : @ast.Expr,
  local_rules : Array[String],
  pkg_prefix : String,
  deps : Array[String],
) -> Unit {
  match expr {
    Null(_) | Bool(_, _) | Number(_, _, _) | Str(_, _) | Wildcard(_) => ()
    Var(name, _) =>
      if str_in(local_rules, name) {
        let _ = add_unique(deps, name)
      }
    Ref(r) => {
      if str_in(local_rules, r.head) {
        let _ = add_unique(deps, r.head)
      }
      // Also detect `data.<pkg>.<rule>` self-package references
      let full = r.to_rego()
      if full.has_prefix(pkg_prefix) {
        let rest = full.unsafe_substring(
          start=pkg_prefix.length(),
          end=full.length(),
        )
        for lr in local_rules {
          if rest == lr ||
            rest.has_prefix(lr + ".") ||
            rest.has_prefix(lr + "[") {
            let _ = add_unique(deps, lr)
          }
        }
      }
      for part in r.parts {
        match part {
          Dot(_, _) => ()
          Bracket(idx, _) =>
            collect_expr_rule_deps(idx, local_rules, pkg_prefix, deps)
        }
      }
    }
    Array(items, _) | Set(items, _) =>
      for it in items {
        collect_expr_rule_deps(it, local_rules, pkg_prefix, deps)
      }
    Object(entries, _) =>
      for e in entries {
        collect_expr_rule_deps(e.key, local_rules, pkg_prefix, deps)
        collect_expr_rule_deps(e.value, local_rules, pkg_prefix, deps)
      }
    Call(callee, args, _) => {
      if callee.parts.is_empty() && str_in(local_rules, callee.head) {
        let _ = add_unique(deps, callee.head)
      }
      for a in args {
        collect_expr_rule_deps(a, local_rules, pkg_prefix, deps)
      }
    }
    Index(target, idx, _) => {
      collect_expr_rule_deps(target, local_rules, pkg_prefix, deps)
      collect_expr_rule_deps(idx, local_rules, pkg_prefix, deps)
    }
    Unary(_, e, _) => collect_expr_rule_deps(e, local_rules, pkg_prefix, deps)
    Binary(_, lhs, rhs, _) => {
      collect_expr_rule_deps(lhs, local_rules, pkg_prefix, deps)
      collect_expr_rule_deps(rhs, local_rules, pkg_prefix, deps)
    }
    InKeyVal(k, v, coll, _) => {
      collect_expr_rule_deps(k, local_rules, pkg_prefix, deps)
      collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
      collect_expr_rule_deps(coll, local_rules, pkg_prefix, deps)
    }
    ArrayComp(term, body, _) | SetComp(term, body, _) => {
      collect_expr_rule_deps(term, local_rules, pkg_prefix, deps)
      collect_body_rule_deps(body, local_rules, pkg_prefix, deps)
    }
    ObjectComp(k, v, body, _) => {
      collect_expr_rule_deps(k, local_rules, pkg_prefix, deps)
      collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
      collect_body_rule_deps(body, local_rules, pkg_prefix, deps)
    }
  }
}

///|
fn collect_body_rule_deps(
  body : @ast.Body,
  local_rules : Array[String],
  pkg_prefix : String,
  deps : Array[String],
) -> Unit {
  for st in body.stmts {
    match st.kind {
      ExprStmt(e) | NotStmt(e) =>
        collect_expr_rule_deps(e, local_rules, pkg_prefix, deps)
      SomeDecl(_) => ()
      SomeIn(k_opt, v, coll) => {
        match k_opt {
          Some(k) => collect_expr_rule_deps(k, local_rules, pkg_prefix, deps)
          None => ()
        }
        collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
        collect_expr_rule_deps(coll, local_rules, pkg_prefix, deps)
      }
      Every(k_opt, v, coll, inner) => {
        match k_opt {
          Some(k) => collect_expr_rule_deps(k, local_rules, pkg_prefix, deps)
          None => ()
        }
        collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
        collect_expr_rule_deps(coll, local_rules, pkg_prefix, deps)
        collect_body_rule_deps(inner, local_rules, pkg_prefix, deps)
      }
    }
    for wm in st.with_mods {
      collect_expr_rule_deps(wm.value, local_rules, pkg_prefix, deps)
    }
  }
}

///|
/// Build rule dependency graph for a module.
pub fn build_dep_graph(m : @ast.Module) -> DepGraph {
  let local_rules : Array[String] = []
  for r in m.rules {
    let _ = add_unique(local_rules, rule_key(r.head))
  }
  let pkg_prefix = "data." + m.package_decl.path.to_rego() + "."
  let edge_map : Array[(String, Array[String])] = []
  for name in local_rules {
    edge_map.push((name, []))
  }
  for r in m.rules {
    let key = rule_key(r.head)
    let mut deps : Array[String] = []
    for entry in edge_map {
      if entry.0 == key {
        deps = entry.1
        break
      }
    }
    match r.kind {
      Default(v) => collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
      Complete(Some(v)) =>
        collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
      Complete(None) => ()
      PartialSet(el) =>
        collect_expr_rule_deps(el, local_rules, pkg_prefix, deps)
      PartialObject(k, v) => {
        collect_expr_rule_deps(k, local_rules, pkg_prefix, deps)
        collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
      }
      Function(_, Some(v)) =>
        collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
      Function(_, None) => ()
    }
    match r.body {
      Some(b) => collect_body_rule_deps(b, local_rules, pkg_prefix, deps)
      None => ()
    }
    for eb in r.else_branches {
      match eb.value {
        Some(v) => collect_expr_rule_deps(v, local_rules, pkg_prefix, deps)
        None => ()
      }
      match eb.body {
        Some(b) => collect_body_rule_deps(b, local_rules, pkg_prefix, deps)
        None => ()
      }
    }
  }
  { edges: edge_map, }
}

///|
fn find_rule_span(m : @ast.Module, name : String) -> @ast.Span {
  for r in m.rules {
    if rule_key(r.head) == name {
      return r.head.span
    }
  }
  m.span
}

///|
fn lookup_deps(graph : DepGraph, node : String) -> Array[String] {
  for entry in graph.edges {
    if entry.0 == node {
      return entry.1
    }
  }
  []
}

///|
/// Detect recursive or mutually recursive rule cycles via 3-color DFS.
fn detect_cycles(
  m : @ast.Module,
  graph : DepGraph,
  diagnostics : Array[@ast.Diagnostic],
) -> Unit {
  // 0 = unvisited, 1 = visiting, 2 = done
  let state : Array[(String, Int32)] = []
  for entry in graph.edges {
    state.push((entry.0, 0))
  }
  let reported_cycles : Array[String] = []

  fn get_state(n : String) -> Int32 {
    for pair in state {
      if pair.0 == n {
        return pair.1
      }
    }
    2
  }

  fn set_state(n : String, st : Int32) -> Unit {
    for i = 0; i < state.length(); i = i + 1 {
      if state[i].0 == n {
        state[i] = (n, st)
        return
      }
    }
  }

  fn dfs(node : String, path : Array[String]) -> Unit {
    set_state(node, 1)
    path.push(node)
    for nxt in lookup_deps(graph, node) {
      let st = get_state(nxt)
      if st == 1 {
        // Found a cycle starting at `nxt`
        let buf = StringBuilder()
        let mut started = false
        for p in path {
          if p == nxt {
            started = true
          }
          if started {
            buf.write_string(p)
            buf.write_string(" -> ")
          }
        }
        buf.write_string(nxt)
        let cycle_str = buf.to_string()
        if add_unique(reported_cycles, cycle_str) {
          diagnostics.push({
            phase: "check",
            message: "cyclic rule dependency detected: \{cycle_str}",
            span: find_rule_span(m, nxt),
          })
        }
      } else if st == 0 {
        dfs(nxt, path)
      }
    }
    let _ = path.pop()
    set_state(node, 2)
  }

  for entry in graph.edges {
    if get_state(entry.0) == 0 {
      dfs(entry.0, [])
    }
  }
}

///|
fn is_expr_grounded(expr : @ast.Expr, grounded : Array[String]) -> Bool {
  match expr {
    ArrayComp(term, body, _) | SetComp(term, body, _) => {
      let local_g = compute_body_grounded(body, grounded)
      is_expr_grounded(term, local_g)
    }
    ObjectComp(k, v, body, _) => {
      let local_g = compute_body_grounded(body, grounded)
      is_expr_grounded(k, local_g) && is_expr_grounded(v, local_g)
    }
    _ => {
      let vars : Array[(String, @ast.Span)] = []
      collect_expr_vars(expr, vars)
      for pair in vars {
        if !str_in(grounded, pair.0) {
          return false
        }
      }
      true
    }
  }
}

///|
/// Check whether any bracket index inside a grounded-root `Ref` binds an unbound variable
/// (e.g. `input.roles[i]`, `data.users[k].name`).
fn ground_ref_indices(expr : @ast.Expr, grounded : Array[String]) -> Bool {
  let mut changed = false
  match expr {
    Ref(r) => {
      let root_grounded = r.head == "input" ||
        r.head == "data" ||
        str_in(grounded, r.head)
      if root_grounded {
        for part in r.parts {
          match part {
            Dot(_, _) => ()
            Bracket(Var(idx_name, _), _) =>
              if idx_name != "input" && idx_name != "data" {
                if add_unique(grounded, idx_name) {
                  changed = true
                }
              }
            Bracket(sub, _) =>
              if ground_ref_indices(sub, grounded) {
                changed = true
              }
          }
        }
      }
    }
    Binary(_, lhs, rhs, _) => {
      if ground_ref_indices(lhs, grounded) {
        changed = true
      }
      if ground_ref_indices(rhs, grounded) {
        changed = true
      }
    }
    Call(_, args, _) =>
      for a in args {
        if ground_ref_indices(a, grounded) {
          changed = true
        }
      }
    Index(t, idx, _) => {
      if ground_ref_indices(t, grounded) {
        changed = true
      }
      if ground_ref_indices(idx, grounded) {
        changed = true
      }
    }
    Unary(_, e, _) => if ground_ref_indices(e, grounded) { changed = true }
    Array(items, _) | Set(items, _) =>
      for it in items {
        if ground_ref_indices(it, grounded) {
          changed = true
        }
      }
    Object(entries, _) =>
      for e in entries {
        if ground_ref_indices(e.key, grounded) {
          changed = true
        }
        if ground_ref_indices(e.value, grounded) {
          changed = true
        }
      }
    _ => ()
  }
  changed
}

///|
/// Recursively propagate grounding across structural unification pairs such as `[a, 20] = [input.x, b]`.
fn ground_unify_pair(
  lhs : @ast.Expr,
  rhs : @ast.Expr,
  grounded : Array[String],
) -> Bool {
  let mut changed = false
  if is_expr_grounded(rhs, grounded) {
    let pvars : Array[String] = []
    collect_pattern_vars(lhs, pvars)
    for pv in pvars {
      if add_unique(grounded, pv) {
        changed = true
      }
    }
  }
  if is_expr_grounded(lhs, grounded) {
    let pvars : Array[String] = []
    collect_pattern_vars(rhs, pvars)
    for pv in pvars {
      if add_unique(grounded, pv) {
        changed = true
      }
    }
  }
  match (lhs, rhs) {
    (Array(ls, _), Array(rs, _)) if ls.length() == rs.length() =>
      for i = 0; i < ls.length(); i = i + 1 {
        if ground_unify_pair(ls[i], rs[i], grounded) {
          changed = true
        }
      }
    (Object(le, _), Object(re, _)) =>
      for a in le {
        for b in re {
          if a.key.to_rego() == b.key.to_rego() &&
            ground_unify_pair(a.value, b.value, grounded) {
            changed = true
          }
        }
      }
    _ => ()
  }
  changed
}

///|
/// Fixed-point grounding analysis for a Rego body: computes all variables safely grounded by `body`.
fn compute_body_grounded(
  body : @ast.Body,
  initial_grounded : Array[String],
) -> Array[String] {
  let grounded = copy_strings(initial_grounded)
  let declared_some : Array[String] = []
  for st in body.stmts {
    match st.kind {
      SomeDecl(vars) =>
        for v in vars {
          let _ = add_unique(declared_some, v)
        }
      _ => ()
    }
  }

  let mut progress = true
  while progress {
    progress = false
    for st in body.stmts {
      match st.kind {
        SomeDecl(_) | NotStmt(_) | Every(_, _, _, _) => ()
        SomeIn(k_opt, v, coll) =>
          if is_expr_grounded(coll, grounded) {
            let pvars : Array[String] = []
            match k_opt {
              Some(k) => collect_pattern_vars(k, pvars)
              None => ()
            }
            collect_pattern_vars(v, pvars)
            for pv in pvars {
              if add_unique(grounded, pv) {
                progress = true
              }
            }
          }
        ExprStmt(e) => {
          if ground_ref_indices(e, grounded) {
            progress = true
          }
          match e {
            Binary(Assign, lhs, rhs, _) =>
              if is_expr_grounded(rhs, grounded) {
                let pvars : Array[String] = []
                collect_pattern_vars(lhs, pvars)
                for pv in pvars {
                  if add_unique(grounded, pv) {
                    progress = true
                  }
                }
              }
            Binary(Unify, lhs, rhs, _) =>
              if ground_unify_pair(lhs, rhs, grounded) {
                progress = true
              }
            Binary(In, lhs, coll, _) =>
              if is_expr_grounded(coll, grounded) {
                // `some x; x in coll` safely grounds `x`
                let pvars : Array[String] = []
                collect_pattern_vars(lhs, pvars)
                for pv in pvars {
                  if str_in(declared_some, pv) && add_unique(grounded, pv) {
                    progress = true
                  }
                }
              }
            InKeyVal(k, v, coll, _) =>
              if is_expr_grounded(coll, grounded) {
                let pvars : Array[String] = []
                collect_pattern_vars(k, pvars)
                collect_pattern_vars(v, pvars)
                for pv in pvars {
                  if str_in(declared_some, pv) && add_unique(grounded, pv) {
                    progress = true
                  }
                }
              }
            _ => ()
          }
        }
      }
    }
  }
  grounded
}

///|
fn check_expr_safety(
  expr : @ast.Expr,
  grounded : Array[String],
  context : String,
  diagnostics : Array[@ast.Diagnostic],
) -> Unit {
  match expr {
    ArrayComp(term, body, _) | SetComp(term, body, _) => {
      let local_g = check_body_safety(body, grounded, diagnostics)
      check_expr_safety(term, local_g, "in comprehension term", diagnostics)
    }
    ObjectComp(k, v, body, _) => {
      let local_g = check_body_safety(body, grounded, diagnostics)
      check_expr_safety(k, local_g, "in object comprehension key", diagnostics)
      check_expr_safety(
        v, local_g, "in object comprehension value", diagnostics,
      )
    }
    Array(items, _) | Set(items, _) =>
      for it in items {
        check_expr_safety(it, grounded, context, diagnostics)
      }
    Object(entries, _) =>
      for e in entries {
        check_expr_safety(e.key, grounded, context, diagnostics)
        check_expr_safety(e.value, grounded, context, diagnostics)
      }
    Call(_, args, _) =>
      for a in args {
        check_expr_safety(a, grounded, context, diagnostics)
      }
    Index(t, idx, _) => {
      check_expr_safety(t, grounded, context, diagnostics)
      check_expr_safety(idx, grounded, context, diagnostics)
    }
    Unary(_, e, _) => check_expr_safety(e, grounded, context, diagnostics)
    Binary(_, lhs, rhs, _) => {
      check_expr_safety(lhs, grounded, context, diagnostics)
      check_expr_safety(rhs, grounded, context, diagnostics)
    }
    InKeyVal(k, v, coll, _) => {
      check_expr_safety(k, grounded, context, diagnostics)
      check_expr_safety(v, grounded, context, diagnostics)
      check_expr_safety(coll, grounded, context, diagnostics)
    }
    _ => {
      let vars : Array[(String, @ast.Span)] = []
      collect_expr_vars(expr, vars)
      for pair in vars {
        if !str_in(grounded, pair.0) {
          diagnostics.push({
            phase: "check",
            message: "unsafe variable `\{pair.0}` \{context} (variable is not grounded)",
            span: pair.1,
          })
        }
      }
    }
  }
}

///|
fn check_body_safety(
  body : @ast.Body,
  initial_grounded : Array[String],
  diagnostics : Array[@ast.Diagnostic],
) -> Array[String] {
  let grounded = compute_body_grounded(body, initial_grounded)
  for st in body.stmts {
    match st.kind {
      SomeDecl(_) => ()
      SomeIn(_, _, coll) =>
        check_expr_safety(
          coll, grounded, "in `some ... in` domain", diagnostics,
        )
      NotStmt(e) =>
        check_expr_safety(e, grounded, "in `not` negation", diagnostics)
      Every(k_opt, v, coll, inner) => {
        check_expr_safety(
          coll, grounded, "in `every ... in` domain", diagnostics,
        )
        let inner_init = copy_strings(grounded)
        let pvars : Array[String] = []
        match k_opt {
          Some(k) => collect_pattern_vars(k, pvars)
          None => ()
        }
        collect_pattern_vars(v, pvars)
        for pv in pvars {
          let _ = add_unique(inner_init, pv)
        }
        let _ = check_body_safety(inner, inner_init, diagnostics)
      }
      ExprStmt(e) => check_expr_safety(e, grounded, "in rule body", diagnostics)
    }
    for wm in st.with_mods {
      check_expr_safety(
        wm.value,
        grounded,
        "in `with` override value",
        diagnostics,
      )
    }
  }
  grounded
}

///|
/// Return true if an expression references the `input` root (ignores string literals containing "input").
fn expr_references_input(expr : @ast.Expr) -> Bool {
  match expr {
    Null(_) | Bool(_, _) | Number(_, _, _) | Str(_, _) | Wildcard(_) => false
    Var(name, _) => name == "input"
    Ref(r) => {
      if r.head == "input" {
        return true
      }
      for part in r.parts {
        match part {
          Dot(_, _) => ()
          Bracket(idx, _) => if expr_references_input(idx) { return true }
        }
      }
      false
    }
    Array(items, _) | Set(items, _) => {
      for it in items {
        if expr_references_input(it) {
          return true
        }
      }
      false
    }
    Object(entries, _) => {
      for e in entries {
        if expr_references_input(e.key) || expr_references_input(e.value) {
          return true
        }
      }
      false
    }
    Call(_, args, _) => {
      for a in args {
        if expr_references_input(a) {
          return true
        }
      }
      false
    }
    Index(t, idx, _) => expr_references_input(t) || expr_references_input(idx)
    Unary(_, e, _) => expr_references_input(e)
    Binary(_, l, r, _) => expr_references_input(l) || expr_references_input(r)
    InKeyVal(k, v, c, _) =>
      expr_references_input(k) ||
      expr_references_input(v) ||
      expr_references_input(c)
    ArrayComp(t, _, _) | SetComp(t, _, _) => expr_references_input(t)
    ObjectComp(k, v, _, _) =>
      expr_references_input(k) || expr_references_input(v)
  }
}

///|
/// Perform full static analysis on a parsed Rego v1 module:
/// 1. Rule kind conflict & duplicate `default` checks
/// 2. Non-ground `default` value checks
/// 3. Rule dependency graph construction & cycle detection
/// 4. Fixed-point unsafe variable analysis across rule heads, bodies, negations, `every`, and comprehensions
pub fn check_module(m : @ast.Module) -> CheckResult {
  let diagnostics : Array[@ast.Diagnostic] = []

  // Collect module-scope known symbols (rule names + import aliases/leaf names)
  let base_symbols : Array[String] = []
  let rule_kinds : Array[(String, String)] = []
  let defaults_seen : Array[String] = []

  for imp in m.imports {
    match imp.alias_name {
      Some(a) => {
        let _ = add_unique(base_symbols, a)
      }
      None =>
        if imp.path.parts.is_empty() {
          let _ = add_unique(base_symbols, imp.path.head)
        } else {
          match imp.path.parts[imp.path.parts.length() - 1] {
            Dot(leaf, _) => {
              let _ = add_unique(base_symbols, leaf)
            }
            Bracket(_, _) => ()
          }
        }
    }
  }

  for r in m.rules {
    let key = rule_key(r.head)
    let _ = add_unique(base_symbols, key)
    let tag = rule_kind_tag(r.kind)

    if tag == "default" {
      if !add_unique(defaults_seen, key) {
        diagnostics.push({
          phase: "check",
          message: "duplicate `default` rule for `\{key}`",
          span: r.head.span,
        })
      }
      match r.kind {
        Default(val) => {
          // Default rules must not reference `input` or unbound variables
          let vars : Array[(String, @ast.Span)] = []
          collect_expr_vars(val, vars)
          for pair in vars {
            diagnostics.push({
              phase: "check",
              message: "default rule `\{key}` value must be constant, found variable `\{pair.0}`",
              span: pair.1,
            })
          }
          if expr_references_input(val) {
            diagnostics.push({
              phase: "check",
              message: "default rule `\{key}` cannot reference `input`",
              span: val.span(),
            })
          }
        }
        _ => ()
      }
    } else {
      let mut prev_tag : String? = None
      for pair in rule_kinds {
        if pair.0 == key {
          prev_tag = Some(pair.1)
          break
        }
      }
      match prev_tag {
        None => rule_kinds.push((key, tag))
        Some(existing) =>
          if existing != tag {
            diagnostics.push({
              phase: "check",
              message: "conflicting rule definitions for `\{key}`: cannot mix \{existing} and \{tag}",
              span: r.head.span,
            })
          }
      }
    }
  }

  // Dependency graph + cycle detection
  let dep_graph = build_dep_graph(m)
  detect_cycles(m, dep_graph, diagnostics)

  // Unsafe variable checking for every rule and else branch
  for r in m.rules {
    let init_g = copy_strings(base_symbols)
    match r.kind {
      Function(params, _) =>
        for p in params {
          let pvars : Array[String] = []
          collect_pattern_vars(p, pvars)
          for pv in pvars {
            let _ = add_unique(init_g, pv)
          }
        }
      _ => ()
    }
    let body_g = match r.body {
      Some(b) => check_body_safety(b, init_g, diagnostics)
      None => init_g
    }
    match r.kind {
      Default(_) => ()
      Complete(Some(v)) | Function(_, Some(v)) =>
        check_expr_safety(v, body_g, "in rule head value", diagnostics)
      Complete(None) | Function(_, None) => ()
      PartialSet(elem) =>
        check_expr_safety(elem, body_g, "in partial set rule head", diagnostics)
      PartialObject(k, v) => {
        check_expr_safety(k, body_g, "in partial object rule key", diagnostics)
        check_expr_safety(
          v, body_g, "in partial object rule value", diagnostics,
        )
      }
    }
    for eb in r.else_branches {
      let eb_g = match eb.body {
        Some(b) => check_body_safety(b, init_g, diagnostics)
        None => init_g
      }
      match eb.value {
        Some(v) =>
          check_expr_safety(v, eb_g, "in `else` branch value", diagnostics)
        None => ()
      }
    }
  }

  { dep_graph, diagnostics, }
}
