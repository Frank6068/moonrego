///|
/// Immutable-style variable binding environment used during backtracking evaluation.
#derive(Eq, Debug)
pub(all) struct Env {
  bindings : Array[(String, @value.Value)]
}

///|
/// Create an empty binding environment.
pub fn Env::empty() -> Env {
  { bindings: [], }
}

///|
/// Look up a variable binding in the environment.
pub fn Env::get(self : Env, name : String) -> @value.Value? {
  for i = self.bindings.length() - 1; i >= 0; i = i - 1 {
    if self.bindings[i].0 == name {
      return Some(self.bindings[i].1)
    }
  }
  None
}

///|
/// Return a new `Env` with `name` bound to `val` (does not mutate `self` so backtracking branches remain isolated).
pub fn Env::bind(self : Env, name : String, val : @value.Value) -> Env {
  let next : Array[(String, @value.Value)] = []
  for pair in self.bindings {
    if pair.0 != name {
      next.push(pair)
    }
  }
  next.push((name, val))
  { bindings: next, }
}

///|
/// Return all currently bound variable names.
pub fn Env::names(self : Env) -> Array[String] {
  let out : Array[String] = []
  for pair in self.bindings {
    out.push(pair.0)
  }
  out
}

///|
/// Structurally unify an AST pattern expression against a concrete `Value` under `env`.
/// Returns `Some(updated_env)` on match, or `None` if unification fails.
pub fn unify_pattern(pat : @ast.Expr, val : @value.Value, env : Env) -> Env? {
  if val is Undefined {
    return None
  }
  match pat {
    Wildcard(_) => Some(env)
    Null(_) => if val is Null { Some(env) } else { None }
    Bool(b, _) =>
      match val {
        Bool(v) if v == b => Some(env)
        _ => None
      }
    Number(n, _, _) =>
      match val {
        Number(v) if v == n => Some(env)
        _ => None
      }
    Str(s, _) =>
      match val {
        Str(v) if v == s => Some(env)
        _ => None
      }
    Unary(Neg, Number(n, _, _), _) =>
      match val {
        Number(v) if v == -n => Some(env)
        _ => None
      }
    Var(name, _) =>
      match env.get(name) {
        Some(existing) => if existing.deep_eq(val) { Some(env) } else { None }
        None => Some(env.bind(name, val))
      }
    Array(pats, _) =>
      match val {
        Array(vals) if pats.length() == vals.length() => {
          let mut cur = env
          for i = 0; i < pats.length(); i = i + 1 {
            match unify_pattern(pats[i], vals[i], cur) {
              Some(next) => cur = next
              None => return None
            }
          }
          Some(cur)
        }
        _ => None
      }
    Object(entries, _) =>
      match val {
        Object(val_entries) if entries.length() == val_entries.length() => {
          let mut cur = env
          for entry in entries {
            let key_opt : String? = match entry.key {
              Str(k, _) => Some(k)
              _ => None
            }
            match key_opt {
              None => return None
              Some(k) =>
                match val.object_get(k) {
                  Some(fv) =>
                    match unify_pattern(entry.value, fv, cur) {
                      Some(next) => cur = next
                      None => return None
                    }
                  None => return None
                }
            }
          }
          Some(cur)
        }
        _ => None
      }
    _ => None
  }
}
