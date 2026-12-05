///|
/// Entry point for the `moonrego` CLI demo runner.
/// Loads a real Rego v1 RBAC policy, evaluates two JSON requests, and prints decisions + Explain/Trace!
fn main {
  let policy =
    #|package authz.rbac
    #|
    #|default allow := false
    #|
    #|allow if {
    #|  some role in input.user.roles
    #|  role == "admin"
    #|}
    #|
    #|allow if {
    #|  input.user.department == "finance"
    #|  input.user.years >= 2
    #|  input.action != "delete"
    #|}
    #|
    #|deny contains msg if {
    #|  input.action == "delete"
    #|  not allow
    #|  msg := sprintf("user %s cannot perform delete without admin role", [input.user.name])
    #|}

  let engine = @lib.new_engine().add_module(policy)
  if !engine.is_valid() {
    println("Policy check failed:")
    for d in engine.diagnostics {
      println("  \{d.format()}")
    }
    return
  }

  let req_admin =
    #|{"user": {"name": "Alice", "roles": ["viewer", "admin"], "department": "eng", "years": 1}, "action": "delete"}
  let req_staff =
    #|{"user": {"name": "XiaoWang", "roles": ["staff"], "department": "finance", "years": 3}, "action": "delete"}

  println("=== moonrego \{@lib.version()} RBAC Evaluation Demo ===")
  let res1 = engine.eval_json(
    "data.authz.rbac.allow",
    req_admin,
    "{}",
    trace=true,
  )
  println("\n[Case 1] Alice (admin) delete -> allow = \{res1.value.to_repr()}")
  println(@lib.format_trace(res1.trace))

  let res2 = engine.eval_json(
    "data.authz.rbac.allow",
    req_staff,
    "{}",
    trace=false,
  )
  let deny2 = engine.eval_json(
    "data.authz.rbac.deny",
    req_staff,
    "{}",
    trace=false,
  )
  println(
    "\n[Case 2] XiaoWang (finance staff) delete -> allow = \{res2.value.to_repr()}, deny = \{deny2.value.to_repr()}",
  )
}
