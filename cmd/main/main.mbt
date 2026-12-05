///|
/// Entry point for the `moonrego` CLI authorization MVP demo.
/// Evaluates a Rego v1 RBAC/ABAC policy against 3 JSON requests and prints
/// allow/deny decisions alongside structured Explain/Trace output.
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

  let req_admin_delete =
    #|{"user": {"name": "Alice", "roles": ["viewer", "admin"], "department": "eng", "years": 1}, "action": "delete"}
  let req_staff_read =
    #|{"user": {"name": "XiaoWang", "roles": ["staff"], "department": "finance", "years": 3}, "action": "read"}
  let req_staff_delete =
    #|{"user": {"name": "XiaoWang", "roles": ["staff"], "department": "finance", "years": 3}, "action": "delete"}

  println("=== moonrego \{@lib.version()} Authorization MVP Demo ===")

  let r1 = engine.eval_json(
    "data.authz.rbac.allow",
    req_admin_delete,
    "{}",
    trace=true,
  )
  println("\n[Case 1] Alice (admin) delete -> allow = \{r1.value.to_repr()}")
  println(@lib.format_trace(r1.trace))

  let r2 = engine.eval_json("data.authz.rbac.allow", req_staff_read, "{}")
  println(
    "\n[Case 2] XiaoWang (finance, 3y) read -> allow = \{r2.value.to_repr()}",
  )

  let r3 = engine.eval_json("data.authz.rbac.allow", req_staff_delete, "{}")
  let d3 = engine.eval_json("data.authz.rbac.deny", req_staff_delete, "{}")
  println(
    "\n[Case 3] XiaoWang (finance, 3y) delete -> allow = \{r3.value.to_repr()}, deny = \{d3.value.to_repr()}",
  )
}
