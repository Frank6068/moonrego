///|
/// Entry point for the `moonrego` CLI authorization MVP demo.
/// Demonstrates:
///   1. RBAC/ABAC allow decision with backtracking Explain/Trace
///   2. Department/seniority read allow decision
///   3. Delete deny decision with structured deny reasons
///   4. Static safety check rejecting an unsafe Rego policy before evaluation
fn main {
  let policy =
    #|package authz.rbac
    #|import rego.v1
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

  let engine = @lib.Engine::new().add_module(policy)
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

  let bad_policy =
    #|package unsafe_demo
    #|allow if { unknown_var != "admin" }
  let bad_engine = @lib.Engine::new().add_module(bad_policy)
  println(
    "\n[Case 4] Static safety check on invalid policy -> is_valid = \{bad_engine.is_valid()}",
  )
  for d in bad_engine.diagnostics {
    println("  \{d.format()}")
  }
}
