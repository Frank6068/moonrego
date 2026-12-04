///|
/// Entry point for the `moonrego` CLI demo runner.
/// Parses an embedded RBAC Rego v1 policy and prints a structured AST summary.
fn main {
  let policy =
    #|package authz.rbac
    #|
    #|import data.roles as role_db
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
    #|  msg := "delete operation requires admin role"
    #|}
  let res = @lib.parse_module(policy)
  match res.value {
    Some(m) => {
      println("moonrego \{@lib.version()} parsed module successfully!")
      println("  package : \{m.package_decl.path.to_rego()}")
      println("  imports : \{m.imports.length()}")
      println("  rules   : \{m.rules.length()}")
      for rule in m.rules {
        println("    - rule `\{rule.head.to_rego()}`")
      }
    }
    None => {
      println("Parse failed with \{res.diagnostics.length()} error(s):")
      for d in res.diagnostics {
        println("  \{d.format()}")
      }
    }
  }
}
