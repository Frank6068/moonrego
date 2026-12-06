# Frank6068/moonrego

[![check](https://github.com/Frank6068/moonrego/actions/workflows/stable_check.yml/badge.svg)](https://github.com/Frank6068/moonrego/actions/workflows/stable_check.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Pure MoonBit **OPA Rego v1** policy engine — zero C FFI, multi-target (`wasm`, `wasm-gc`, `js`, `native`), built for cloud-native request authorization, edge gateways, and browser-side policy debugging.

纯 MoonBit 实现的 **OPA (Open Policy Agent) Rego v1 策略引擎**：零外部 C FFI 依赖，支持 Wasm / JS / Native 多端编译。现已跑通**策略解析 → 静态安全校验 → 结合 JSON 请求数据求值并返回 `allow`/`deny` 决策与 Trace 追踪**的完整鉴权 MVP 闭环（**154 项测试四端全绿**，GitHub Actions CI 在 Linux / macOS / Windows 全量通过）。

---

## Runnable Authorization MVP / 最小鉴权场景快速运行

```bash
# Run the end-to-end RBAC/ABAC authorization & static safety CLI demo
moon run cmd/main

# Verify type-checking & all 154 tests across wasm, wasm-gc, js, native
moon check --deny-warn
moon test --target all
```

Running `moon run cmd/main` evaluates a Rego v1 RBAC/ABAC policy against 3 JSON requests and demonstrates static safety checking on an invalid policy:

```text
=== moonrego 0.1.0-dev Authorization MVP Demo ===

[Case 1] Alice (admin) delete -> allow = true
[ENTER] authz.rbac::allow: evaluating rule
  [EVAL] some role in input.user.roles: evaluating statement
  [EVAL] (role == "admin"): env={role="viewer"}
  [EVAL] (role == "admin"): env={role="admin"}
  [EVAL] (input.user.department == "finance"): evaluating statement
  [FAIL] (input.user.department == "finance"): body branch failed
[RESULT] authz.rbac::allow: true

[Case 2] XiaoWang (finance, 3y) read -> allow = true

[Case 3] XiaoWang (finance, 3y) delete -> allow = false, deny = {"user XiaoWang cannot perform delete without admin role"}

[Case 4] Static safety check on invalid policy -> is_valid = false
  [check] 2:12: unsafe variable `unknown_var` in rule body (variable is not grounded)
```

### Library Usage Example / 鉴权库调用示例

```moonbit
let policy =
  #|package authz
  #|import rego.v1
  #|default allow := false
  #|allow if {
  #|  some role in input.roles
  #|  role == "admin"
  #|}
  #|allow if {
  #|  input.dept == "finance"
  #|  input.years >= 2
  #|  input.action != "delete"
  #|}

let engine = @moonrego.Engine::new().add_module(policy)

// 1. JSON convenience API (allow -> Bool(true), deny -> Bool(false))
let res_allow = engine.eval_json(
  "data.authz.allow",
  "{\"roles\": [\"staff\"], \"dept\": \"finance\", \"years\": 3, \"action\": \"read\"}",
  "{}",
  trace=true,
)
let res_deny = engine.eval_json(
  "data.authz.allow",
  "{\"roles\": [\"staff\"], \"dept\": \"finance\", \"years\": 3, \"action\": \"delete\"}",
  "{}",
)

// 2. Native Value API (`Engine::eval`)
let input = @moonrego.Value::Object([("roles", @moonrego.Value::Array([@moonrego.Value::Str("admin")]))])
let res_val = engine.eval("data.authz.allow", input, @moonrego.Value::Object([]))
```

More end-to-end authorization & compliance cases (RBAC, API Gateway ABAC with `else` chains, Kubernetes Deployment admission `deny` rules, multi-module `import`, `with` mocking) are covered in [`eval/eval_test.mbt`](eval/eval_test.mbt) and [`moonrego_test.mbt`](moonrego_test.mbt).

---

## Why `moonrego`? / 生态定位

While `mooncakes.io` already offers relationship-based authorization (`moonfga`) and token-oriented Datalog (`biscuit`), **OPA Rego** — the industry-standard declarative policy language across Kubernetes, API gateways, and microservices — has not yet been available as a native MoonBit library.

`moonrego` fills this gap with a clean, specification-aligned MoonBit design that naturally pairs with MoonBit's WebAssembly-first runtime.

---

## Architecture / 核心架构

```text
Rego v1 Source (.rego) + Input/Data JSON
        │
        ▼
  [1] lexer & parser      ── Tokenization, Rego v1 AST, precise line/col diagnostics
        │
        ▼
  [2] check               ── Rule dependency graph, cycle check, fixed-point unsafe variable analysis
        │
        ▼
  [3] eval & value        ── Simultaneous unification, backtracking, query reordering, memoization, Trace
        │
        ▼
  [4] builtins            ── Extensible registry (20+ core built-ins in M2; expanding to 50+ in M3)
        │
        ▼
  [5] cli & wasm demo     ── CLI authorization demo + upcoming browser Wasm Playground (M4)
```

---

## Roadmap / 开发里程碑

- [x] **M0 — Project Skeleton & Core Value Model**: Module configuration (`moon.mod`), Rego runtime `Value` / `Span` / `Diagnostic` types, CI check, and baseline tests.
- [x] **M1 — Lexer & Rego v1 Parser**: Full Rego v1 grammar (`package`, `import`, `default`, complete/partial rules, `if`/`else`, `some ... in`, `every`, comprehensions, `with`), precise line/col diagnostics, and **70 passing tests**.
- [x] **M2 — Static Safety Checker & Declarative Evaluator (End-to-End Authorization MVP)**: Dependency graph, cycle detection, fixed-point unsafe variable check, simultaneous unification, backtracking, query reordering, `with` mocking, memoization, structured `Explain/Trace` with bound variable snapshots, 4-case CLI authorization demo, and **154 passing tests** across `wasm`, `wasm-gc`, `js`, and `native`.
- [ ] **M3 — Standard Built-ins & OPA Conformance Suite**: Dedicated `builtins/` package with 50+ built-in functions (regex, JSON/Base64/URL codecs, set/array/object helpers), OPA Rego spec conformance suite (200+ total tests), coverage report, and benchmarks.
- [ ] **M4 — Browser Wasm Playground & Release**: Zero-backend interactive browser Wasm policy debugger (RBAC / API Gateway / K8s Compliance presets), bilingual docs, `v0.1.0` release, and publishing to `mooncakes.io`.

---

## Attribution & License

- **License**: [Apache-2.0](LICENSE)
- **Specification Reference**: Designed and implemented natively in MoonBit from scratch, referencing the public OPA Rego v1 language specification and conformance semantics of [open-policy-agent/opa](https://github.com/open-policy-agent/opa) (Apache-2.0).
