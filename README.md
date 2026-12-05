# Frank6068/moonrego

Pure MoonBit **OPA Rego v1** policy engine — zero C FFI, multi-target (`wasm`, `wasm-gc`, `js`, `native`), built for cloud-native request authorization, edge gateways, and browser-side policy debugging.

纯 MoonBit 实现的 **OPA (Open Policy Agent) Rego v1 策略引擎**：零外部 C FFI 依赖，支持 Wasm / JS / Native 多端编译。现已跑通**策略解析 → 静态安全校验 → 结合 JSON 请求数据求值并返回 `allow`/`deny` 决策与 Trace 追踪**的完整鉴权 MVP 闭环（150 项测试四端全绿）。

---

## Runnable Authorization MVP / 最小鉴权场景快速运行

```bash
# Run the end-to-end RBAC/ABAC authorization CLI demo (allow / deny + Trace)
moon run cmd/main

# Verify type-checking & all 150 tests across wasm, wasm-gc, js, native
moon check --deny-warn
moon test --target all
```

Running `moon run cmd/main` evaluates a Rego v1 RBAC/ABAC policy against 3 JSON requests and outputs:

```text
=== moonrego 0.1.0-dev Authorization MVP Demo ===

[Case 1] Alice (admin) delete -> allow = true
[ENTER] authz.rbac::allow: evaluating rule
  [EVAL] some role in input.user.roles: evaluating statement
  [EVAL] (role == "admin"): evaluating statement
  [EVAL] (role == "admin"): evaluating statement
  [EVAL] (input.user.department == "finance"): evaluating statement
  [FAIL] (input.user.department == "finance"): body branch failed
[RESULT] authz.rbac::allow: true

[Case 2] XiaoWang (finance, 3y) read -> allow = true

[Case 3] XiaoWang (finance, 3y) delete -> allow = false, deny = {"user XiaoWang cannot perform delete without admin role"}
```

### Library Usage Example / 鉴权库调用示例

```moonbit
let policy =
  #|package authz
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

let engine = @moonrego.new_engine().add_module(policy)

// Request 1: finance staff reading -> allowed (`Bool(true)`)
let res_allow = engine.eval_json(
  "data.authz.allow",
  "{\"roles\": [\"staff\"], \"dept\": \"finance\", \"years\": 3, \"action\": \"read\"}",
  "{}",
  trace=true,
)

// Request 2: finance staff deleting -> denied (`Bool(false)`)
let res_deny = engine.eval_json(
  "data.authz.allow",
  "{\"roles\": [\"staff\"], \"dept\": \"finance\", \"years\": 3, \"action\": \"delete\"}",
  "{}",
)
```

More end-to-end authorization & compliance cases (RBAC, API Gateway ABAC with `else` chains, Kubernetes Deployment admission `deny` rules, multi-module `import as`, `with` mocking) are covered in [`eval/eval_test.mbt`](eval/eval_test.mbt) and [`moonrego_test.mbt`](moonrego_test.mbt).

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
- [x] **M2 — Static Safety Checker & Declarative Evaluator (End-to-End Authorization MVP)**: Dependency graph, cycle detection, fixed-point unsafe variable check, simultaneous unification, backtracking, query reordering, `with` mocking, memoization, structured `Explain/Trace`, CLI authorization demo, and **150 passing tests** across `wasm`, `wasm-gc`, `js`, and `native`.
- [ ] **M3 — Standard Built-ins & OPA Conformance Suite**: Dedicated `builtins/` package with 50+ built-in functions (regex, JSON/Base64/URL codecs, set/array/object helpers), OPA Rego spec conformance suite (200+ total tests), coverage report, and benchmarks.
- [ ] **M4 — Browser Wasm Playground & Release**: Zero-backend interactive browser Wasm policy debugger (RBAC / API Gateway / K8s Compliance presets), bilingual docs, `v0.1.0` release, and publishing to `mooncakes.io`.

---

## Attribution & License

- **License**: [Apache-2.0](LICENSE)
- **Specification Reference**: Designed and implemented natively in MoonBit from scratch, referencing the public OPA Rego v1 language specification and conformance semantics of [open-policy-agent/opa](https://github.com/open-policy-agent/opa) (Apache-2.0).
