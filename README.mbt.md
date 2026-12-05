# Frank6068/moonrego

Pure MoonBit **OPA Rego v1** policy engine — zero C FFI, multi-target (`wasm`, `js`, `native`), built for cloud-native authorization, edge gateways, and browser-side policy debugging.

纯 MoonBit 实现的 **OPA (Open Policy Agent) Rego v1 策略引擎**：零外部 C FFI 依赖，支持 Wasm / JS / Native 多端编译，面向云原生安全鉴权、边缘网关策略决策与浏览器端实时策略调试。

---

## Why `moonrego`? / 生态定位

While `mooncakes.io` already offers relationship-based authorization (`moonfga`) and token-oriented Datalog (`biscuit`), **OPA Rego** — the industry-standard declarative policy language across Kubernetes, API gateways, and microservices — has not yet been available as a native MoonBit library.

`moonrego` fills this gap with a clean, specification-aligned MoonBit design that naturally pairs with MoonBit's WebAssembly-first runtime.

---

## Architecture / 核心架构规划

```text
Rego v1 Source (.rego) + Input/Data JSON
        │
        ▼
  [1] lexer & parser      ── Tokenization, Rego v1 AST, precise line/col diagnostics
        │
        ▼
  [2] check               ── Rule dependency graph, cycle check, unsafe variable analysis
        │
        ▼
  [3] eval                ── Unification, backtracking search, rule memoization, Explain/Trace
        │
        ▼
  [4] builtins            ── 50+ standard Rego built-in functions (sets, strings, regex, json, base64, ...)
        │
        ▼
  [5] cli & wasm demo     ── CLI evaluator + zero-backend interactive browser Wasm Playground
```

---

## Roadmap / 开发里程碑

- [x] **M0 — Project Skeleton & Core Value Model**: Module configuration (`moon.mod`), Rego runtime `Value` / `Span` / `Diagnostic` types, CI check, and baseline tests.
- [x] **M1 — Lexer & Rego v1 Parser**: Full Rego v1 grammar (`package`, `import`, `default`, complete/partial rules, `if`/`else`, `some ... in`, `every`, comprehensions, `with`), precise line/col diagnostics, and **70 passing tests** across `wasm`, `wasm-gc`, `js`, and `native`.
- [x] **M2 — Static Safety Checker & Declarative Evaluator**: Dependency graph, cycle detection, fixed-point unsafe variable check, simultaneous unification, backtracking, query reordering, `with` mocking, memoization, structured `Explain/Trace`, and **150 passing tests** across `wasm`, `wasm-gc`, `js`, and `native`.
- [ ] **M3 — Standard Built-ins & OPA Conformance Suite**: 50+ built-in functions, OPA Rego spec conformance test suite (200+ total tests), coverage report, and benchmarks.
- [ ] **M4 — CLI & Browser Wasm Playground**: Interactive Wasm policy debugger (RBAC / API Gateway / K8s Compliance presets), bilingual documentation, and `v0.1.0` release.

---

## Quick Start / 快速运行

```bash
# Type-check all packages
moon check

# Run unit and blackbox tests
moon test

# Run the CLI demo (evaluates an RBAC Rego v1 policy with Explain/Trace)
moon run cmd/main

# Run tests across all targets (wasm, wasm-gc, js, native)
moon test --target all
```

### Library Usage (M2) / 库调用示例

```moonbit nocheck
///|
let policy =
  #|package authz
  #|default allow := false
  #|allow if {
  #|  some role in input.roles
  #|  role == "admin"
  #|}

///|
let engine = @moonrego.new_engine().add_module(policy)

///|
let res = engine.eval_json(
  "data.authz.allow",
  "{\"roles\": [\"viewer\", \"admin\"]}",
  "{}",
  trace=true,
)
// `res.value == Bool(true)` and `@moonrego.format_trace(res.trace)` prints the decision trace
```

---

## Attribution & License

- **License**: [Apache-2.0](LICENSE)
- **Specification Reference**: Designed and implemented natively in MoonBit from scratch, referencing the public OPA Rego v1 language specification and conformance semantics of [open-policy-agent/opa](https://github.com/open-policy-agent/opa) (Apache-2.0).
