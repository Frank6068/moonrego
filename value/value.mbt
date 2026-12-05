///|
/// Core runtime value representation for Rego evaluation.
/// Follows the JSON-superset data model of OPA Rego (including `Undefined` and `Set`).
#derive(Eq, Debug)
pub(all) enum Value {
  Undefined
  Null
  Bool(Bool)
  Number(Double)
  Str(String)
  Array(Array[Value])
  Set(Array[Value])
  Object(Array[(String, Value)])
}

///|
/// Check whether a Rego runtime value is considered truthy under Rego semantics.
/// In Rego, `Undefined` and `Bool(false)` fail a condition; all other defined values succeed.
pub fn Value::is_truthy(self : Value) -> Bool {
  match self {
    Undefined => false
    Bool(false) => false
    _ => true
  }
}

///|
/// Return the Rego `type_name` string for a value.
pub fn Value::type_name(self : Value) -> String {
  match self {
    Undefined => "undefined"
    Null => "null"
    Bool(_) => "boolean"
    Number(_) => "number"
    Str(_) => "string"
    Array(_) => "array"
    Set(_) => "set"
    Object(_) => "object"
  }
}

///|
/// Rank order of Value variants for canonical Rego ordering
/// (`undefined < null < boolean < number < string < array < object < set`).
fn variant_rank(v : Value) -> Int32 {
  match v {
    Undefined => 0
    Null => 1
    Bool(_) => 2
    Number(_) => 3
    Str(_) => 4
    Array(_) => 5
    Object(_) => 6
    Set(_) => 7
  }
}

///|
/// Lexicographical Unicode code-point comparison (matches OPA Rego string ordering,
/// unlike MoonBit's default shortlex `String::compare`).
fn lex_compare_string(a : String, b : String) -> Int32 {
  let ca : Array[Char] = []
  for ch in a {
    ca.push(ch)
  }
  let cb : Array[Char] = []
  for ch in b {
    cb.push(ch)
  }
  let min_len = if ca.length() < cb.length() {
    ca.length()
  } else {
    cb.length()
  }
  for i = 0; i < min_len; i = i + 1 {
    let x = ca[i].to_int()
    let y = cb[i].to_int()
    if x != y {
      return if x < y { -1 } else { 1 }
    }
  }
  if ca.length() < cb.length() {
    -1
  } else if ca.length() > cb.length() {
    1
  } else {
    0
  }
}

///|
/// Canonical total ordering over Rego `Value`s (matches OPA Rego term ordering).
pub fn Value::compare_val(self : Value, other : Value) -> Int32 {
  let r1 = variant_rank(self)
  let r2 = variant_rank(other)
  if r1 != r2 {
    return if r1 < r2 { -1 } else { 1 }
  }
  match (self, other) {
    (Undefined, Undefined) | (Null, Null) => 0
    (Bool(a), Bool(b)) => if a == b { 0 } else if !a { -1 } else { 1 }
    (Number(a), Number(b)) => if a < b { -1 } else if a > b { 1 } else { 0 }
    (Str(a), Str(b)) => lex_compare_string(a, b)
    (Array(a), Array(b)) => {
      let min_len = if a.length() < b.length() {
        a.length()
      } else {
        b.length()
      }
      for i = 0; i < min_len; i = i + 1 {
        let c = a[i].compare_val(b[i])
        if c != 0 {
          return c
        }
      }
      if a.length() < b.length() {
        -1
      } else if a.length() > b.length() {
        1
      } else {
        0
      }
    }
    (Set(a), Set(b)) => {
      let sa = canonical_set_items(a)
      let sb = canonical_set_items(b)
      let min_len = if sa.length() < sb.length() {
        sa.length()
      } else {
        sb.length()
      }
      for i = 0; i < min_len; i = i + 1 {
        let c = sa[i].compare_val(sb[i])
        if c != 0 {
          return c
        }
      }
      if sa.length() < sb.length() {
        -1
      } else if sa.length() > sb.length() {
        1
      } else {
        0
      }
    }
    (Object(a), Object(b)) => {
      let sa = canonical_object_entries(a)
      let sb = canonical_object_entries(b)
      let min_len = if sa.length() < sb.length() {
        sa.length()
      } else {
        sb.length()
      }
      for i = 0; i < min_len; i = i + 1 {
        let (ka, va) = sa[i]
        let (kb, vb) = sb[i]
        let kc = lex_compare_string(ka, kb)
        if kc != 0 {
          return kc
        }
        let vc = va.compare_val(vb)
        if vc != 0 {
          return vc
        }
      }
      if sa.length() < sb.length() {
        -1
      } else if sa.length() > sb.length() {
        1
      } else {
        0
      }
    }
    _ => 0
  }
}

///|
/// Deep structural equality under Rego semantics (order-independent for Objects and Sets).
pub fn Value::deep_eq(self : Value, other : Value) -> Bool {
  self.compare_val(other) == 0
}

///|
fn canonical_set_items(items : Array[Value]) -> Array[Value] {
  let out : Array[Value] = []
  for item in items {
    let mut exists = false
    for cur in out {
      if cur.deep_eq(item) {
        exists = true
        break
      }
    }
    if !exists {
      out.push(item)
    }
  }
  out.sort_by(fn(a, b) { a.compare_val(b) })
  out
}

///|
fn canonical_object_entries(
  entries : Array[(String, Value)],
) -> Array[(String, Value)] {
  let out : Array[(String, Value)] = []
  for entry in entries {
    let (k, v) = entry
    let mut updated = false
    for i = 0; i < out.length(); i = i + 1 {
      if out[i].0 == k {
        out[i] = (k, v)
        updated = true
        break
      }
    }
    if !updated {
      out.push((k, v))
    }
  }
  out.sort_by(fn(a, b) { lex_compare_string(a.0, b.0) })
  out
}

///|
/// Construct a canonically deduplicated, sorted Rego `Set`.
pub fn Value::make_set(items : Array[Value]) -> Value {
  Set(canonical_set_items(items))
}

///|
/// Construct a canonically deduplicated, key-sorted Rego `Object`.
pub fn Value::make_object(entries : Array[(String, Value)]) -> Value {
  Object(canonical_object_entries(entries))
}

///|
/// Check whether a `Set` contains an element by Rego deep equality.
pub fn set_contains(items : Array[Value], target : Value) -> Bool {
  for item in items {
    if item.deep_eq(target) {
      return true
    }
  }
  false
}

///|
/// Compute union of two Rego sets.
pub fn set_union(a : Array[Value], b : Array[Value]) -> Value {
  let merged : Array[Value] = []
  for x in a {
    merged.push(x)
  }
  for y in b {
    merged.push(y)
  }
  Value::make_set(merged)
}

///|
/// Compute intersection of two Rego sets.
pub fn set_intersection(a : Array[Value], b : Array[Value]) -> Value {
  let out : Array[Value] = []
  for x in a {
    if set_contains(b, x) {
      out.push(x)
    }
  }
  Value::make_set(out)
}

///|
/// Compute set difference `a - b`.
pub fn set_diff(a : Array[Value], b : Array[Value]) -> Value {
  let out : Array[Value] = []
  for x in a {
    if !set_contains(b, x) {
      out.push(x)
    }
  }
  Value::make_set(out)
}

///|
/// Look up a key inside an `Object` value.
pub fn Value::object_get(self : Value, key : String) -> Value? {
  match self {
    Object(entries) => {
      for entry in entries {
        if entry.0 == key {
          return Some(entry.1)
        }
      }
      None
    }
    _ => None
  }
}

///|
/// Return a new `Object` with `key` set to `val` (updating in place if present).
pub fn object_with(
  entries : Array[(String, Value)],
  key : String,
  val : Value,
) -> Array[(String, Value)] {
  let out : Array[(String, Value)] = []
  let mut found = false
  for entry in entries {
    if entry.0 == key {
      out.push((key, val))
      found = true
    } else {
      out.push(entry)
    }
  }
  if !found {
    out.push((key, val))
  }
  out
}

///|
/// Convert a MoonBit `@json.Json` value into a Rego `Value`.
pub fn Value::from_json(j : @json.Json) -> Value {
  match j {
    Null => Null
    True => Bool(true)
    False => Bool(false)
    Number(n, ..) => Number(n)
    String(s) => Str(s)
    Array(items) => {
      let out : Array[Value] = []
      for item in items {
        out.push(Value::from_json(item))
      }
      Array(out)
    }
    Object(map) => {
      let entries : Array[(String, Value)] = []
      for k, v in map {
        entries.push((k, Value::from_json(v)))
      }
      Value::make_object(entries)
    }
  }
}

///|
/// Parse a JSON string directly into a Rego `Value`.
pub fn Value::parse_json(src : String) -> Result[Value, String] {
  try {
    let parsed = @json.parse(src)
    Ok(Value::from_json(parsed))
  } catch {
    err => Err(err.to_string())
  }
}

///|
fn format_number_clean(n : Double) -> String {
  let floored = n.floor()
  if n == floored && n >= -9007199254740991.0 && n <= 9007199254740991.0 {
    n.to_int64().to_string()
  } else {
    n.to_string()
  }
}

///|
fn escape_json_string(s : String) -> String {
  let buf = StringBuilder()
  buf.write_char('"')
  for ch in s {
    match ch {
      '"' => buf.write_string("\\\"")
      '\\' => buf.write_string("\\\\")
      '\n' => buf.write_string("\\n")
      '\r' => buf.write_string("\\r")
      '\t' => buf.write_string("\\t")
      '\b' => buf.write_string("\\b")
      _ => buf.write_char(ch)
    }
  }
  buf.write_char('"')
  buf.to_string()
}

///|
/// Serialize a `Value` into standard JSON text (Sets serialize as JSON arrays; Undefined as `"undefined"`).
pub fn Value::to_json_string(self : Value) -> String {
  match self {
    Undefined => "undefined"
    Null => "null"
    Bool(true) => "true"
    Bool(false) => "false"
    Number(n) => format_number_clean(n)
    Str(s) => escape_json_string(s)
    Array(items) | Set(items) => {
      let buf = StringBuilder()
      buf.write_char('[')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(items[i].to_json_string())
      }
      buf.write_char(']')
      buf.to_string()
    }
    Object(entries) => {
      let buf = StringBuilder()
      buf.write_char('{')
      for i = 0; i < entries.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        let (k, v) = entries[i]
        buf.write_string(escape_json_string(k))
        buf.write_string(": ")
        buf.write_string(v.to_json_string())
      }
      buf.write_char('}')
      buf.to_string()
    }
  }
}

///|
/// Render a `Value` into a compact, deterministic human-readable representation.
pub fn Value::to_repr(self : Value) -> String {
  match self {
    Undefined => "undefined"
    Null => "null"
    Bool(true) => "true"
    Bool(false) => "false"
    Number(n) => format_number_clean(n)
    Str(s) => "\"\{s}\""
    Array(items) => {
      let buf = StringBuilder()
      buf.write_char('[')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(items[i].to_repr())
      }
      buf.write_char(']')
      buf.to_string()
    }
    Set(items) => {
      let buf = StringBuilder()
      buf.write_char('{')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(items[i].to_repr())
      }
      buf.write_char('}')
      buf.to_string()
    }
    Object(entries) => {
      let buf = StringBuilder()
      buf.write_char('{')
      for i = 0; i < entries.length(); i = i + 1 {
        if i > 0 {
          buf.write_string(", ")
        }
        let (k, v) = entries[i]
        buf.write_string("\"\{k}\": ")
        buf.write_string(v.to_repr())
      }
      buf.write_char('}')
      buf.to_string()
    }
  }
}
