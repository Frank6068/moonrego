///|
/// Result of lexical analysis: always includes collected tokens plus any diagnostics.
#derive(Eq, Debug)
pub(all) struct LexResult {
  tokens : Array[Token]
  diagnostics : Array[@ast.Diagnostic]
}

///|
/// Internal mutable scanner state over Unicode scalar characters.
priv struct Scanner {
  chars : Array[Char]
  mut pos : Int32
  mut line : Int32
  mut col : Int32
  diagnostics : Array[@ast.Diagnostic]
}

///|
fn Scanner::new(source : String) -> Scanner {
  let chars : Array[Char] = []
  for ch in source {
    chars.push(ch)
  }
  { chars, pos: 0, line: 1, col: 1, diagnostics: [], }
}

///|
fn Scanner::is_eof(self : Scanner) -> Bool {
  self.pos >= self.chars.length()
}

///|
fn Scanner::peek(self : Scanner) -> Char? {
  if self.pos < self.chars.length() {
    Some(self.chars[self.pos])
  } else {
    None
  }
}

///|
fn Scanner::peek_next(self : Scanner) -> Char? {
  if self.pos + 1 < self.chars.length() {
    Some(self.chars[self.pos + 1])
  } else {
    None
  }
}

///|
fn Scanner::advance(self : Scanner) -> Char? {
  if self.pos >= self.chars.length() {
    return None
  }
  let ch = self.chars[self.pos]
  self.pos = self.pos + 1
  if ch == '\n' {
    self.line = self.line + 1
    self.col = 1
  } else {
    self.col = self.col + 1
  }
  Some(ch)
}

///|
fn Scanner::add_error(
  self : Scanner,
  message : String,
  start_line : Int32,
  start_col : Int32,
  end_line : Int32,
  end_col : Int32,
) -> Unit {
  self.diagnostics.push({
    phase: "lexer",
    message,
    span: { start_line, start_col, end_line, end_col, },
  })
}

///|
fn is_ident_start(ch : Char) -> Bool {
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

///|
fn is_ident_continue(ch : Char) -> Bool {
  is_ident_start(ch) || (ch >= '0' && ch <= '9')
}

///|
fn is_digit(ch : Char) -> Bool {
  ch >= '0' && ch <= '9'
}

///|
fn hex_value(ch : Char) -> Int32? {
  if ch >= '0' && ch <= '9' {
    Some(ch.to_int() - '0'.to_int())
  } else if ch >= 'a' && ch <= 'f' {
    Some(ch.to_int() - 'a'.to_int() + 10)
  } else if ch >= 'A' && ch <= 'F' {
    Some(ch.to_int() - 'A'.to_int() + 10)
  } else {
    None
  }
}

///|
fn Scanner::skip_whitespace_and_comments(self : Scanner) -> Unit {
  while !self.is_eof() {
    match self.peek() {
      Some(' ') | Some('\t') | Some('\r') | Some('\n') => {
        let _ = self.advance()
      }
      Some('#') =>
        while !self.is_eof() {
          match self.peek() {
            Some('\n') => break
            _ => {
              let _ = self.advance()
            }
          }
        }
      _ => break
    }
  }
}

///|
fn Scanner::scan_ident(self : Scanner) -> Token {
  let sl = self.line
  let sc = self.col
  let buf = StringBuilder()
  let mut el = sl
  let mut ec = sc
  while !self.is_eof() {
    match self.peek() {
      Some(ch) if is_ident_continue(ch) => {
        el = self.line
        ec = self.col
        let _ = self.advance()
        buf.write_char(ch)
      }
      _ => break
    }
  }
  let lexeme = buf.to_string()
  {
    kind: keyword_or_ident(lexeme),
    span: { start_line: sl, start_col: sc, end_line: el, end_col: ec, },
  }
}

///|
fn Scanner::scan_number(self : Scanner) -> Token {
  let sl = self.line
  let sc = self.col
  let buf = StringBuilder()
  let mut el = sl
  let mut ec = sc
  let mut malformed = false

  // Integer part (check invalid leading zero like 01)
  match self.peek() {
    Some('0') => {
      el = self.line
      ec = self.col
      let _ = self.advance()
      buf.write_char('0')
      match self.peek() {
        Some(d) if is_digit(d) => {
          malformed = true
          while !self.is_eof() {
            match self.peek() {
              Some(ch) if is_digit(ch) => {
                el = self.line
                ec = self.col
                let _ = self.advance()
                buf.write_char(ch)
              }
              _ => break
            }
          }
        }
        _ => ()
      }
    }
    _ =>
      while !self.is_eof() {
        match self.peek() {
          Some(ch) if is_digit(ch) => {
            el = self.line
            ec = self.col
            let _ = self.advance()
            buf.write_char(ch)
          }
          _ => break
        }
      }
  }

  // Fractional part
  match self.peek() {
    Some('.') =>
      match self.peek_next() {
        Some(d) if is_digit(d) => {
          el = self.line
          ec = self.col
          let _ = self.advance()
          buf.write_char('.')
          while !self.is_eof() {
            match self.peek() {
              Some(ch) if is_digit(ch) => {
                el = self.line
                ec = self.col
                let _ = self.advance()
                buf.write_char(ch)
              }
              _ => break
            }
          }
        }
        _ => ()
      }
    _ => ()
  }

  // Exponent part
  match self.peek() {
    Some('e') | Some('E') => {
      el = self.line
      ec = self.col
      let exp_ch = self.advance().unwrap()
      buf.write_char(exp_ch)
      match self.peek() {
        Some('+') | Some('-') => {
          el = self.line
          ec = self.col
          buf.write_char(self.advance().unwrap())
        }
        _ => ()
      }
      let mut exp_digits = 0
      while !self.is_eof() {
        match self.peek() {
          Some(ch) if is_digit(ch) => {
            el = self.line
            ec = self.col
            let _ = self.advance()
            buf.write_char(ch)
            exp_digits = exp_digits + 1
          }
          _ => break
        }
      }
      if exp_digits == 0 {
        malformed = true
      }
    }
    _ => ()
  }

  let raw = buf.to_string()
  if malformed {
    self.add_error("invalid number literal `\{raw}`", sl, sc, el, ec)
    return {
      kind: Number(0.0, raw),
      span: { start_line: sl, start_col: sc, end_line: el, end_col: ec, },
    }
  }
  let val = @string.parse_double(raw) catch {
    _ => {
      self.add_error("failed to parse number literal `\{raw}`", sl, sc, el, ec)
      0.0
    }
  }
  {
    kind: Number(val, raw),
    span: { start_line: sl, start_col: sc, end_line: el, end_col: ec, },
  }
}

///|
fn Scanner::scan_string(self : Scanner) -> Token {
  let sl = self.line
  let sc = self.col
  let _ = self.advance() // opening '"'
  let buf = StringBuilder()
  let mut el = sl
  let mut ec = sc
  let mut closed = false

  while !self.is_eof() {
    match self.peek() {
      Some('"') => {
        el = self.line
        ec = self.col
        let _ = self.advance()
        closed = true
        break
      }
      Some('\n') => break
      Some('\\') => {
        let esc_line = self.line
        let esc_col = self.col
        let _ = self.advance()
        match self.peek() {
          Some('"') => {
            let _ = self.advance()
            buf.write_char('"')
          }
          Some('\\') => {
            let _ = self.advance()
            buf.write_char('\\')
          }
          Some('/') => {
            let _ = self.advance()
            buf.write_char('/')
          }
          Some('b') => {
            let _ = self.advance()
            buf.write_char('\b')
          }
          Some('f') => {
            let _ = self.advance()
            buf.write_char('\u{000C}')
          }
          Some('n') => {
            let _ = self.advance()
            buf.write_char('\n')
          }
          Some('r') => {
            let _ = self.advance()
            buf.write_char('\r')
          }
          Some('t') => {
            let _ = self.advance()
            buf.write_char('\t')
          }
          Some('u') => {
            let _ = self.advance()
            let mut code = 0
            let mut ok = true
            for i = 0; i < 4; i = i + 1 {
              match self.peek() {
                Some(h) =>
                  match hex_value(h) {
                    Some(v) => {
                      let _ = self.advance()
                      code = code * 16 + v
                    }
                    None => {
                      ok = false
                      break
                    }
                  }
                None => {
                  ok = false
                  break
                }
              }
            }
            if ok {
              match code.to_char() {
                Some(decoded) => buf.write_char(decoded)
                None =>
                  self.add_error(
                    "invalid unicode escape sequence",
                    esc_line,
                    esc_col,
                    self.line,
                    self.col,
                  )
              }
            } else {
              self.add_error(
                "incomplete or invalid \\uXXXX unicode escape",
                esc_line,
                esc_col,
                self.line,
                self.col,
              )
            }
          }
          Some(other) => {
            let _ = self.advance()
            self.add_error(
              "invalid escape sequence `\\\{other}`",
              esc_line,
              esc_col,
              self.line,
              self.col,
            )
            buf.write_char(other)
          }
          None => break
        }
      }
      Some(ch) => {
        el = self.line
        ec = self.col
        let _ = self.advance()
        buf.write_char(ch)
      }
      None => break
    }
  }

  if !closed {
    self.add_error("unterminated string literal", sl, sc, self.line, self.col)
  }
  {
    kind: Str(buf.to_string()),
    span: { start_line: sl, start_col: sc, end_line: el, end_col: ec, },
  }
}

///|
fn Scanner::scan_raw_string(self : Scanner) -> Token {
  let sl = self.line
  let sc = self.col
  let _ = self.advance() // opening '`'
  let buf = StringBuilder()
  let mut el = sl
  let mut ec = sc
  let mut closed = false

  while !self.is_eof() {
    match self.peek() {
      Some('`') => {
        el = self.line
        ec = self.col
        let _ = self.advance()
        closed = true
        break
      }
      Some(ch) => {
        el = self.line
        ec = self.col
        let _ = self.advance()
        buf.write_char(ch)
      }
      None => break
    }
  }

  if !closed {
    self.add_error(
      "unterminated raw string literal",
      sl,
      sc,
      self.line,
      self.col,
    )
  }
  {
    kind: RawStr(buf.to_string()),
    span: { start_line: sl, start_col: sc, end_line: el, end_col: ec, },
  }
}

///|
/// Tokenize a Rego v1 source string into a `LexResult` containing tokens (ending with `Eof`)
/// and any lexical diagnostics with 1-based line/column spans.
pub fn tokenize(source : String) -> LexResult {
  let s = Scanner::new(source)
  let tokens : Array[Token] = []

  while true {
    s.skip_whitespace_and_comments()
    if s.is_eof() {
      tokens.push({
        kind: Eof,
        span: {
          start_line: s.line,
          start_col: s.col,
          end_line: s.line,
          end_col: s.col,
        },
      })
      break
    }

    let sl = s.line
    let sc = s.col
    match s.peek() {
      Some(ch) if is_ident_start(ch) => tokens.push(s.scan_ident())
      Some(ch) if is_digit(ch) => tokens.push(s.scan_number())
      Some('"') => tokens.push(s.scan_string())
      Some('`') => tokens.push(s.scan_raw_string())
      Some(':') => {
        let _ = s.advance()
        match s.peek() {
          Some('=') => {
            let ec = s.col
            let _ = s.advance()
            tokens.push({
              kind: Assign,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: ec,
              },
            })
          }
          _ =>
            tokens.push({
              kind: Colon,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: sc,
              },
            })
        }
      }
      Some('=') => {
        let _ = s.advance()
        match s.peek() {
          Some('=') => {
            let ec = s.col
            let _ = s.advance()
            tokens.push({
              kind: Eq,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: ec,
              },
            })
          }
          _ =>
            tokens.push({
              kind: Unify,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: sc,
              },
            })
        }
      }
      Some('!') => {
        let _ = s.advance()
        match s.peek() {
          Some('=') => {
            let ec = s.col
            let _ = s.advance()
            tokens.push({
              kind: Neq,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: ec,
              },
            })
          }
          _ =>
            s.add_error(
              "unexpected character `!` (use `not` for logical negation or `!=` for inequality)",
              sl, sc, sl, sc,
            )
        }
      }
      Some('<') => {
        let _ = s.advance()
        match s.peek() {
          Some('=') => {
            let ec = s.col
            let _ = s.advance()
            tokens.push({
              kind: Lte,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: ec,
              },
            })
          }
          _ =>
            tokens.push({
              kind: Lt,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: sc,
              },
            })
        }
      }
      Some('>') => {
        let _ = s.advance()
        match s.peek() {
          Some('=') => {
            let ec = s.col
            let _ = s.advance()
            tokens.push({
              kind: Gte,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: ec,
              },
            })
          }
          _ =>
            tokens.push({
              kind: Gt,
              span: {
                start_line: sl,
                start_col: sc,
                end_line: sl,
                end_col: sc,
              },
            })
        }
      }
      Some('+') => {
        let _ = s.advance()
        tokens.push({
          kind: Plus,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('-') => {
        let _ = s.advance()
        tokens.push({
          kind: Minus,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('*') => {
        let _ = s.advance()
        tokens.push({
          kind: Star,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('/') => {
        let _ = s.advance()
        tokens.push({
          kind: Slash,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('%') => {
        let _ = s.advance()
        tokens.push({
          kind: Percent,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('&') => {
        let _ = s.advance()
        tokens.push({
          kind: Amp,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('|') => {
        let _ = s.advance()
        tokens.push({
          kind: Pipe,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('(') => {
        let _ = s.advance()
        tokens.push({
          kind: LParen,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some(')') => {
        let _ = s.advance()
        tokens.push({
          kind: RParen,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('[') => {
        let _ = s.advance()
        tokens.push({
          kind: LBracket,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some(']') => {
        let _ = s.advance()
        tokens.push({
          kind: RBracket,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('{') => {
        let _ = s.advance()
        tokens.push({
          kind: LBrace,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('}') => {
        let _ = s.advance()
        tokens.push({
          kind: RBrace,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some(',') => {
        let _ = s.advance()
        tokens.push({
          kind: Comma,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some(';') => {
        let _ = s.advance()
        tokens.push({
          kind: Semicolon,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some('.') => {
        let _ = s.advance()
        tokens.push({
          kind: Dot,
          span: { start_line: sl, start_col: sc, end_line: sl, end_col: sc, },
        })
      }
      Some(other) => {
        let _ = s.advance()
        s.add_error("unexpected character `\{other}`", sl, sc, sl, sc)
      }
      None => break
    }
  }

  { tokens, diagnostics: s.diagnostics, }
}
