///|
/// Token types for OPA Rego v1 source code.
#derive(Eq, Debug)
pub(all) enum TokenKind {
  // Literals & Identifiers
  Ident(String)
  Number(Double, String)
  Str(String)
  RawStr(String)

  // Rego v1 Keywords
  KwPackage
  KwImport
  KwAs
  KwDefault
  KwIf
  KwElse
  KwContains
  KwSome
  KwIn
  KwEvery
  KwNot
  KwWith
  KwTrue
  KwFalse
  KwNull

  // Operators
  Assign // :=
  Unify // =
  Eq // ==
  Neq // !=
  Lt // <
  Lte // <=
  Gt // >
  Gte // >=
  Plus // +
  Minus // -
  Star // *
  Slash // /
  Percent // %
  Amp // &
  Pipe // |

  // Delimiters & Punctuation
  LParen // (
  RParen // )
  LBracket // [
  RBracket // ]
  LBrace // {
  RBrace // }
  Comma // ,
  Semicolon // ;
  Colon // :
  Dot // .

  // End of input
  Eof
}

///|
/// A lexical token carrying its kind and 1-based source `Span`.
#derive(Eq, Debug)
pub(all) struct Token {
  kind : TokenKind
  span : @ast.Span
}

///|
/// Map an identifier lexeme to a Rego v1 keyword token or `Ident`.
pub fn keyword_or_ident(lexeme : String) -> TokenKind {
  match lexeme {
    "package" => KwPackage
    "import" => KwImport
    "as" => KwAs
    "default" => KwDefault
    "if" => KwIf
    "else" => KwElse
    "contains" => KwContains
    "some" => KwSome
    "in" => KwIn
    "every" => KwEvery
    "not" => KwNot
    "with" => KwWith
    "true" => KwTrue
    "false" => KwFalse
    "null" => KwNull
    _ => Ident(lexeme)
  }
}

///|
/// Human-readable description of a token kind for syntax error messages.
pub fn TokenKind::describe(self : TokenKind) -> String {
  match self {
    Ident(s) => "identifier `\{s}`"
    Number(_, raw) => "number `\{raw}`"
    Str(s) => "string \"\{s}\""
    RawStr(s) => "raw string `\{s}`"
    KwPackage => "`package`"
    KwImport => "`import`"
    KwAs => "`as`"
    KwDefault => "`default`"
    KwIf => "`if`"
    KwElse => "`else`"
    KwContains => "`contains`"
    KwSome => "`some`"
    KwIn => "`in`"
    KwEvery => "`every`"
    KwNot => "`not`"
    KwWith => "`with`"
    KwTrue => "`true`"
    KwFalse => "`false`"
    KwNull => "`null`"
    Assign => "`:=`"
    Unify => "`=`"
    Eq => "`==`"
    Neq => "`!=`"
    Lt => "`<`"
    Lte => "`<=`"
    Gt => "`>`"
    Gte => "`>=`"
    Plus => "`+`"
    Minus => "`-`"
    Star => "`*`"
    Slash => "`/`"
    Percent => "`%`"
    Amp => "`&`"
    Pipe => "`|`"
    LParen => "`(`"
    RParen => "`)`"
    LBracket => "`[`"
    RBracket => "`]`"
    LBrace => "`{`"
    RBrace => "`}`"
    Comma => "`,`"
    Semicolon => "`;`"
    Colon => "`:`"
    Dot => "`.`"
    Eof => "end of input"
  }
}
