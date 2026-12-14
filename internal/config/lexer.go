package config

import (
	"fmt"
	"strings"
)

// Position is a 1-based source position.
type Position struct {
	File string
	Line int
	Col  int
}

func (p Position) String() string {
	if p.File != "" {
		return fmt.Sprintf("%s:%d:%d", p.File, p.Line, p.Col)
	}
	return fmt.Sprintf("%d:%d", p.Line, p.Col)
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokLBrace
	tokRBrace
	tokColon
	tokComma
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokBang
	tokAnd
	tokArrow
	tokNewline
)

func (k tokenKind) String() string {
	switch k {
	case tokEOF:
		return "end of file"
	case tokIdent:
		return "identifier"
	case tokString:
		return "string"
	case tokLBrace:
		return "'{'"
	case tokRBrace:
		return "'}'"
	case tokColon:
		return "':'"
	case tokComma:
		return "','"
	case tokLParen:
		return "'('"
	case tokRParen:
		return "')'"
	case tokLBracket:
		return "'['"
	case tokRBracket:
		return "']'"
	case tokBang:
		return "'!'"
	case tokAnd:
		return "'&&'"
	case tokArrow:
		return "'->'"
	case tokNewline:
		return "newline"
	}
	return "unknown"
}

type token struct {
	kind tokenKind
	text string
	pos  Position
}

// SyntaxError carries the file and position of a parse failure.
type SyntaxError struct {
	File string
	Pos  Position
	Msg  string
}

func (e *SyntaxError) Error() string {
	if e.File != "" {
		return fmt.Sprintf("%s:%d:%d: %s", e.File, e.Pos.Line, e.Pos.Col, e.Msg)
	}
	return fmt.Sprintf("%d:%d: %s", e.Pos.Line, e.Pos.Col, e.Msg)
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' }

func isWordByte(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '{', '}', '(', ')', '[', ']', ',', '!', '\'', '"', '#':
		return false
	}
	return true
}

func lex(file string, src []byte) ([]token, error) {
	var out []token
	line, col := 1, 1
	i := 0
	advance := func(n int) {
		for k := 0; k < n; k++ {
			if src[i+k] == '\n' {
				line++
				col = 1
			} else {
				col++
			}
		}
		i += n
	}
	for i < len(src) {
		c := src[i]
		if isSpace(c) {
			advance(1)
			continue
		}
		if c == '\n' {
			out = append(out, token{kind: tokNewline, text: "\n", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		}
		if c == '#' {
			for i < len(src) && src[i] != '\n' {
				advance(1)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote := c
			start := Position{File: file, Line: line, Col: col}
			j := i + 1
			var b strings.Builder
			for j < len(src) && src[j] != quote {
				if src[j] == '\\' && j+1 < len(src) {
					j++
					switch src[j] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(src[j])
					}
					j++
					continue
				}
				if src[j] == '\n' {
					return nil, &SyntaxError{File: file, Pos: start, Msg: "unterminated string"}
				}
				b.WriteByte(src[j])
				j++
			}
			if j >= len(src) {
				return nil, &SyntaxError{File: file, Pos: start, Msg: "unterminated string"}
			}
			out = append(out, token{kind: tokString, text: b.String(), pos: start})
			advance(j - i + 1)
			continue
		}
		if c == '&' && i+1 < len(src) && src[i+1] == '&' {
			out = append(out, token{kind: tokAnd, text: "&&", pos: Position{File: file, Line: line, Col: col}})
			advance(2)
			continue
		}
		if c == '-' && i+1 < len(src) && src[i+1] == '>' {
			out = append(out, token{kind: tokArrow, text: "->", pos: Position{File: file, Line: line, Col: col}})
			advance(2)
			continue
		}
		switch c {
		case '{':
			out = append(out, token{kind: tokLBrace, text: "{", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case '}':
			out = append(out, token{kind: tokRBrace, text: "}", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case '(':
			out = append(out, token{kind: tokLParen, text: "(", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case ')':
			out = append(out, token{kind: tokRParen, text: ")", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case '[':
			out = append(out, token{kind: tokLBracket, text: "[", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case ']':
			out = append(out, token{kind: tokRBracket, text: "]", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case ',':
			out = append(out, token{kind: tokComma, text: ",", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case '!':
			out = append(out, token{kind: tokBang, text: "!", pos: Position{File: file, Line: line, Col: col}})
			advance(1)
			continue
		case ':':
			// A colon is a key/value separator only when followed by
			// whitespace, a quote, an opening brace, or EOL. Otherwise it is
			// part of a bare word such as geoip:private or 127.0.0.1:53.
			next := byte(0)
			if i+1 < len(src) {
				next = src[i+1]
			}
			if next == 0 || next == ' ' || next == '\t' || next == '\n' || next == '\'' || next == '"' || next == '{' || next == '[' || next == '}' {
				out = append(out, token{kind: tokColon, text: ":", pos: Position{File: file, Line: line, Col: col}})
				advance(1)
				continue
			}
		}
		// Bare word: everything up to whitespace/delimiter, but keep ':' and
		// '-' inside the word.
		start := Position{File: file, Line: line, Col: col}
		j := i
		for j < len(src) {
			ch := src[j]
			if isSpace(ch) || ch == '\n' || ch == '{' || ch == '}' || ch == '(' || ch == ')' ||
				ch == '[' || ch == ']' || ch == ',' || ch == '!' || ch == '\'' || ch == '"' || ch == '#' {
				break
			}
			if ch == '-' && j+1 < len(src) && src[j+1] == '>' {
				break
			}
			if ch == '&' && j+1 < len(src) && src[j+1] == '&' {
				break
			}
			if ch == ':' {
				// Stop at a key/value separator, keep geoip:private and
				// 127.0.0.1:53 inside the word.
				next := byte(0)
				if j+1 < len(src) {
					next = src[j+1]
				}
				if next == 0 || next == ' ' || next == '\t' || next == '\n' || next == '\'' || next == '"' || next == '{' || next == '[' || next == '}' {
					break
				}
			}
			j++
		}
		if j == i {
			return nil, &SyntaxError{File: file, Pos: Position{File: file, Line: line, Col: col}, Msg: fmt.Sprintf("unexpected character %q", string(c))}
		}
		out = append(out, token{kind: tokIdent, text: string(src[i:j]), pos: start})
		advance(j - i)
	}
	out = append(out, token{kind: tokEOF, pos: Position{File: file, Line: line, Col: col}})
	return out, nil
}
