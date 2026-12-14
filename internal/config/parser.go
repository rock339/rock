package config

import (
	"fmt"
	"strconv"
	"strings"
)

type parser struct {
	file string
	toks []token
	pos  int
}

func (p *parser) peek() token { return p.toks[p.pos] }
func (p *parser) next() token { t := p.toks[p.pos]; p.pos++; return t }
func (p *parser) atEnd() bool { return p.peek().kind == tokEOF }
func (p *parser) skipNL() {
	for p.peek().kind == tokNewline {
		p.pos++
	}
}
func (p *parser) errAt(t token, msg string) error {
	return &SyntaxError{File: p.file, Pos: t.pos, Msg: msg}
}

func (p *parser) want(k tokenKind) (token, error) {
	t := p.next()
	if t.kind != k {
		return t, p.errAt(t, fmt.Sprintf("expected %s, got %s %q", k, t.kind, t.text))
	}
	return t, nil
}

// Parse parses a single configuration file. Includes are expanded later by
// Load, so this function never touches the filesystem.
func Parse(file string, src []byte) (*File, error) {
	toks, err := lex(file, src)
	if err != nil {
		return nil, err
	}
	p := &parser{file: file, toks: toks}
	f := &File{Path: file, Version: 1}
	for {
		p.skipNL()
		if p.atEnd() {
			break
		}
		t := p.peek()
		if t.kind != tokIdent {
			return nil, p.errAt(t, fmt.Sprintf("expected a block or key, got %s", t.kind))
		}
		switch t.text {
		case "version":
			p.next()
			if _, err := p.want(tokColon); err != nil {
				return nil, err
			}
			v := p.next()
			if v.kind != tokIdent {
				return nil, p.errAt(v, "version must be a number")
			}
			n, err := strconv.Atoi(v.text)
			if err != nil {
				return nil, p.errAt(v, "version must be a number")
			}
			f.Version = n
		case "include":
			p.next()
			if _, err := p.want(tokLBrace); err != nil {
				return nil, err
			}
			for {
				p.skipNL()
				if p.peek().kind == tokRBrace {
					p.next()
					break
				}
				v := p.next()
				if v.kind != tokString && v.kind != tokIdent {
					return nil, p.errAt(v, "include expects a quoted path or glob")
				}
				f.Includes = append(f.Includes, Value{Text: v.text, Pos: v.pos, Kind: v.kind})
				if p.peek().kind == tokComma {
					p.next()
				}
			}
		default:
			blk, err := p.parseBlock()
			if err != nil {
				return nil, err
			}
			f.Blocks = append(f.Blocks, blk)
		}
	}
	return f, nil
}

func (p *parser) parseBlock() (*Block, error) {
	name := p.next()
	if _, err := p.want(tokLBrace); err != nil {
		return nil, err
	}
	blk := &Block{Name: name.text, Pos: name.pos}
	for {
		p.skipNL()
		t := p.peek()
		if t.kind == tokRBrace {
			p.next()
			return blk, nil
		}
		if t.kind == tokEOF {
			return nil, p.errAt(t, fmt.Sprintf("unterminated block %q", name.text))
		}
		if t.kind == tokBang {
			line, err := p.collectLine()
			if err != nil {
				return nil, err
			}
			if !hasArrow(line) {
				return nil, p.errAt(t, "expected a routing rule after '!'")
			}
			rule, err := parseRuleLine(p.file, line)
			if err != nil {
				return nil, err
			}
			blk.Entries = append(blk.Entries, Entry{Key: "rule", Rule: rule, Pos: rule.Pos})
			continue
		}
		if t.kind != tokIdent {
			return nil, p.errAt(t, fmt.Sprintf("expected a key inside %q, got %s", name.text, t.kind))
		}
		// Nested block?
		if p.toks[p.pos+1].kind == tokLBrace {
			sub, err := p.parseBlock()
			if err != nil {
				return nil, err
			}
			blk.Entries = append(blk.Entries, Entry{Key: sub.Name, Block: sub, Pos: sub.Pos})
			continue
		}
		line, err := p.collectLine()
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			continue
		}
		if hasArrow(line) {
			rule, err := parseRuleLine(p.file, line)
			if err != nil {
				return nil, err
			}
			blk.Entries = append(blk.Entries, Entry{Key: "rule", Rule: rule, Pos: rule.Pos})
			continue
		}
		e, err := parseKV(p.file, line)
		if err != nil {
			return nil, err
		}
		blk.Entries = append(blk.Entries, e)
	}
}

// collectLine consumes tokens up to (not including) a newline or closing
// brace, so statements do not need trailing separators.
func (p *parser) collectLine() ([]token, error) {
	var out []token
	depth := 0
	for {
		t := p.peek()
		if t.kind == tokEOF {
			return out, nil
		}
		if t.kind == tokNewline && depth == 0 {
			p.next()
			return out, nil
		}
		if t.kind == tokRBrace && depth == 0 {
			return out, nil
		}
		if t.kind == tokLParen || t.kind == tokLBracket || t.kind == tokLBrace {
			depth++
		}
		if t.kind == tokRParen || t.kind == tokRBracket || t.kind == tokRBrace {
			depth--
		}
		out = append(out, t)
		p.next()
	}
}

func hasArrow(toks []token) bool {
	for _, t := range toks {
		if t.kind == tokArrow {
			return true
		}
	}
	return false
}

func parseKV(file string, toks []token) (Entry, error) {
	if len(toks) < 3 {
		return Entry{}, &SyntaxError{File: file, Pos: toks[0].pos, Msg: fmt.Sprintf("expected \"key: value\", got %q", joinTokens(toks))}
	}
	if toks[0].kind != tokIdent || toks[1].kind != tokColon {
		return Entry{}, &SyntaxError{File: file, Pos: toks[0].pos, Msg: fmt.Sprintf("expected \"key: value\", got %q", joinTokens(toks))}
	}
	e := Entry{Key: toks[0].text, Pos: toks[0].pos}
	i := 2
	// Optional list.
	if i < len(toks) && toks[i].kind == tokLBracket {
		i++
		for i < len(toks) && toks[i].kind != tokRBracket {
			if toks[i].kind == tokComma {
				i++
				continue
			}
			if toks[i].kind != tokIdent && toks[i].kind != tokString {
				return Entry{}, &SyntaxError{File: file, Pos: toks[i].pos, Msg: "list values must be strings or identifiers"}
			}
			e.Values = append(e.Values, Value{Text: toks[i].text, Pos: toks[i].pos, Kind: toks[i].kind})
			i++
		}
		if i >= len(toks) || toks[i].kind != tokRBracket {
			return Entry{}, &SyntaxError{File: file, Pos: toks[0].pos, Msg: "unterminated list"}
		}
		return e, nil
	}
	for i < len(toks) {
		t := toks[i]
		if t.kind == tokComma {
			i++
			continue
		}
		if t.kind != tokIdent && t.kind != tokString {
			return Entry{}, &SyntaxError{File: file, Pos: t.pos, Msg: fmt.Sprintf("unexpected %s in value", t.kind)}
		}
		e.Values = append(e.Values, Value{Text: t.text, Pos: t.pos, Kind: t.kind})
		i++
	}
	if len(e.Values) == 0 {
		return Entry{}, &SyntaxError{File: file, Pos: e.Pos, Msg: "missing value"}
	}
	return e, nil
}

func joinTokens(toks []token) string {
	var b strings.Builder
	for i, t := range toks {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(t.text)
	}
	return b.String()
}
