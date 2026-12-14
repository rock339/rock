package config

import "fmt"

// Arg is a function argument, optionally keyed (`suffix: example.com`).
type Arg struct {
	Key   string
	Value string
	Pos   Position
}

// Condition is one selector in a routing rule.
type Condition struct {
	Name    string
	Negated bool
	Args    []Arg
	Pos     Position
}

// OutboundRef is the right-hand side of a rule.
type OutboundRef struct {
	Name string
	Args []Arg
	Pos  Position
}

// Rule is one routing line.
type Rule struct {
	Conditions []Condition
	Outbound   OutboundRef
	Pos        Position
}

// Mark parses the optional `mark: 0x...` argument of an outbound.
func (o OutboundRef) Mark() (uint32, error) {
	for _, a := range o.Args {
		if a.Key != "mark" {
			return 0, fmt.Errorf("outbound %q: unsupported argument %q", o.Name, a.Key)
		}
		var v uint64
		if _, err := fmt.Sscanf(a.Value, "0x%x", &v); err == nil {
			if v > 0xFFFFFFFF {
				return 0, fmt.Errorf("mark %q out of range", a.Value)
			}
			return uint32(v), nil
		}
		if _, err := fmt.Sscanf(a.Value, "%d", &v); err != nil || v > 0xFFFFFFFF {
			return 0, fmt.Errorf("invalid mark %q", a.Value)
		}
		return uint32(v), nil
	}
	return 0, nil
}

func parseRuleLine(file string, toks []token) (*Rule, error) {
	arrow := -1
	for i, t := range toks {
		if t.kind == tokArrow {
			arrow = i
			break
		}
	}
	if arrow < 0 {
		return nil, &SyntaxError{File: file, Pos: toks[0].pos, Msg: "missing '->'"}
	}
	if arrow == 0 {
		return nil, &SyntaxError{File: file, Pos: toks[0].pos, Msg: "missing condition before '->'"}
	}
	if arrow == len(toks)-1 {
		return nil, &SyntaxError{File: file, Pos: toks[arrow].pos, Msg: "missing outbound after '->'"}
	}
	r := &Rule{Pos: toks[0].pos}
	i := 0
	for i < arrow {
		cond, next, err := parseCondition(file, toks, i)
		if err != nil {
			return nil, err
		}
		r.Conditions = append(r.Conditions, cond)
		i = next
		if i < arrow {
			if toks[i].kind != tokAnd {
				return nil, &SyntaxError{File: file, Pos: toks[i].pos, Msg: fmt.Sprintf("expected '&&', got %q", toks[i].text)}
			}
			i++
			if i >= arrow {
				return nil, &SyntaxError{File: file, Pos: toks[i-1].pos, Msg: "trailing '&&'"}
			}
		}
	}
	out, err := parseOutbound(file, toks[arrow+1:])
	if err != nil {
		return nil, err
	}
	r.Outbound = out
	return r, nil
}

func parseCondition(file string, toks []token, i int) (Condition, int, error) {
	c := Condition{Pos: toks[i].pos}
	if toks[i].kind == tokBang {
		c.Negated = true
		i++
		if i >= len(toks) {
			return c, i, &SyntaxError{File: file, Pos: toks[i-1].pos, Msg: "expected selector after '!'"}
		}
	}
	if toks[i].kind != tokIdent {
		return c, i, &SyntaxError{File: file, Pos: toks[i].pos, Msg: fmt.Sprintf("expected selector name, got %s", toks[i].kind)}
	}
	c.Name = toks[i].text
	i++
	if i >= len(toks) || toks[i].kind != tokLParen {
		return c, i, &SyntaxError{File: file, Pos: toks[i-1].pos, Msg: fmt.Sprintf("selector %q requires '('", c.Name)}
	}
	i++
	args, next, err := parseArgs(file, toks, i, tokRParen)
	if err != nil {
		return c, next, err
	}
	c.Args = args
	return c, next, nil
}

func parseOutbound(file string, toks []token) (OutboundRef, error) {
	if len(toks) == 0 {
		return OutboundRef{}, &SyntaxError{File: file, Msg: "expected outbound name"}
	}
	if toks[0].kind != tokIdent {
		return OutboundRef{}, &SyntaxError{File: file, Pos: toks[0].pos, Msg: "expected outbound name"}
	}
	o := OutboundRef{Name: toks[0].text, Pos: toks[0].pos}
	i := 1
	if i < len(toks) && toks[i].kind == tokLParen {
		args, next, err := parseArgs(file, toks, i+1, tokRParen)
		if err != nil {
			return o, err
		}
		o.Args = args
		i = next
	}
	if i != len(toks) {
		return o, &SyntaxError{File: file, Pos: toks[i].pos, Msg: fmt.Sprintf("unexpected %q after outbound", toks[i].text)}
	}
	return o, nil
}

// parseArgs parses `a, b, key: c` until the closing token. It returns the
// index just past the closer.
func parseArgs(file string, toks []token, i int, closer tokenKind) ([]Arg, int, error) {
	var args []Arg
	for {
		if i >= len(toks) {
			return nil, i, &SyntaxError{File: file, Pos: toks[len(toks)-1].pos, Msg: "unterminated argument list"}
		}
		if toks[i].kind == closer {
			return args, i + 1, nil
		}
		if toks[i].kind == tokComma {
			i++
			continue
		}
		t := toks[i]
		if t.kind != tokIdent && t.kind != tokString {
			return nil, i, &SyntaxError{File: file, Pos: t.pos, Msg: fmt.Sprintf("expected argument, got %s", t.kind)}
		}
		a := Arg{Value: t.text, Pos: t.pos}
		i++
		if i < len(toks) && toks[i].kind == tokColon {
			if t.kind != tokIdent {
				return nil, i, &SyntaxError{File: file, Pos: toks[i].pos, Msg: "argument keys must be identifiers"}
			}
			a.Key = t.text
			i++
			if i >= len(toks) || (toks[i].kind != tokIdent && toks[i].kind != tokString) {
				return nil, i, &SyntaxError{File: file, Pos: toks[i-1].pos, Msg: fmt.Sprintf("argument %q has no value", a.Key)}
			}
			a.Value = toks[i].text
			i++
		}
		args = append(args, a)
	}
}
