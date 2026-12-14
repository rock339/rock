package config

// Value is a scalar or list value in the config file.
type Value struct {
	Text string
	Pos  Position
	Kind tokenKind
}

// Entry is one statement inside a block.
type Entry struct {
	Key    string
	Values []Value
	Block  *Block
	Rule   *Rule
	Pos    Position
}

// Block is a named section, e.g. global { ... }.
type Block struct {
	Name    string
	Entries []Entry
	Pos     Position
}

// File is a parsed configuration file.
type File struct {
	Path     string
	Version  int
	Includes []Value
	Blocks   []*Block
	// Routing holds rule lines found in a top-level routing block; it is
	// filled by the schema decoder, not the parser.
}

func (b *Block) entry(key string) (Entry, bool) {
	for _, e := range b.Entries {
		if e.Key == key && e.Rule == nil && e.Block == nil {
			return e, true
		}
	}
	return Entry{}, false
}

func (b *Block) block(name string) (*Block, bool) {
	for _, e := range b.Entries {
		if e.Block != nil && e.Key == name {
			return e.Block, true
		}
	}
	return nil, false
}

func (b *Block) subBlocks() []*Block {
	var out []*Block
	for _, e := range b.Entries {
		if e.Block != nil {
			out = append(out, e.Block)
		}
	}
	return out
}

func (b *Block) keys() []string {
	out := make([]string, 0, len(b.Entries))
	for _, e := range b.Entries {
		out = append(out, e.Key)
	}
	return out
}
