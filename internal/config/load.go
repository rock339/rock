package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxConfigBytes = 1 << 20

// Load reads path, expands include blocks relative to the entry directory,
// rejects cycles and path escapes, then decodes the merged blocks.
func Load(path string) (*Config, []*File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	root := filepath.Dir(abs)
	stack := map[string]bool{}
	files, err := loadRecursive(abs, root, stack)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := Decode(files)
	if err != nil {
		return nil, nil, err
	}
	return cfg, files, nil
}

func loadRecursive(path, root string, stack map[string]bool) ([]*File, error) {
	if stack[path] {
		return nil, fmt.Errorf("%s: circular include", path)
	}
	stack[path] = true
	defer delete(stack, path)

	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if info.Size() > maxConfigBytes {
		return nil, fmt.Errorf("%s: file exceeds %d bytes", path, maxConfigBytes)
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	f, err := Parse(path, src)
	if err != nil {
		return nil, err
	}

	var out []*File
	dir := filepath.Dir(path)
	for _, inc := range f.Includes {
		pattern := inc.Text
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(dir, pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid include pattern %q: %w", inc.Pos, inc.Text, err)
		}
		for _, m := range matches {
			abs, err := filepath.Abs(m)
			if err != nil {
				return nil, err
			}
			if err := confined(root, abs); err != nil {
				return nil, fmt.Errorf("%s: include %q escapes the entry directory: %w", inc.Pos, m, err)
			}
			if st, err := os.Stat(abs); err != nil || st.IsDir() {
				continue
			}
			sub, err := loadRecursive(abs, root, stack)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
		}
	}
	out = append(out, f)
	return out, nil
}

func confined(root, path string) error {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s is outside %s", path, root)
	}
	return nil
}
