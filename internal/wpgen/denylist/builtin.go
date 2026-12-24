package denylist

import (
	"bytes"
	_ "embed"
	"sync"
)

// BuiltinSource is the name of the source of the built-in deny list.
const BuiltinSource = "built-in"

//go:embed builtin.yaml
var builtinYAML []byte

//nolint:gochecknoglobals // parsed once, the content is constant.
var parseBuiltin = sync.OnceValues(func() (*Document, error) {
	return Parse(bytes.NewReader(builtinYAML))
})

// Builtin returns the built-in deny list. The tests check that it is valid.
func Builtin() Source {
	d, err := parseBuiltin()
	if err != nil {
		panic("invalid built-in deny list: " + err.Error())
	}
	return Source{Name: BuiltinSource, Document: d}
}
