package denylist_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

func parse(t *testing.T, doc string) *denylist.Document {
	t.Helper()

	d, err := denylist.Parse(strings.NewReader(doc))
	require.NoError(t, err)
	return d
}

// build returns the deny list of one source with the selection.
func build(t *testing.T, doc string, sel denylist.Selection) *denylist.DenyList {
	t.Helper()

	d, err := denylist.Build([]denylist.Source{{Name: "test", Document: parse(t, doc)}}, sel)
	require.NoError(t, err)
	return d
}

const header = "apiVersion: wpgen.kubewarden.io/v1alpha1\nkind: DenyList\n"

func TestParseAndMatch(t *testing.T) {
	t.Parallel()

	d := build(t, header+`paths:
  - /usr/bin/curl
  - /usr/bin/*sh
  - /sbin/[a-c]*
groups:
  - name: tools
    commands: [nc, "w?et"]
    paths: [/opt/tool]
`, denylist.Selection{})
	assert.Equal(t, 3+2*len(denylist.CommandDirs)+1, d.Len())

	tests := []struct {
		path  string
		entry denylist.Entry
		ok    bool
	}{
		{path: "/usr/bin/curl", entry: denylist.Entry{Pattern: "/usr/bin/curl"}, ok: true},
		{path: "/usr/bin/bash", entry: denylist.Entry{Pattern: "/usr/bin/*sh"}, ok: true},
		{path: "/usr/bin/sh", entry: denylist.Entry{Pattern: "/usr/bin/*sh"}, ok: true},
		{path: "/sbin/apk", entry: denylist.Entry{Pattern: "/sbin/[a-c]*"}, ok: true},
		{path: "/bin/nc", entry: denylist.Entry{Pattern: "/bin/nc", Group: "tools"}, ok: true},
		{path: "/usr/local/sbin/nc", entry: denylist.Entry{Pattern: "/usr/local/sbin/nc", Group: "tools"}, ok: true},
		{path: "/usr/sbin/wget", entry: denylist.Entry{Pattern: "/usr/sbin/w?et", Group: "tools"}, ok: true},
		{path: "/opt/tool", entry: denylist.Entry{Pattern: "/opt/tool", Group: "tools"}, ok: true},
		{path: "/opt/bin/nc"},
		{path: "/sbin/sysctl"},
		{path: "/usr/bin/sub/bash"},
		{path: "/usr/bin/curl2"},
	}
	for _, tt := range tests {
		entry, ok := d.Match(tt.path)
		assert.Equal(t, tt.ok, ok, tt.path)
		assert.Equal(t, tt.entry, entry, tt.path)
	}
}

func TestParseJSON(t *testing.T) {
	t.Parallel()

	d := build(t, `{"apiVersion": "wpgen.kubewarden.io/v1alpha1", "kind": "DenyList", "paths": ["/bin/nc"]}`,
		denylist.Selection{})
	_, ok := d.Match("/bin/nc")
	assert.True(t, ok)
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		doc  string
		err  string
	}{
		{name: "wrong apiVersion", doc: "apiVersion: v1\nkind: DenyList\n", err: `invalid apiVersion "v1"`},
		{name: "wrong kind", doc: "apiVersion: wpgen.kubewarden.io/v1alpha1\nkind: List\n", err: `invalid kind "List"`},
		{name: "unknown field", doc: header + "path: [/bin/sh]\n", err: `unknown field "path"`},
		{name: "relative path", doc: header + "paths: [bin/sh]\n", err: `invalid path "bin/sh": must be absolute`},
		{name: "unclean path", doc: header + "paths: [/bin//sh]\n", err: `must be clean, as "/bin/sh"`},
		{name: "bad pattern", doc: header + "paths: [\"/bin/[\"]\n", err: `invalid pattern "/bin/["`},
		{
			name: "unknown group field",
			doc:  header + "groups: [{name: a, command: [sh]}]\n",
			err:  `unknown field "command"`,
		},
		{
			name: "invalid group name",
			doc:  header + "groups: [{name: Net_Tools, commands: [nc]}]\n",
			err:  `invalid group name "Net_Tools"`,
		},
		{
			name: "group name with a comma",
			doc:  header + "groups: [{name: \"a,b\", commands: [nc]}]\n",
			err:  `invalid group name "a,b"`,
		},
		{name: "empty group", doc: header + "groups: [{name: a}]\n", err: `group "a": has no commands and no paths`},
		{
			name: "duplicate group",
			doc:  header + "groups: [{name: a, commands: [nc]}, {name: a, commands: [sh]}]\n",
			err:  `group "a" is defined more than once`,
		},
		{
			name: "command with a slash",
			doc:  header + "groups: [{name: a, commands: [bin/nc]}]\n",
			err:  `group "a": invalid command "bin/nc": must be a file name`,
		},
		{
			name: "bad command pattern",
			doc:  header + "groups: [{name: a, commands: [\"nc[\"]}]\n",
			err:  `invalid command pattern "nc["`,
		},
		{
			name: "relative group path",
			doc:  header + "groups: [{name: a, paths: [opt/x]}]\n",
			err:  `group "a": invalid path "opt/x": must be absolute`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := denylist.Parse(strings.NewReader(tt.doc))
			require.ErrorContains(t, err, tt.err)
		})
	}
}

const groupsDoc = header + `groups:
  - name: net
    commands: [nc]
  - name: get
    commands: [wget]
  - name: shells
    optIn: true
    commands: [sh]
`

func TestSelect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		sel      denylist.Selection
		selected []string
	}{
		{name: "default", selected: []string{"net", "get"}},
		{
			name:     "add an opt-in group",
			sel:      denylist.Selection{Add: []string{"shells"}},
			selected: []string{"net", "get", "shells"},
		},
		{name: "skip a group", sel: denylist.Selection{Skip: []string{"get"}}, selected: []string{"net"}},
		{
			name:     "add and skip",
			sel:      denylist.Selection{Add: []string{"shells"}, Skip: []string{"net", "get"}},
			selected: []string{"shells"},
		},
		{name: "add a default group", sel: denylist.Selection{Add: []string{"net"}}, selected: []string{"net", "get"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			source := denylist.Source{Name: "test", Document: parse(t, groupsDoc)}
			groups, err := denylist.Select([]denylist.Source{source}, tt.sel)
			require.NoError(t, err)
			require.Len(t, groups, 3)
			var selected []string
			for _, g := range groups {
				assert.Equal(t, "test", g.Source)
				if g.Selected {
					selected = append(selected, g.Name)
				}
			}
			assert.Equal(t, tt.selected, selected)
		})
	}
}

func TestSelectErrors(t *testing.T) {
	t.Parallel()

	source := denylist.Source{Name: "a.yaml", Document: parse(t, groupsDoc)}
	other := denylist.Source{Name: "b.yaml", Document: parse(t, header+"groups: [{name: net, commands: [ncat]}]\n")}

	tests := []struct {
		name    string
		sources []denylist.Source
		sel     denylist.Selection
		err     string
	}{
		{
			name:    "unknown added group",
			sources: []denylist.Source{source},
			sel:     denylist.Selection{Add: []string{"nope"}},
			err:     `unknown deny group "nope"`,
		},
		{
			name:    "unknown skipped group",
			sources: []denylist.Source{source},
			sel:     denylist.Selection{Skip: []string{"nope"}},
			err:     `unknown deny group "nope"`,
		},
		{
			name:    "added and skipped",
			sources: []denylist.Source{source},
			sel:     denylist.Selection{Add: []string{"shells"}, Skip: []string{"shells"}},
			err:     `group "shells" is both added and skipped`,
		},
		{
			name:    "duplicate group across sources",
			sources: []denylist.Source{source, other},
			err:     `group "net" of b.yaml is already defined by a.yaml`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := denylist.Build(tt.sources, tt.sel)
			require.ErrorContains(t, err, tt.err)
		})
	}
}

func TestBuildAndFilter(t *testing.T) {
	t.Parallel()

	d := build(t, header+"paths: [/bin/curl, /bin/w*]\n", denylist.Selection{})
	assert.Equal(t, 2, d.Len())

	kept, denied := d.Filter([]string{"/bin/sh", "/bin/curl", "/bin/wget", "/bin/ls"})
	assert.Equal(t, []string{"/bin/sh", "/bin/ls"}, kept)
	assert.Equal(t, []string{"/bin/curl", "/bin/wget"}, denied)
}

func TestNilDeniesNothing(t *testing.T) {
	t.Parallel()

	var d *denylist.DenyList
	_, ok := d.Match("/bin/sh")
	assert.False(t, ok)
	kept, denied := d.Filter([]string{"/bin/sh"})
	assert.Equal(t, []string{"/bin/sh"}, kept)
	assert.Empty(t, denied)
}
