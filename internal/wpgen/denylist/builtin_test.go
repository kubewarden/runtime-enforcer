package denylist_test

import (
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

func TestBuiltinIsValid(t *testing.T) {
	t.Parallel()

	builtin := denylist.Builtin()
	assert.Equal(t, denylist.BuiltinSource, builtin.Name)
	assert.Empty(t, builtin.Document.Paths, "the built-in entries all belong to a group")
	require.NotEmpty(t, builtin.Document.Groups)
	for _, g := range builtin.Document.Groups {
		assert.NotEmpty(t, g.Description, g.Name)
	}
}

// TestBuiltinGroupsDoNotOverlap checks that a path is in one group at most:
// skipping a group must remove all the paths of the group from the deny
// list.
func TestBuiltinGroupsDoNotOverlap(t *testing.T) {
	t.Parallel()

	groups := denylist.Builtin().Document.Groups
	owner := map[string]string{}
	for _, g := range groups {
		for _, e := range g.Entries() {
			if other, found := owner[e]; found {
				t.Errorf("%s is in groups %s and %s", e, other, g.Name)
			}
			owner[e] = g.Name
		}
	}

	// A pattern must not match an entry of another group. An entry is
	// matched as written, which also covers most overlaps of two patterns.
	for e, group := range owner {
		for pattern, other := range owner {
			if other == group {
				continue
			}
			if ok, _ := path.Match(pattern, e); ok {
				t.Errorf("%s of group %s matches %s of group %s", pattern, other, e, group)
			}
		}
	}
}

func TestBuiltinSelection(t *testing.T) {
	t.Parallel()

	d, err := denylist.Build([]denylist.Source{denylist.Builtin()}, denylist.Selection{})
	require.NoError(t, err)
	for _, p := range []string{"/usr/bin/curl", "/bin/nc", "/usr/local/bin/gcc-12", "/sbin/nsenter"} {
		_, ok := d.Match(p)
		assert.True(t, ok, "%s is denied by default", p)
	}
	for _, p := range []string{"/bin/sh", "/usr/bin/python3.12", "/usr/local/bin/ruby", "/usr/bin/gosu"} {
		_, ok := d.Match(p)
		assert.False(t, ok, "%s is not denied by default", p)
	}

	d, err = denylist.Build([]denylist.Source{denylist.Builtin()}, denylist.Selection{
		Add:  []string{"python", "shells"},
		Skip: []string{"download-tools"},
	})
	require.NoError(t, err)
	entry, ok := d.Match("/usr/bin/python3.12")
	assert.True(t, ok)
	assert.Equal(t, "python", entry.Group)
	_, ok = d.Match("/bin/sh")
	assert.True(t, ok)
	_, ok = d.Match("/usr/bin/curl")
	assert.False(t, ok, "download-tools is skipped")
	_, ok = d.Match("/bin/nc")
	assert.True(t, ok, "skipping a group does not change the others")
}
