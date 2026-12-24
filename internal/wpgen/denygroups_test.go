package wpgen

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

// denyGroupRow returns the row of the group in the table, without the
// borders and the padding.
func denyGroupRow(t *testing.T, table, group string) []string {
	t.Helper()

	for line := range strings.SplitSeq(table, "\n") {
		cells := strings.Split(line, "│")
		if len(cells) < 3 || strings.TrimSpace(cells[1]) != group {
			continue
		}
		row := make([]string, 0, len(cells)-2)
		for _, c := range cells[1 : len(cells)-1] {
			row = append(row, strings.TrimSpace(c))
		}
		return row
	}
	t.Fatalf("no row for group %s in:\n%s", group, table)
	return nil
}

func TestDenyGroupsCmd(t *testing.T) {
	t.Parallel()

	stdout, _, err := runWpgen(t, "deny-groups")
	require.NoError(t, err)
	for _, g := range denylist.Builtin().Document.Groups {
		assert.Contains(t, stdout, "│ "+g.Name+" ", "the table has a row for group %s", g.Name)
	}
	assert.Equal(t, []string{"download-tools", "yes", "on", "built-in"},
		denyGroupRow(t, stdout, "download-tools")[:4])
	assert.Equal(t, []string{"shells", "no", "opt-in", "built-in"}, denyGroupRow(t, stdout, "shells")[:4])
}

func TestDenyGroupsCmdSelection(t *testing.T) {
	t.Parallel()

	stdout, _, err := runWpgen(t, "deny-groups", "--deny-group", "shells,python", "--skip-deny-group", "download-tools")
	require.NoError(t, err)
	assert.Equal(t, "yes", denyGroupRow(t, stdout, "shells")[1])
	assert.Equal(t, "yes", denyGroupRow(t, stdout, "python")[1])
	assert.Equal(t, "no", denyGroupRow(t, stdout, "ruby")[1])
	assert.Equal(t, "no", denyGroupRow(t, stdout, "download-tools")[1])
	assert.Equal(t, "yes", denyGroupRow(t, stdout, "network-tools")[1])

	stdout, _, err = runWpgen(t, "deny-groups", "--no-builtin-deny-list")
	require.NoError(t, err)
	assert.NotContains(t, stdout, "shells")
}

// TestDenyGroupsCmdDocument checks that -o yaml and -o json write the denied
// groups as a valid deny list document, where no group is opt-in.
func TestDenyGroupsCmdDocument(t *testing.T) {
	t.Parallel()

	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			stdout, _, err := runWpgen(t, "deny-groups", "-o", format,
				"--deny-group", "shells", "--skip-deny-group", "download-tools")
			require.NoError(t, err)
			doc, err := denylist.Parse(strings.NewReader(stdout))
			require.NoError(t, err)

			var names []string
			for _, g := range doc.Groups {
				assert.False(t, g.OptIn, g.Name)
				names = append(names, g.Name)
			}
			assert.Contains(t, names, "shells")
			assert.Contains(t, names, "network-tools")
			assert.NotContains(t, names, "download-tools")
			assert.NotContains(t, names, "python")
		})
	}
}

func TestDenyGroupsCmdErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		err  string
	}{
		{name: "invalid output format", args: []string{"-o", "xml"}, err: `invalid output format "xml"`},
		{name: "unknown group", args: []string{"--skip-deny-group", "nope"}, err: `unknown deny group "nope"`},
		{name: "arguments", args: []string{"shells"}, err: `unknown command "shells"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stdout, _, err := runWpgen(t, append([]string{"deny-groups"}, tt.args...)...)
			require.ErrorContains(t, err, tt.err)
			assert.Empty(t, stdout)
		})
	}
}
