package wpgen

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

// denyListYAML returns a deny list document with the paths.
func denyListYAML(paths ...string) string {
	var b strings.Builder
	b.WriteString("apiVersion: " + denylist.APIVersion + "\nkind: " + denylist.Kind + "\npaths:\n")
	for _, p := range paths {
		b.WriteString("  - \"" + p + "\"\n")
	}
	return b.String()
}

// testDenyList returns a deny list with the paths, without the built-in
// groups.
func testDenyList(t *testing.T, paths ...string) *denylist.DenyList {
	t.Helper()

	doc, err := denylist.Parse(strings.NewReader(denyListYAML(paths...)))
	require.NoError(t, err)
	return testDenyListOf(t, doc)
}

// testDenyGroup returns a deny list with one group of paths, without the
// built-in groups.
func testDenyGroup(t *testing.T, group string, paths ...string) *denylist.DenyList {
	t.Helper()

	return testDenyListOf(t, denylist.NewDocument([]denylist.Group{{Name: group, Paths: paths}}))
}

func testDenyListOf(t *testing.T, doc *denylist.Document) *denylist.DenyList {
	t.Helper()

	d, err := denylist.Build([]denylist.Source{{Name: "test", Document: doc}}, denylist.Selection{})
	require.NoError(t, err)
	return d
}
