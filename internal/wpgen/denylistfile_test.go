package wpgen

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"

	wpt "github.com/kubewarden/runtime-enforcer/internal/workloadparse/workloadparsetest"
	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

// The tests in this file use deny list files, given with --deny-list.

// writeFile writes the content to a file, and returns its path.
func writeFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "deny.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// writeDenyList writes a deny list file with the paths, and returns its path.
func writeDenyList(t *testing.T, paths ...string) string {
	t.Helper()

	return writeFile(t, denyListYAML(paths...))
}

// groupDenyList is a deny list file with an ungrouped path and two groups.
const groupDenyList = "apiVersion: " + denylist.APIVersion + "\nkind: " + denylist.Kind + `
paths: [/usr/bin/w*et]
groups:
  - name: app-tools
    description: Tools of the application that it must not run.
    paths: [/usr/bin/web]
  - name: app-debug
    optIn: true
    commands: [debug]
`

func TestCheckCmdFixDenyListFile(t *testing.T) {
	t.Parallel()

	allowed := []string{"/bin/sh", "/usr/bin/curl", "/usr/bin/debug", "/usr/bin/web", "/usr/bin/wget"}
	tests := []struct {
		name     string
		args     []string
		expected []string
	}{
		{
			name:     "file with the built-in groups",
			expected: []string{"/bin/sh", "/usr/bin/debug"},
		},
		{
			name:     "file without the built-in groups",
			args:     []string{"--no-builtin-deny-list"},
			expected: []string{"/bin/sh", "/usr/bin/curl", "/usr/bin/debug"},
		},
		{
			name:     "add and skip groups of the file",
			args:     []string{"--deny-group", "app-debug", "--skip-deny-group", "app-tools"},
			expected: []string{"/bin/sh", "/usr/bin/web"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			policy := writePolicies(t, newPolicy(t, map[string][]string{"web": allowed}))
			args := append([]string{"check", policy, "--fix", "--deny-list", writeFile(t, groupDenyList)}, tt.args...)
			stdout, _, err := runWpgen(t, args...)
			require.NoError(t, err)
			assert.Equal(t, map[string][]string{"web": tt.expected}, decodeAllowed(t, stdout))
		})
	}
}

func TestCheckCmdFixDenyListFileSummary(t *testing.T) {
	t.Parallel()

	policy := writePolicies(t, newPolicy(t, map[string][]string{"web": {"/usr/bin/web", "/usr/bin/wget"}}))

	_, stderr, err := runWpgen(t, "check", policy, "--fix", "--deny-list", writeFile(t, groupDenyList))
	require.NoError(t, err)
	expected := "container web: removed denied: /usr/bin/web (group app-tools), /usr/bin/wget (group download-tools)"
	assert.Contains(t, stderr, expected, "a built-in exact path wins over the pattern of the file")
}

func TestDenyListFileErrors(t *testing.T) {
	t.Parallel()

	policy := newPolicy(t, map[string][]string{"web": {"/usr/bin/web"}})

	tests := []struct {
		name string
		args func(t *testing.T) []string
		err  string
	}{
		{
			name: "deny list from standard input",
			args: func(t *testing.T) []string { return []string{writePolicies(t, policy), "--deny-list", "-"} },
			err:  "--deny-list cannot read from standard input",
		},
		{
			name: "invalid deny list",
			args: func(t *testing.T) []string {
				return []string{writePolicies(t, policy), "--deny-list", writeDenyList(t, "bin/sh")}
			},
			err: `cannot read deny list`,
		},
		{
			name: "missing deny list",
			args: func(t *testing.T) []string {
				return []string{writePolicies(t, policy), "--deny-list", filepath.Join(t.TempDir(), "nope.yaml")}
			},
			err: "no such file or directory",
		},
		{
			name: "group of the file with the name of a built-in group",
			args: func(t *testing.T) []string {
				file := writeFile(t, "apiVersion: "+denylist.APIVersion+"\nkind: "+denylist.Kind+
					"\ngroups: [{name: shells, commands: [sh]}]\n")
				return []string{writePolicies(t, policy), "--deny-list", file}
			},
			err: `group "shells" of`,
		},
		{
			name: "same group in two files",
			args: func(t *testing.T) []string {
				return []string{writePolicies(t, policy),
					"--deny-list", writeFile(t, groupDenyList), "--deny-list", writeFile(t, groupDenyList)}
			},
			err: `group "app-tools" of`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stdout, _, err := runWpgen(t, append([]string{"check", "--fix"}, tt.args(t)...)...)
			require.ErrorContains(t, err, tt.err)
			assert.Empty(t, stdout)
		})
	}
}

func TestCheckCmdDenyListFile(t *testing.T) {
	t.Parallel()

	img := busyboxImage(t)
	policy := writePolicies(t, newPolicy(t, map[string][]string{"main": {"/usr/bin/busybox", "/usr/bin/extra"}}))

	stdout, stderr, err := runWpgen(t, "check", policy, "--image", img, "--image-src", "oci-dir",
		"--deny-list", writeDenyList(t, "/usr/bin/ex*"))
	require.EqualError(t, err, "1 allowed path is in the deny list")
	assert.Contains(t, stdout, "in the deny list as /usr/bin/ex*")
	assert.Contains(t, stderr, "1 allowed path is in the deny list:\n  main: /usr/bin/extra\n")
}

func TestImageCmdDenyListFiles(t *testing.T) {
	t.Parallel()

	stdout, stderr, err := runWpgen(t, "image", testImage(t), "--image-src", "oci-dir",
		"--deny-list", writeDenyList(t, "/usr/bin/migrate"), "--deny-list", writeDenyList(t, "/nothing"))
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"main": {"/usr/bin/api"}}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, "1 executable was removed by the deny list: ungrouped paths (1).")
}

func TestWorkloadCmdDenyListFile(t *testing.T) {
	t.Parallel()

	workload := deploymentWith(corev1.Container{Name: "api", Image: appImage(t)})

	stdout, stderr, err := runWpgen(t, "workload", wpt.WriteFile(t, workload), "--image-src", "oci-dir",
		"--deny-list", writeDenyList(t, "/usr/bin/m*"))
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"api": {"/usr/bin/api"}}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, "1 executable was removed by the deny list: ungrouped paths (1).")
}

func TestDenyGroupsCmdDenyListFile(t *testing.T) {
	t.Parallel()

	file := writeFile(t, groupDenyList)
	stdout, _, err := runWpgen(t, "deny-groups", "--deny-list", file)
	require.NoError(t, err)
	assert.Equal(t, []string{"app-tools", "yes", "on", file}, denyGroupRow(t, stdout, "app-tools")[:4])
	assert.Equal(t, []string{"app-debug", "no", "opt-in", file}, denyGroupRow(t, stdout, "app-debug")[:4])
}

// TestDenyGroupsCmdFreeze checks that the document of deny-groups, used with
// --no-builtin-deny-list, gives the same deny list.
func TestDenyGroupsCmdFreeze(t *testing.T) {
	t.Parallel()

	file := writeFile(t, groupDenyList)
	selection := []string{"--deny-group", "shells,app-debug", "--skip-deny-group", "download-tools"}
	frozen, _, err := runWpgen(t, append([]string{"deny-groups", "-o", "yaml", "--deny-list", file}, selection...)...)
	require.NoError(t, err)

	allowed := []string{
		"/bin/sh", "/usr/bin/curl", "/usr/bin/debug", "/usr/bin/nc", "/usr/bin/web", "/usr/bin/wget", "/usr/bin/api",
	}
	policy := writePolicies(t, newPolicy(t, map[string][]string{"web": allowed}))

	want, _, err := runWpgen(t, append([]string{"check", policy, "--fix", "--deny-list", file}, selection...)...)
	require.NoError(t, err)
	got, _, err := runWpgen(t, "check", policy, "--fix", "--no-builtin-deny-list", "--deny-list", writeFile(t, frozen))
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Equal(t, map[string][]string{"web": {"/usr/bin/curl", "/usr/bin/api"}}, decodeAllowed(t, got))
}
