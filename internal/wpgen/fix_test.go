package wpgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/kubewarden/runtime-enforcer/api/v1alpha1"
	ist "github.com/kubewarden/runtime-enforcer/internal/imagescan/imagescantest"
	"github.com/kubewarden/runtime-enforcer/internal/policydraft"
	wpt "github.com/kubewarden/runtime-enforcer/internal/workloadparse/workloadparsetest"
)

// decodeAllowed returns the allowed paths of each container of the one policy
// of the output.
func decodeAllowed(t *testing.T, out string) map[string][]string {
	t.Helper()

	policies, _, err := policydraft.Decode(strings.NewReader(out))
	require.NoError(t, err)
	require.Len(t, policies, 1)
	allowed := map[string][]string{}
	for name, rules := range policies[0].Spec.RulesByContainer {
		allowed[name] = rules.Executables.Allowed
	}
	return allowed
}

func TestCheckCmdFix(t *testing.T) {
	t.Parallel()

	policy := writePolicies(t, newPolicy(t, map[string][]string{
		"web":   {"/bin/sh", "/usr/bin/curl", "/usr/bin/web", "/usr/bin/wget"},
		"clean": {"/usr/bin/web"},
	}))

	stdout, stderr, err := runWpgen(t, "check", policy, "--fix")
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{
		"web":   {"/bin/sh", "/usr/bin/web"},
		"clean": {"/usr/bin/web"},
	}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, `WorkloadPolicy "deploy-web" (namespace prod), container web: `+
		`removed denied: /usr/bin/curl (group download-tools), /usr/bin/wget (group download-tools)`)
	assert.Contains(t, stderr, "2 allowed paths were fixed.")
	assert.NotContains(t, stderr, "container clean")
}

func TestCheckCmdFixGroups(t *testing.T) {
	t.Parallel()

	allowed := []string{"/bin/sh", "/usr/bin/curl", "/usr/bin/nc", "/usr/bin/web"}
	tests := []struct {
		name     string
		args     []string
		expected []string
	}{
		{
			name:     "add and skip groups",
			args:     []string{"--deny-group", "shells", "--skip-deny-group", "download-tools"},
			expected: []string{"/usr/bin/curl", "/usr/bin/web"},
		},
		{
			name:     "comma-separated groups",
			args:     []string{"--skip-deny-group", "download-tools,network-tools"},
			expected: allowed,
		},
		{
			name:     "no built-in deny list",
			args:     []string{"--no-builtin-deny-list"},
			expected: allowed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			policy := writePolicies(t, newPolicy(t, map[string][]string{"web": allowed}))
			stdout, _, err := runWpgen(t, append([]string{"check", policy, "--fix"}, tt.args...)...)
			require.NoError(t, err)
			assert.Equal(t, map[string][]string{"web": tt.expected}, decodeAllowed(t, stdout))
		})
	}
}

func TestCheckCmdFixNothingToRemove(t *testing.T) {
	t.Parallel()

	policy := writePolicies(t, newPolicy(t, map[string][]string{"web": {"/usr/bin/web"}}))

	stdout, stderr, err := runWpgen(t, "check", policy, "--fix")
	require.NoError(t, err)
	assert.Equal(t, policyYAML(t, newPolicy(t, map[string][]string{"web": {"/usr/bin/web"}})), stdout)
	assert.Contains(t, stderr, "No allowed paths needed to be fixed.")
}

// TestCheckCmdFixKeepsOtherDocuments checks that a proposal stays a proposal,
// that the other documents are written unchanged, and that all the denied
// paths can be removed.
func TestCheckCmdFixKeepsOtherDocuments(t *testing.T) {
	t.Parallel()

	proposal := &v1alpha1.WorkloadPolicyProposal{
		APIVersion: v1alpha1.GroupVersion.String(),
		Kind:       "WorkloadPolicyProposal",
		Name:       "deploy-web",
		Spec: v1alpha1.WorkloadPolicyProposalSpec{RulesByContainer: map[string]*v1alpha1.WorkloadPolicyRules{
			"web": {Executables: v1alpha1.WorkloadPolicyExecutables{Allowed: []string{"/usr/bin/curl"}}},
		}},
	}
	data, err := yaml.Marshal(proposal)
	require.NoError(t, err)
	deployment := &appsv1.Deployment{ObjectMeta: objectMeta("web", ""), Spec: appsv1.DeploymentSpec{
		Template: podTemplate(nil, corev1.Container{Name: "web", Image: "web:1"}),
	}}
	file := wpt.WriteFile(t, deployment)
	workloadYAML, err := os.ReadFile(file)
	require.NoError(t, err)
	input := string(workloadYAML) + "\n---\n" + string(data)

	stdout, _, err := runWpgenWithStdin(t, strings.NewReader(input), "check", "-", "--fix")
	require.NoError(t, err)

	docs := strings.Split(stdout, "---\n")
	require.Len(t, docs, 2)
	assert.Contains(t, docs[0], "kind: Deployment")
	assert.Contains(t, docs[1], "kind: WorkloadPolicyProposal")
	assert.Contains(t, docs[1], "allowed: []")
}

func TestCheckCmdFixInPlace(t *testing.T) {
	t.Parallel()

	policy := writePolicies(t, newPolicy(t, map[string][]string{"web": {"/usr/bin/curl", "/usr/bin/web"}}))
	require.NoError(t, os.Chmod(policy, 0o640))

	stdout, _, err := runWpgen(t, "check", policy, "--fix", "-i")
	require.NoError(t, err)
	assert.Empty(t, stdout)

	data, err := os.ReadFile(policy)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"web": {"/usr/bin/web"}}, decodeAllowed(t, string(data)))
	info, err := os.Stat(policy)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm(), "the mode of the file is kept")
}

func TestCheckCmdFixJSON(t *testing.T) {
	t.Parallel()

	policy := writePolicies(t, newPolicy(t, map[string][]string{"web": {"/usr/bin/curl", "/usr/bin/web"}}))

	stdout, _, err := runWpgen(t, "check", policy, "--fix", "-o", "json")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(stdout, "{\n"))
	assert.Equal(t, map[string][]string{"web": {"/usr/bin/web"}}, decodeAllowed(t, stdout))
}

func TestCheckCmdFixErrors(t *testing.T) {
	t.Parallel()

	policy := newPolicy(t, map[string][]string{"web": {"/usr/bin/web"}})

	tests := []struct {
		name string
		args func(t *testing.T) []string
		err  string
	}{
		{
			name: "in place on standard input",
			args: func(*testing.T) []string { return []string{"-", "--fix", "-i"} },
			err:  "--in-place cannot write to standard input",
		},
		{
			name: "in place without fix",
			args: func(t *testing.T) []string { return []string{writePolicies(t, policy), "-i"} },
			err:  "--in-place requires --fix",
		},
		{
			name: "neither workload image nor fix",
			args: func(t *testing.T) []string { return []string{writePolicies(t, policy)} },
			err:  "at least one of --workload or --image is required (or use --fix)",
		},
		{
			name: "invalid output format",
			args: func(t *testing.T) []string { return []string{writePolicies(t, policy), "--fix", "-o", "xml"} },
			err:  `invalid output format "xml"`,
		},
		{
			name: "unknown deny group",
			args: func(t *testing.T) []string {
				return []string{writePolicies(t, policy), "--fix", "--deny-group", "nope"}
			},
			err: `unknown deny group "nope"`,
		},
		{
			name: "group added and skipped",
			args: func(t *testing.T) []string {
				return []string{
					writePolicies(t, policy),
					"--fix",
					"--deny-group", "shells",
					"--skip-deny-group", "shells",
				}
			},
			err: `group "shells" is both added and skipped`,
		},
		{
			name: "built-in group without the built-in deny list",
			args: func(t *testing.T) []string {
				return []string{writePolicies(t, policy), "--fix", "--no-builtin-deny-list", "--deny-group", "shells"}
			},
			err: `unknown deny group "shells"`,
		},
		{
			name: "no policy in the file",
			args: func(t *testing.T) []string {
				file := wpt.WriteFile(t, deploymentWith(corev1.Container{Name: "web", Image: "web:1"}))
				return []string{file, "--fix"}
			},
			err: "no WorkloadPolicy or WorkloadPolicyProposal found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stdout, _, err := runWpgen(t, append([]string{"check"}, tt.args(t)...)...)
			require.ErrorContains(t, err, tt.err)
			assert.Empty(t, stdout)
		})
	}
}

// curlImage has an executable of the application and one of the built-in
// deny list.
func curlImage(t *testing.T) string {
	t.Helper()

	return ist.WriteOCIDir(t, ist.NewLayer(t,
		ist.Dir("usr/"), ist.Dir("usr/bin/"),
		ist.Reg("usr/bin/api", 0o755),
		ist.Reg("usr/bin/curl", 0o755),
	))
}

// TestCheckCmdFixWithImage tests check --fix against an image, verifying that
// denied paths are removed, stale paths are removed, and symlinks are resolved.
func TestCheckCmdFixWithImage(t *testing.T) {
	t.Parallel()

	// busyboxImage has /usr/bin/busybox, /usr/bin/extra, and symlink /usr/bin/sh -> busybox
	img := busyboxImage(t)
	policy := writePolicies(t, newPolicy(t, map[string][]string{
		"main": {
			"/usr/bin/busybox",     // valid executable
			"/usr/bin/curl",        // denied by default built-in
			"/usr/bin/nonexistent", // stale
			"/usr/bin/sh",          // symlink to /usr/bin/busybox
		},
	}))

	stdout, stderr, err := runWpgen(t, "check", policy, "--image", img, "--image-src", "oci-dir", "--fix")
	require.NoError(t, err)

	allowed := decodeAllowed(t, stdout)
	assert.Equal(t, map[string][]string{
		"main": {"/usr/bin/busybox"},
	}, allowed)

	assert.Contains(t, stderr, "removed denied: /usr/bin/curl (group download-tools)")
	assert.Contains(t, stderr, "removed stale: /usr/bin/nonexistent")
	assert.Contains(t, stderr, "resolved symlinks: /usr/bin/sh -> /usr/bin/busybox")
	assert.Contains(t, stderr, "3 allowed paths were fixed.")
}

// TestCheckCmdDenyList checks a policy that allows a denied path, which is
// also an executable of the image.
func TestCheckCmdDenyList(t *testing.T) {
	t.Parallel()

	img := curlImage(t)
	policy := writePolicies(t, newPolicy(t, map[string][]string{"main": {"/usr/bin/api", "/usr/bin/curl"}}))

	stdout, stderr, err := runWpgen(t, "check", policy, "--image", img, "--image-src", "oci-dir")
	require.EqualError(t, err, "1 allowed path is in the deny list")
	assert.Contains(t, stdout, "in deny group download-tools")
	assert.Contains(t, stderr, "1 allowed path is in the deny list:\n  main: /usr/bin/curl\n")

	_, stderr, err = runWpgen(t, "check", policy, "--image", img, "--image-src", "oci-dir",
		"--skip-deny-group", "download-tools")
	require.NoError(t, err)
	assert.Contains(t, stderr, "No allowed path is stale or denied.")

	_, stderr, err = runWpgen(t, "check", policy, "--image", img, "--image-src", "oci-dir",
		"--no-builtin-deny-list")
	require.NoError(t, err)
	assert.Contains(t, stderr, "No allowed path is stale.")
}

func TestImageCmdDenyList(t *testing.T) {
	t.Parallel()

	stdout, stderr, err := runWpgen(t, "image", curlImage(t), "--image-src", "oci-dir")
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"main": {"/usr/bin/api"}}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, "1 executable was removed by the deny list: download-tools (1).")
}

func TestWorkloadCmdDenyList(t *testing.T) {
	t.Parallel()

	workload := deploymentWith(corev1.Container{Name: "api", Image: curlImage(t)})

	stdout, stderr, err := runWpgen(t, "workload", wpt.WriteFile(t, workload), "--image-src", "oci-dir")
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"api": {"/usr/bin/api"}}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, "1 executable was removed by the deny list: download-tools (1).")

	stdout, _, err = runWpgen(t, "workload", wpt.WriteFile(t, workload), "--image-src", "oci-dir",
		"--skip-deny-group", "download-tools")
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"api": {"/usr/bin/api", "/usr/bin/curl"}}, decodeAllowed(t, stdout))
}

// writeYAML writes the content to a file, and returns its path.
func writeYAML(t *testing.T, content string) string {
	t.Helper()

	file := filepath.Join(t.TempDir(), "input.yaml")
	require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	return file
}

// TestCheckCmdFixFromStandardInput checks that the policy can come from
// standard input, also when the images are read: the command reads the policy
// once, and uses it for the check and for the fix.
func TestCheckCmdFixFromStandardInput(t *testing.T) {
	t.Parallel()

	img := curlImage(t)
	allowed := []string{"/usr/bin/api", "/usr/bin/curl", "/usr/bin/gone"}
	input := policyYAML(t, newPolicy(t, map[string][]string{"main": allowed}))

	stdout, stderr, err := runWpgenWithStdin(t, strings.NewReader(input),
		"check", "-", "--image", img, "--image-src", "oci-dir", "--fix")
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"main": {"/usr/bin/api"}}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, "removed denied: /usr/bin/curl (group download-tools); removed stale: /usr/bin/gone")
}

// TestCheckCmdFixKeepsList checks that a List stays a List, with its metadata
// and its other items, and that the policy of the List is fixed.
func TestCheckCmdFixKeepsList(t *testing.T) {
	t.Parallel()

	input := `apiVersion: v1
kind: List
metadata:
  resourceVersion: "42"
items:
- apiVersion: runtimeenforcer.kubewarden.io/v1alpha1
  kind: WorkloadPolicy
  metadata: {name: web, namespace: prod}
  spec:
    mode: monitor
    rulesByContainer:
      main:
        executables:
          allowed: [/usr/bin/api, /usr/bin/curl]
- apiVersion: v1
  kind: ConfigMap
  metadata: {name: settings}
  data: {key: value}
`

	stdout, stderr, err := runWpgenWithStdin(t, strings.NewReader(input), "check", "-", "--fix")
	require.NoError(t, err)
	assert.NotContains(t, stdout, "---", "the List is one document")
	assert.Contains(t, stderr, `WorkloadPolicy "web" (namespace prod), container main: removed denied: /usr/bin/curl`)

	var list map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(stdout), &list))
	assert.Equal(t, "List", list["kind"])
	assert.Equal(t, map[string]any{"resourceVersion": "42"}, list["metadata"])
	items, isSlice := list["items"].([]any)
	require.True(t, isSlice)
	require.Len(t, items, 2)

	policy, isMap := items[0].(map[string]any)
	require.True(t, isMap)
	assert.Equal(t, "WorkloadPolicy", policy["kind"])
	assert.Equal(t, map[string][]string{"main": {"/usr/bin/api"}}, decodeAllowedOfItem(t, policy))
	configMap, isMap := items[1].(map[string]any)
	require.True(t, isMap)
	assert.Equal(t, "ConfigMap", configMap["kind"])
	assert.Equal(t, map[string]any{"key": "value"}, configMap["data"])
}

// decodeAllowedOfItem returns the allowed paths of each container of a policy
// that is an item of a List.
func decodeAllowedOfItem(t *testing.T, item map[string]any) map[string][]string {
	t.Helper()

	data, err := yaml.Marshal(item)
	require.NoError(t, err)
	return decodeAllowed(t, string(data))
}

// fixImage has the executables and the links of the cases that --fix
// handles: a denied executable, a link to an executable, a link to a denied
// executable, and a link to a file that is not an executable.
func fixImage(t *testing.T) string {
	t.Helper()

	return ist.WriteOCIDir(t, ist.NewLayer(t,
		ist.Dir("usr/"), ist.Dir("usr/bin/"), ist.Dir("etc/"),
		ist.Reg("usr/bin/api", 0o755),
		ist.Reg("usr/bin/curl", 0o755),
		ist.Reg("usr/bin/busybox", 0o755),
		ist.Reg("etc/data.txt", 0o644),
		ist.Symlink("usr/bin/sh", "busybox"),
		ist.Symlink("usr/bin/fetch", "curl"),
		ist.Symlink("usr/bin/tool", "../../etc/data.txt"),
	))
}

// TestCheckCmdFixLinks checks what --fix does with each kind of symbolic link.
func TestCheckCmdFixLinks(t *testing.T) {
	t.Parallel()

	img := fixImage(t)
	policy := writePolicies(t, newPolicy(t, map[string][]string{"main": {
		"/usr/bin/api",
		"/usr/bin/curl",  // denied
		"/usr/bin/gone",  // not in the image
		"/usr/bin/sh",    // link to an executable
		"/usr/bin/fetch", // link to a denied executable
		"/usr/bin/tool",  // link to a file that is not an executable
	}}))

	stdout, stderr, err := runWpgen(t, "check", policy, "--image", img, "--image-src", "oci-dir", "--fix")
	require.NoError(t, err)

	assert.Equal(t, map[string][]string{"main": {"/usr/bin/api", "/usr/bin/busybox"}}, decodeAllowed(t, stdout))
	assert.Contains(t, stderr, "removed denied: /usr/bin/curl (group download-tools)")
	assert.Contains(t, stderr, "removed links to denied paths: /usr/bin/fetch -> /usr/bin/curl (group download-tools)")
	assert.Contains(t, stderr, "removed stale: /usr/bin/gone, /usr/bin/tool "+
		"(link to /etc/data.txt, which is not an executable)")
	assert.Contains(t, stderr, "resolved symlinks: /usr/bin/sh -> /usr/bin/busybox")
	assert.Contains(t, stderr, "5 allowed paths were fixed.")

	// The fix is complete: a check of the fixed policy finds nothing to fix.
	_, stderr, err = runWpgen(t, "check", writeYAML(t, stdout), "--image", img, "--image-src", "oci-dir")
	require.NoError(t, err)
	assert.Contains(t, stderr, "No allowed path is stale or denied.")
}
