package wpgen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/kubewarden/runtime-enforcer/api/v1alpha1"
	"github.com/kubewarden/runtime-enforcer/internal/manifest"
	"github.com/kubewarden/runtime-enforcer/internal/policydraft"
	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

// fixedContainer is a container of a policy with the paths that fix
// removed or replaced.
type fixedContainer struct {
	Policy    string
	Container string
	// Denied are the allowed paths that fix removed because they are in the
	// deny list, and DeniedBy maps them to the matching entry.
	Denied   []string
	DeniedBy map[string]denylist.Entry
	// Stale are the allowed paths that fix removed because they are not
	// executables in the image.
	Stale []string
	// StaleLinks maps the Stale paths that are symbolic links to their real
	// path, which is not an executable in the image.
	StaleLinks map[string]string
	// Links maps the symbolic links that fix replaced to their real path.
	Links map[string]string
	// DeniedLinks maps the symbolic links that fix removed to their real path,
	// which is in the deny list. DeniedBy has the matching entry of the real
	// path.
	DeniedLinks map[string]string
}

// hasChanges reports whether any allowed paths were removed or replaced.
func (c fixedContainer) hasChanges() bool {
	return len(c.Denied) > 0 || len(c.Stale) > 0 || len(c.Links) > 0 || len(c.DeniedLinks) > 0
}

// fixPolicyFile fixes the policies and the proposals of the documents in
// data, and writes all the documents either back to the file (if inPlace is
// true) or to out (if inPlace is false). It returns the fixed containers for
// the summary.
func fixPolicyFile(
	policyFile string,
	data []byte,
	out io.Writer,
	format string,
	inPlace bool,
	deny *denylist.DenyList,
	resultsByContainer map[string]containerReport,
) ([]fixedContainer, error) {
	documents, fixed, err := fixDocuments(policyFile, data, deny, resultsByContainer)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	if err = encodeObjects(&buf, documents, format); err != nil {
		return nil, err
	}
	if inPlace {
		err = writeFileAtomic(policyFile, buf.Bytes())
	} else {
		_, err = out.Write(buf.Bytes())
	}
	if err != nil {
		return nil, fmt.Errorf("cannot write the fixed policies: %w", err)
	}
	return fixed, nil
}

// fixDocuments applies the fixes to the policies and the proposals of the
// documents in data. A policy can be a document, or an item of a List. It
// returns all the documents, in order, and the containers that had changes.
// The file is the name of the input, for the messages.
func fixDocuments(
	file string,
	data []byte,
	deny *denylist.DenyList,
	resultsByContainer map[string]containerReport,
) ([]*unstructured.Unstructured, []fixedContainer, error) {
	var (
		documents []*unstructured.Unstructured
		fixed     []fixedContainer
		policies  int
	)
	err := manifest.ForEachDocument(bytes.NewReader(data), func(doc *unstructured.Unstructured) error {
		documents = append(documents, doc)

		objects := []*unstructured.Unstructured{doc}
		if doc.IsList() {
			var err error
			if objects, err = manifest.ListItems(doc); err != nil {
				return err
			}
		}
		for _, obj := range objects {
			if !isPolicy(obj) {
				continue
			}
			policies++
			p, fixErr := fixObject(obj, deny, resultsByContainer)
			if fixErr != nil {
				return fmt.Errorf("%s %q: %w", obj.GetKind(), obj.GetName(), fixErr)
			}
			fixed = append(fixed, p...)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read %s: %w", file, err)
	}
	if policies == 0 {
		return nil, nil, fmt.Errorf("no WorkloadPolicy or WorkloadPolicyProposal found in %s", file)
	}
	return documents, fixed, nil
}

func isPolicy(obj *unstructured.Unstructured) bool {
	gvk := obj.GroupVersionKind()
	return gvk == v1alpha1.GroupVersion.WithKind("WorkloadPolicy") ||
		gvk == v1alpha1.GroupVersion.WithKind("WorkloadPolicyProposal")
}

// fixObject fixes spec.rulesByContainer of a policy or proposal.
func fixObject(
	obj *unstructured.Unstructured,
	deny *denylist.DenyList,
	resultsByContainer map[string]containerReport,
) ([]fixedContainer, error) {
	rules, found, err := unstructured.NestedFieldNoCopy(obj.Object, "spec", "rulesByContainer")
	if err != nil || !found || rules == nil {
		return nil, err
	}
	byContainer, ok := rules.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("spec.rulesByContainer is a %T, not a map", rules)
	}

	label := fmt.Sprintf("%s %q", obj.GetKind(), obj.GetName())
	if ns := obj.GetNamespace(); ns != "" {
		label += fmt.Sprintf(" (namespace %s)", ns)
	}

	var fixed []fixedContainer
	for _, name := range slices.Sorted(maps.Keys(byContainer)) {
		fc, modified, fixErr := fixContainerRules(byContainer, name, label, deny, resultsByContainer)
		if fixErr != nil {
			return nil, fixErr
		}
		if modified {
			fixed = append(fixed, fc)
		}
	}
	return fixed, nil
}

func fixContainerRules(
	byContainer map[string]any,
	name, label string,
	deny *denylist.DenyList,
	resultsByContainer map[string]containerReport,
) (fixedContainer, bool, error) {
	container, isMap := byContainer[name].(map[string]any)
	if !isMap {
		return fixedContainer{}, false, nil
	}
	allowed, foundAllowed, nestedErr := unstructured.NestedStringSlice(container, "executables", "allowed")
	if nestedErr != nil {
		return fixedContainer{}, false, fmt.Errorf("container %q: %w", name, nestedErr)
	}
	if !foundAllowed {
		return fixedContainer{}, false, nil
	}

	fc := fixedContainer{
		Policy:      label,
		Container:   name,
		DeniedBy:    map[string]denylist.Entry{},
		StaleLinks:  map[string]string{},
		Links:       map[string]string{},
		DeniedLinks: map[string]string{},
	}

	keptAfterDeny, denied := deny.Filter(allowed)
	fc.Denied = denied
	for _, p := range denied {
		fc.DeniedBy[p], _ = deny.Match(p)
	}

	finalAllowed := keptAfterDeny
	if report, hasReport := resultsByContainer[name]; hasReport {
		finalAllowed = resolveStaleAndLinks(&fc, keptAfterDeny, report, deny)
	}

	if !fc.hasChanges() {
		return fixedContainer{}, false, nil
	}

	if err := unstructured.SetNestedStringSlice(container, finalAllowed, "executables", "allowed"); err != nil {
		return fixedContainer{}, false, fmt.Errorf("container %q: %w", name, err)
	}
	return fc, true, nil
}

// resolveStaleAndLinks removes the stale paths of the container from the
// kept paths. It replaces a symbolic link with its real path only when the
// real path is an executable in the image, and is not in the deny list.
// Otherwise the link is removed, as a stale path or as a denied path. So a
// check of the fixed policy finds no stale and no denied path.
func resolveStaleAndLinks(
	fc *fixedContainer,
	kept []string,
	report containerReport,
	deny *denylist.DenyList,
) []string {
	staleSet := make(map[string]bool, len(report.Stale))
	for _, p := range report.Stale {
		staleSet[p] = true
	}
	var finalAllowed []string
	for _, p := range kept {
		if !staleSet[p] {
			finalAllowed = append(finalAllowed, p)
			continue
		}
		target, isLink := report.ExecutableLinks[p]
		if !isLink {
			fc.Stale = append(fc.Stale, p)
			if realPath, linksElsewhere := report.Links[p]; linksElsewhere {
				fc.StaleLinks[p] = realPath
			}
			continue
		}
		if entry, denied := deny.Match(target); denied {
			fc.DeniedLinks[p] = target
			fc.DeniedBy[target] = entry
			continue
		}
		fc.Links[p] = target
		finalAllowed = append(finalAllowed, target)
	}
	slices.Sort(finalAllowed)
	return slices.Compact(finalAllowed)
}

// encodeObjects writes the objects in the format, as policydraft.EncodeAll.
func encodeObjects(w io.Writer, objects []*unstructured.Unstructured, format string) error {
	for i, obj := range objects {
		var (
			data []byte
			err  error
		)
		switch format {
		case policydraft.FormatYAML:
			if i > 0 {
				if _, err = io.WriteString(w, "---\n"); err != nil {
					return err
				}
			}
			data, err = yaml.Marshal(obj.Object)
		case policydraft.FormatJSON:
			data, err = json.MarshalIndent(obj.Object, "", "  ")
			data = append(data, '\n')
		default:
			return fmt.Errorf("invalid output format %q", format)
		}
		if err != nil {
			return fmt.Errorf("cannot encode %s %q as %s: %w", obj.GetKind(), obj.GetName(), format, err)
		}
		if _, err = w.Write(data); err != nil {
			return err
		}
	}
	return nil
}

// writeFileAtomic replaces the file with the data. It writes a temporary
// file in the same directory, with the mode of the file, and renames it, so
// that a failure does not leave a half-written file.
func writeFileAtomic(file string, data []byte) error {
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails, harmlessly, after the rename.

	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

func printFixSummary(w io.Writer, p painter, fixed []fixedContainer) {
	totalChanges := 0
	for _, c := range fixed {
		parts, n := fixParts(c)
		totalChanges += n
		if len(parts) > 0 {
			fmt.Fprintf(w, "\n%s, container %s: %s\n", c.Policy, c.Container, strings.Join(parts, "; "))
		}
	}
	if totalChanges == 0 {
		fmt.Fprintf(w, "\n%s\n", p.success("No allowed paths needed to be fixed."))
		return
	}
	fmt.Fprintf(w, "\n%s\n", p.notice(count(totalChanges, "allowed path was fixed.", "allowed paths were fixed.")))
}

// fixParts describes the changes of a container, and counts them.
func fixParts(c fixedContainer) ([]string, int) {
	var (
		parts []string
		total int
	)
	if len(c.Denied) > 0 {
		denied := make([]string, 0, len(c.Denied))
		for _, path := range c.Denied {
			denied = append(denied, withGroup(path, c.DeniedBy[path]))
		}
		parts = append(parts, "removed denied: "+strings.Join(denied, ", "))
		total += len(c.Denied)
	}
	if len(c.DeniedLinks) > 0 {
		links := make([]string, 0, len(c.DeniedLinks))
		for _, link := range slices.Sorted(maps.Keys(c.DeniedLinks)) {
			target := c.DeniedLinks[link]
			links = append(links, withGroup(link+" -> "+target, c.DeniedBy[target]))
		}
		parts = append(parts, "removed links to denied paths: "+strings.Join(links, ", "))
		total += len(c.DeniedLinks)
	}
	if len(c.Stale) > 0 {
		stale := make([]string, 0, len(c.Stale))
		for _, path := range c.Stale {
			if target, isLink := c.StaleLinks[path]; isLink {
				path += " (link to " + target + ", which is not an executable)"
			}
			stale = append(stale, path)
		}
		parts = append(parts, "removed stale: "+strings.Join(stale, ", "))
		total += len(c.Stale)
	}
	if len(c.Links) > 0 {
		links := make([]string, 0, len(c.Links))
		for _, link := range slices.Sorted(maps.Keys(c.Links)) {
			links = append(links, link+" -> "+c.Links[link])
		}
		parts = append(parts, "resolved symlinks: "+strings.Join(links, ", "))
		total += len(c.Links)
	}
	return parts, total
}

// withGroup adds the group of the entry to the path, if the entry has one.
func withGroup(path string, entry denylist.Entry) string {
	if entry.Group == "" {
		return path
	}
	return path + " (group " + entry.Group + ")"
}
