// Package denylist reads the deny lists of wpgen: the executable paths that a
// policy must never allow, whatever the image contains.
//
// A deny list document has ungrouped paths and named groups. wpgen has a
// built-in document, see Builtin. A group has a unique name, and covers only
// its own entries: selecting or skipping a group never changes another one.
package denylist

import (
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	// APIVersion is the version of the deny list format.
	APIVersion = "wpgen.kubewarden.io/v1alpha1"
	// Kind is the kind of a deny list document.
	Kind = "DenyList"
)

// CommandDirs are the directories where a command of a group is denied.
//
//nolint:gochecknoglobals // constant list, exported for the documentation and the tests.
var CommandDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"}

// groupNameRegexp is the format of a group name: lowercase words separated
// by dashes. A name cannot have a comma, the separator of the flags.
var groupNameRegexp = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Group is a named list of denied paths.
type Group struct {
	// Name is unique among all the deny lists that wpgen reads.
	Name string `json:"name"`
	// Description says what the group covers, and why it is denied.
	Description string `json:"description,omitempty"`
	// OptIn groups are denied only when the user selects them.
	OptIn bool `json:"optIn,omitempty"`
	// Commands are file names, or glob patterns of file names, denied in
	// each directory of CommandDirs.
	Commands []string `json:"commands,omitempty"`
	// Paths are absolute paths, or glob patterns of paths.
	Paths []string `json:"paths,omitempty"`
}

// Entries returns the paths and glob patterns of the group: the commands in
// each directory of CommandDirs, then the paths.
func (g *Group) Entries() []string {
	entries := make([]string, 0, len(g.Commands)*len(CommandDirs)+len(g.Paths))
	for _, c := range g.Commands {
		for _, dir := range CommandDirs {
			entries = append(entries, path.Join(dir, c))
		}
	}
	return append(entries, g.Paths...)
}

// Document is a deny list document.
type Document struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	// Paths are always denied: they belong to no group.
	Paths  []string `json:"paths,omitempty"`
	Groups []Group  `json:"groups,omitempty"`
}

// NewDocument returns a document with the groups.
func NewDocument(groups []Group) *Document {
	return &Document{APIVersion: APIVersion, Kind: Kind, Groups: groups}
}

// Parse reads one deny list document, in YAML or JSON. Unknown fields are
// errors, so that a typo does not silently allow a path.
func Parse(r io.Reader) (*Document, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var d Document
	if err = yaml.UnmarshalStrict(data, &d); err != nil {
		return nil, err
	}
	if err = d.validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

func (d *Document) validate() error {
	var errs []error
	if d.APIVersion != APIVersion {
		errs = append(errs, fmt.Errorf("invalid apiVersion %q: must be %q", d.APIVersion, APIVersion))
	}
	if d.Kind != Kind {
		errs = append(errs, fmt.Errorf("invalid kind %q: must be %q", d.Kind, Kind))
	}
	for _, p := range d.Paths {
		if err := validatePath(p); err != nil {
			errs = append(errs, err)
		}
	}
	names := map[string]bool{}
	for i := range d.Groups {
		g := &d.Groups[i]
		if names[g.Name] {
			errs = append(errs, fmt.Errorf("group %q is defined more than once", g.Name))
		}
		names[g.Name] = true
		if err := g.validate(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (g *Group) validate() error {
	var errs []error
	if !groupNameRegexp.MatchString(g.Name) {
		errs = append(errs, fmt.Errorf("invalid group name %q: must be lowercase words separated by dashes", g.Name))
	}
	if len(g.Commands)+len(g.Paths) == 0 {
		errs = append(errs, errors.New("has no commands and no paths"))
	}
	for _, c := range g.Commands {
		if err := validateCommand(c); err != nil {
			errs = append(errs, err)
		}
	}
	for _, p := range g.Paths {
		if err := validatePath(p); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("group %q: %w", g.Name, err)
	}
	return nil
}

// validateCommand checks a command: a file name, or a glob pattern of file
// names, with the syntax of [path.Match].
func validateCommand(c string) error {
	if c == "" || c == "." || c == ".." || strings.Contains(c, "/") {
		return fmt.Errorf("invalid command %q: must be a file name", c)
	}
	if _, err := path.Match(c, ""); err != nil {
		return fmt.Errorf("invalid command pattern %q: %w", c, err)
	}
	return nil
}

// validatePath checks a path: an absolute, clean path, or a glob pattern
// with the syntax of [path.Match], where "*" does not match "/".
func validatePath(p string) error {
	if !path.IsAbs(p) {
		return fmt.Errorf("invalid path %q: must be absolute", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("invalid path %q: must be clean, as %q", p, path.Clean(p))
	}
	if _, err := path.Match(p, ""); err != nil {
		return fmt.Errorf("invalid pattern %q: %w", p, err)
	}
	return nil
}

// isPattern reports if the path has glob characters.
func isPattern(p string) bool {
	return strings.ContainsAny(p, `*?[\`)
}

// Source is a deny list document, with its origin.
type Source struct {
	// Name says where the document comes from, for example a file name.
	Name string
	// Document is the content.
	Document *Document
}

// Selection chooses the groups of the sources. The result is: the groups
// that are not opt-in, plus Add, minus Skip. A name never selects another
// group, and the order of the names does not matter.
type Selection struct {
	// Add are the names of groups to deny, usually opt-in groups.
	Add []string
	// Skip are the names of groups not to deny.
	Skip []string
}

// SelectedGroup is a group of a source, and whether the selection denies it.
type SelectedGroup struct {
	Group

	// Source is the name of the source of the group.
	Source string
	// Selected is true when the deny list denies the paths of the group.
	Selected bool
}

// Select returns all the groups of the sources, in order, and whether the
// selection denies them. A group name must be unique across the sources, and
// each name of the selection must be a known group.
func Select(sources []Source, sel Selection) ([]SelectedGroup, error) {
	var errs []error
	add := map[string]bool{}
	for _, name := range sel.Add {
		add[name] = true
	}
	skip := map[string]bool{}
	for _, name := range sel.Skip {
		if add[name] {
			errs = append(errs, fmt.Errorf("group %q is both added and skipped", name))
		}
		skip[name] = true
	}

	var groups []SelectedGroup
	sourceOf := map[string]string{}
	for _, s := range sources {
		for _, g := range s.Document.Groups {
			if other, found := sourceOf[g.Name]; found {
				errs = append(errs, fmt.Errorf("group %q of %s is already defined by %s", g.Name, s.Name, other))
				continue
			}
			sourceOf[g.Name] = s.Name
			selected := (!g.OptIn || add[g.Name]) && !skip[g.Name]
			groups = append(groups, SelectedGroup{Group: g, Source: s.Name, Selected: selected})
		}
	}

	for _, name := range slices.Concat(sel.Add, sel.Skip) {
		if _, found := sourceOf[name]; !found {
			errs = append(errs, fmt.Errorf("unknown deny group %q", name))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return groups, nil
}

// Build returns the deny list of the sources: their ungrouped paths, and the
// entries of the groups that the selection denies.
func Build(sources []Source, sel Selection) (*DenyList, error) {
	groups, err := Select(sources, sel)
	if err != nil {
		return nil, err
	}
	d := &DenyList{}
	for _, s := range sources {
		for _, p := range s.Document.Paths {
			d.add(Entry{Pattern: p})
		}
	}
	for _, g := range groups {
		if !g.Selected {
			continue
		}
		for _, p := range g.Entries() {
			d.add(Entry{Pattern: p, Group: g.Name})
		}
	}
	return d, nil
}

// Entry is an entry of a deny list.
type Entry struct {
	// Pattern is the path or the glob pattern.
	Pattern string
	// Group is the name of the group of the entry, empty for an ungrouped
	// path.
	Group string
}

// DenyList is a list of paths and glob patterns. The zero value and nil deny
// nothing.
type DenyList struct {
	exact    map[string]Entry
	patterns []Entry
}

// add adds a valid entry. For an exact path, the first entry wins.
func (d *DenyList) add(e Entry) {
	if isPattern(e.Pattern) {
		d.patterns = append(d.patterns, e)
		return
	}
	if d.exact == nil {
		d.exact = map[string]Entry{}
	}
	if _, found := d.exact[e.Pattern]; !found {
		d.exact[e.Pattern] = e
	}
}

// Len returns the number of entries.
func (d *DenyList) Len() int {
	if d == nil {
		return 0
	}
	return len(d.exact) + len(d.patterns)
}

// Match returns the entry that denies the path, and true when the path is
// denied. An exact path wins over a pattern. The path is matched as written:
// symbolic links are not resolved.
func (d *DenyList) Match(p string) (Entry, bool) {
	if d == nil {
		return Entry{}, false
	}
	if e, found := d.exact[p]; found {
		return e, true
	}
	for _, e := range d.patterns {
		// The patterns are valid, see validatePath.
		if ok, _ := path.Match(e.Pattern, p); ok {
			return e, true
		}
	}
	return Entry{}, false
}

// Filter returns the paths that the list does not deny, and the ones that it
// denies, both in the order of paths.
func (d *DenyList) Filter(paths []string) ([]string, []string) {
	if d.Len() == 0 {
		return paths, nil
	}
	kept := make([]string, 0, len(paths))
	var denied []string
	for _, p := range paths {
		if _, ok := d.Match(p); ok {
			denied = append(denied, p)
		} else {
			kept = append(kept, p)
		}
	}
	return kept, denied
}
