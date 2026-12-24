package wpgen

import (
	"context"
	"fmt"
	"slices"

	"github.com/spf13/pflag"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

const (
	denyListFlag          = "deny-list"
	denyGroupFlag         = "deny-group"
	skipDenyGroupFlag     = "skip-deny-group"
	noBuiltinDenyListFlag = "no-builtin-deny-list"
)

// denyOptions are the flags that choose the deny list, shared by all the
// commands.
type denyOptions struct {
	DenyListFiles  []string
	DenyGroups     []string
	SkipDenyGroups []string
	NoBuiltin      bool
}

func (o *denyOptions) addFlags(flags *pflag.FlagSet) {
	flags.StringArrayVar(&o.DenyListFiles, denyListFlag, nil,
		"File with paths, glob patterns and groups that a policy must never allow (can be repeated)")
	flags.StringSliceVar(&o.DenyGroups, denyGroupFlag, nil,
		"Also deny the paths of these groups (comma-separated, can be repeated). See 'wpgen deny-groups'")
	flags.StringSliceVar(&o.SkipDenyGroups, skipDenyGroupFlag, nil,
		"Do not deny the paths of these groups (comma-separated, can be repeated)")
	flags.BoolVar(&o.NoBuiltin, noBuiltinDenyListFlag, false,
		"Do not use the built-in deny list. Use only the files given with --"+denyListFlag)
}

func (o *denyOptions) validate() []error {
	if slices.Contains(o.DenyListFiles, stdinFile) {
		return []error{fmt.Errorf("--%s cannot read from standard input", denyListFlag)}
	}
	return nil
}

// selection returns the selection of the groups given by the flags.
func (o *denyOptions) selection() denylist.Selection {
	return denylist.Selection{Add: o.DenyGroups, Skip: o.SkipDenyGroups}
}

// sources returns the built-in deny list, unless --no-builtin-deny-list is
// set, and the deny list files.
func (o *denyOptions) sources(ctx context.Context) ([]denylist.Source, error) {
	var sources []denylist.Source
	if !o.NoBuiltin {
		sources = append(sources, denylist.Builtin())
	}
	for _, file := range o.DenyListFiles {
		d, err := loadDenyList(ctx, file)
		if err != nil {
			return nil, err
		}
		sources = append(sources, denylist.Source{Name: file, Document: d})
	}
	return sources, nil
}

// load returns the deny list of the selected groups.
func (o *denyOptions) load(ctx context.Context) (*denylist.DenyList, error) {
	sources, err := o.sources(ctx)
	if err != nil {
		return nil, err
	}
	return denylist.Build(sources, o.selection())
}

func loadDenyList(ctx context.Context, file string) (*denylist.Document, error) {
	r, err := openInput(ctx, file, nil)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	d, err := denylist.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("cannot read deny list %s: %w", file, err)
	}
	return d, nil
}
