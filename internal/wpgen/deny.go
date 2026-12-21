package wpgen

import (
	"github.com/spf13/pflag"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

const (
	denyGroupFlag         = "deny-group"
	skipDenyGroupFlag     = "skip-deny-group"
	noBuiltinDenyListFlag = "no-builtin-deny-list"
)

// denyOptions are the flags that choose the deny list, shared by all the
// commands.
type denyOptions struct {
	DenyGroups     []string
	SkipDenyGroups []string
	NoBuiltin      bool
}

func (o *denyOptions) addFlags(flags *pflag.FlagSet) {
	flags.StringSliceVar(&o.DenyGroups, denyGroupFlag, nil,
		"Also deny the paths of these groups (comma-separated, can be repeated). See 'wpgen deny-groups'")
	flags.StringSliceVar(&o.SkipDenyGroups, skipDenyGroupFlag, nil,
		"Do not deny the paths of these groups (comma-separated, can be repeated)")
	flags.BoolVar(&o.NoBuiltin, noBuiltinDenyListFlag, false,
		"Do not use the built-in deny list")
}

// selection returns the selection of the groups given by the flags.
func (o *denyOptions) selection() denylist.Selection {
	return denylist.Selection{Add: o.DenyGroups, Skip: o.SkipDenyGroups}
}

// sources returns the built-in deny list, unless --no-builtin-deny-list is
// set.
func (o *denyOptions) sources() []denylist.Source {
	if o.NoBuiltin {
		return nil
	}
	return []denylist.Source{denylist.Builtin()}
}

// load returns the deny list of the selected groups.
func (o *denyOptions) load() (*denylist.DenyList, error) {
	return denylist.Build(o.sources(), o.selection())
}
