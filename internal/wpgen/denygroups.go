package wpgen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

const (
	entriesMaxWidth     = 50
	descriptionMaxWidth = 40
)

type denyGroupsOptions struct {
	denyOptions

	Output string
}

func newDenyGroupsCmd(g *globalOptions) *cobra.Command {
	opts := &denyGroupsOptions{}

	cmd := &cobra.Command{
		Use:   "deny-groups",
		Short: "List the groups of the deny list",
		Long: `List the groups of the deny list.

The deny list has the paths that a policy must never allow. wpgen image and
wpgen workload leave them out of the drafts, wpgen check fails when a policy
allows them, and wpgen check --fix removes them from policies.

The deny list contains groups. Each group has a unique name and its own
paths. If you select or skip a group, the other groups do not change. wpgen
has built-in groups, and most of them are on by default. The opt-in groups
contain programs that many workloads run, for example shells and
interpreters. All the commands accept the same flags to choose the groups:

  --deny-group             also deny these groups, for example opt-in groups
  --skip-deny-group        do not deny these groups
  --deny-list              add the paths and the groups of a file
  --no-builtin-deny-list   do not use the built-in groups at all

The denied groups are the groups that are on by default, plus --deny-group,
minus --skip-deny-group. The order of the flags does not matter.

wpgen denies the commands of a group in /bin, /sbin, /usr/bin, /usr/sbin,
/usr/local/bin and /usr/local/sbin. It matches paths as written and does not
resolve symbolic links.

The table shows all the groups, and whether the flags deny them. With -o yaml
or -o json, wpgen writes the denied groups and paths as a deny list file. To
keep the same deny list when you update wpgen, use this file with
--no-builtin-deny-list and --deny-list.`,
		Example: `  # List the groups
  wpgen deny-groups

  # Show which groups a selection denies
  wpgen deny-groups --deny-group shells,python --skip-deny-group download-tools

  # Freeze the deny list in a file, and use it in CI
  wpgen deny-groups -o yaml > deny.yaml
  wpgen check ./policy.yaml --workload ./deploy/nginx.yaml --no-builtin-deny-list --deny-list ./deny.yaml`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDenyGroups(cmd.Context(), opts, g.streams(cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}

	flags := cmd.Flags()
	opts.addFlags(flags)
	flags.StringVarP(&opts.Output, "output", "o", outputTable,
		fmt.Sprintf("Output format (%s, %s or %s)", outputTable, outputYAML, outputJSON))

	return cmd
}

func (o *denyGroupsOptions) validate() error {
	errs := o.denyOptions.validate()
	switch o.Output {
	case outputTable, outputYAML, outputJSON:
	default:
		errs = append(errs, fmt.Errorf("invalid output format %q: must be %q, %q or %q",
			o.Output, outputTable, outputYAML, outputJSON))
	}
	return errors.Join(errs...)
}

func runDenyGroups(ctx context.Context, opts *denyGroupsOptions, s streams) error {
	if err := opts.validate(); err != nil {
		return err
	}
	sources, err := opts.sources(ctx)
	if err != nil {
		return err
	}
	groups, err := denylist.Select(sources, opts.selection())
	if err != nil {
		return err
	}

	s.separate()
	if opts.Output == outputTable {
		return renderDenyGroupsTable(s.out, s.outPainter, groups)
	}
	return renderDenyListDocument(s.out, opts.Output, sources, groups)
}

func renderDenyGroupsTable(out io.Writer, p painter, groups []denylist.SelectedGroup) error {
	w := &stickyWriter{w: out}

	const (
		entries     = "Commands and paths"
		description = "Description"
	)
	t := newTable(table.Row{"Group", "Denied", "Default", "Source", entries, description},
		table.ColumnConfig{Name: entries, WidthMax: entriesMaxWidth, WidthMaxEnforcer: text.WrapSoft},
		table.ColumnConfig{Name: description, WidthMax: descriptionMaxWidth, WidthMaxEnforcer: text.WrapSoft},
	)
	for _, g := range groups {
		denied := "no"
		if g.Selected {
			denied = p.strong("yes")
		}
		byDefault := "on"
		if g.OptIn {
			byDefault = "opt-in"
		}
		t.AppendRow(table.Row{
			g.Name, denied, byDefault, g.Source,
			strings.Join(append(append([]string{}, g.Commands...), g.Paths...), ", "),
			g.Description,
		})
	}
	renderTable(w, t)

	if w.err != nil {
		return fmt.Errorf("cannot write the deny groups: %w", w.err)
	}
	return nil
}

// renderDenyListDocument writes the denied groups and the ungrouped paths as
// a deny list document. The groups are not opt-in in the document, so that
// the document denies them when it is used with --deny-list.
func renderDenyListDocument(
	out io.Writer,
	format string,
	sources []denylist.Source,
	groups []denylist.SelectedGroup,
) error {
	selected := make([]denylist.Group, 0, len(groups))
	for _, g := range groups {
		if g.Selected {
			group := g.Group
			group.OptIn = false
			selected = append(selected, group)
		}
	}
	doc := denylist.NewDocument(selected)
	for _, s := range sources {
		doc.Paths = append(doc.Paths, s.Document.Paths...)
	}

	var (
		data []byte
		err  error
	)
	if format == outputJSON {
		data, err = json.MarshalIndent(doc, "", "  ")
		data = append(data, '\n')
	} else {
		data, err = yaml.Marshal(doc)
	}
	if err != nil {
		return fmt.Errorf("cannot encode the deny list: %w", err)
	}
	if _, err = out.Write(data); err != nil {
		return fmt.Errorf("cannot write the deny list: %w", err)
	}
	return nil
}
