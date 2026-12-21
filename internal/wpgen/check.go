package wpgen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/kubewarden/runtime-enforcer/api/v1alpha1"
	"github.com/kubewarden/runtime-enforcer/internal/policydraft"
	"github.com/kubewarden/runtime-enforcer/internal/wpgen/denylist"
)

const (
	workloadFlag       = "workload"
	imageFlag          = "image"
	containerNameFlag  = "container-name"
	listNotAllowedFlag = "list-not-allowed"
	fixFlag            = "fix"
	inPlaceFlag        = "in-place"

	outputTable = "table"
	outputJSON  = "json"
	outputYAML  = "yaml"
)

type checkOptions struct {
	scanOptions

	Workload       string
	Image          string
	ContainerName  string
	Output         string
	ListNotAllowed bool
	Fix            bool
	InPlace        bool
}

func newCheckCmd(g *globalOptions) *cobra.Command {
	opts := &checkOptions{}

	cmd := &cobra.Command{
		Use:   "check POLICY_FILE [--workload FILE | --image IMAGE] [flags]",
		Short: "Compare a WorkloadPolicy with the images of a workload or check it against the deny list",
		Long: `Compare a WorkloadPolicy with the images of a workload or check it against the deny list.

POLICY_FILE has one or more YAML or JSON documents. Use "-" to read from
standard input.

When given --workload or --image, wpgen compares the policy with the container
images. For each container of the policy, wpgen lists the allowed paths that are
not executables in the image, and counts the executables of the image that the
policy does not allow. A learned policy usually does not allow most of the
executables of the image, so this count is not a problem. Use
--list-not-allowed to list them.

When an allowed path is a symbolic link in the image, wpgen shows its real
path. The enforcer reports the real path, so the policy must allow it.

The exit code is 1 when at least one allowed path is not an executable in
the image. This happens after an image update that removes a file.

The exit code is also 1 when an allowed path matches the deny list, even if
the image contains the file. The deny list has the built-in groups that are
on by default, and the files given with --deny-list. Run "wpgen deny-groups"
to see the groups.

The exit code is also 1 when a container of the workload has no rules in the
policy, for example a new container. The enforcer does not protect such a
container.

With --fix, wpgen fixes the policy file. It removes the denied paths.
Without --workload and --image, this is all that wpgen does, and it does not
read container images. With --workload or --image, wpgen also removes the
stale paths and replaces each symbolic link with its real path. It replaces a
link only when the real path is an executable in the image and is not in the
deny list. Otherwise it removes the link.

By default, --fix writes the fixed documents to standard output. To overwrite
POLICY_FILE, use --in-place. wpgen keeps the content of all the documents,
and the items of a List stay in their List. It writes the fields in
alphabetical order and removes the comments.

The report goes to standard output (or standard error when --fix writes fixed
documents to standard output), as a table or as JSON. Other messages go to
standard error. The last lines on standard error are the verdict.`,
		Example: `  # Compare a policy with the images of a Deployment
  wpgen check ./policy.yaml --workload ./deploy/nginx.yaml

  # Compare a policy with a single image
  wpgen check ./policy.yaml --image ghcr.io/example/api:2.3.0 --container-name api

  # Check and remove denied paths from a policy file without reading images
  wpgen check ./policy.yaml --fix --in-place

  # Compare with images, fix denied and stale paths, and resolve symlinks in place
  wpgen check ./policy.yaml --workload ./deploy/nginx.yaml --fix --in-place

  # Also fail when the policy allows a shell, but allow curl and wget
  wpgen check ./policy.yaml --workload ./deploy/nginx.yaml --deny-group shells --skip-deny-group download-tools

  # Also fail when the policy allows a path of your own deny list
  wpgen check ./policy.yaml --workload ./deploy/nginx.yaml --deny-list ./deny.yaml

  # Write the report as JSON, with the executables that the policy does not allow
  wpgen check ./policy.yaml --workload ./deploy/nginx.yaml -o json --list-not-allowed`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheck(cmd.Context(), args[0], opts, cmd.InOrStdin(),
				g.streams(cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.Workload, workloadFlag, "",
		`File with the workload that uses the policy ("-" for standard input)`)
	flags.StringVar(&opts.Image, imageFlag, "",
		"Image of one container of the policy")
	flags.StringVar(&opts.ContainerName, containerNameFlag, "",
		"Container of the policy that runs --image (default: the only container of the policy)")
	flags.StringVarP(&opts.Output, "output", "o", outputTable,
		fmt.Sprintf("Report format (%s, %s or %s)", outputTable, outputJSON, outputYAML))
	flags.BoolVar(&opts.ListNotAllowed, listNotAllowedFlag, false,
		"List the executables of the image that the policy does not allow, not only their number")
	flags.BoolVar(&opts.Fix, fixFlag, false,
		"Fix the policy by removing denied and stale paths and resolving symbolic links")
	flags.BoolVarP(&opts.InPlace, inPlaceFlag, "i", false,
		"Write the fixed result back to POLICY_FILE instead of standard output (requires --fix)")
	opts.addFlags(flags)

	cmd.MarkFlagsMutuallyExclusive(workloadFlag, imageFlag)

	return cmd
}

func (o *checkOptions) validate(policyFile string) error {
	errs := o.scanOptions.validate()
	if o.InPlace && !o.Fix {
		errs = append(errs, fmt.Errorf("--%s requires --%s", inPlaceFlag, fixFlag))
	}
	if o.InPlace && policyFile == stdinFile {
		errs = append(errs, fmt.Errorf("--%s cannot write to standard input", inPlaceFlag))
	}
	if !o.Fix && o.Workload == "" && o.Image == "" {
		errs = append(errs, fmt.Errorf("at least one of --%s or --%s is required (or use --%s)",
			workloadFlag, imageFlag, fixFlag))
	}
	if o.ContainerName != "" && o.Image == "" {
		errs = append(errs, fmt.Errorf("--%s needs --%s", containerNameFlag, imageFlag))
	}
	if policyFile == stdinFile && o.Workload == stdinFile {
		errs = append(errs, errors.New("the policy and the workload cannot both come from standard input"))
	}
	if o.Fix {
		if o.Output != outputTable && o.Output != outputJSON && o.Output != outputYAML {
			errs = append(errs, fmt.Errorf("invalid output format %q: must be %q, %q or %q",
				o.Output, outputTable, outputJSON, outputYAML))
		}
	} else {
		if o.Output != outputTable && o.Output != outputJSON {
			errs = append(errs, fmt.Errorf("invalid output format %q: must be %q or %q",
				o.Output, outputTable, outputJSON))
		}
	}
	return errors.Join(errs...)
}

func runCheck(
	ctx context.Context,
	policyFile string,
	opts *checkOptions,
	stdin io.Reader,
	s streams,
) error {
	if err := opts.validate(policyFile); err != nil {
		return err
	}

	deny, err := opts.load(ctx)
	if err != nil {
		return err
	}

	// Read the policy once. Standard input cannot be read again, and the fix
	// must change the same text that the check examined.
	data, err := readInput(ctx, policyFile, stdin)
	if err != nil {
		return err
	}

	if opts.Workload == "" && opts.Image == "" {
		return runOfflineCheck(policyFile, data, opts, s, deny)
	}

	return runOnlineCheck(ctx, policyFile, data, opts, stdin, s, deny)
}

func runOnlineCheck(
	ctx context.Context,
	policyFile string,
	data []byte,
	opts *checkOptions,
	stdin io.Reader,
	s streams,
	deny *denylist.DenyList,
) error {
	policy, err := readPolicy(policyFile, data, s.err)
	if err != nil {
		return err
	}

	containers, match, err := selectContainersToCheck(ctx, policy, opts, stdin, s.err)
	if err != nil {
		return err
	}

	result := &checkResult{workloadMatch: match, Policy: policy, DenyList: deny.Len() > 0}
	printMismatches(s.err, s.errPainter, result)

	if result.Containers, err = checkContainers(ctx, containers, &opts.scanOptions, deny, s.err); err != nil {
		return err
	}

	if err = renderCheckOutput(opts, s, result); err != nil {
		return err
	}

	if opts.Fix {
		return applyOnlineFix(policyFile, data, opts, s, deny, result)
	}

	return printVerdict(s.err, s.errPainter, result)
}

func selectContainersToCheck(
	ctx context.Context,
	policy *v1alpha1.WorkloadPolicy,
	opts *checkOptions,
	stdin io.Reader,
	stderr io.Writer,
) ([]checkedContainer, workloadMatch, error) {
	if opts.Image != "" {
		c, err := imageContainers(policy, opts.Image, opts.ContainerName)
		return c, workloadMatch{}, err
	}
	return workloadContainers(ctx, policy, opts.Workload, stdin, stderr)
}

func renderCheckOutput(opts *checkOptions, s streams, result *checkResult) error {
	reportDest := s.out
	reportPainter := s.outPainter
	if opts.Fix && !opts.InPlace {
		reportDest = s.err
		reportPainter = s.errPainter
	}

	if opts.Output == outputJSON {
		return renderCheckJSON(reportDest, result, opts.ListNotAllowed)
	}
	return renderCheckTable(reportDest, reportPainter, result, opts.ListNotAllowed)
}

func applyOnlineFix(
	policyFile string,
	data []byte,
	opts *checkOptions,
	s streams,
	deny *denylist.DenyList,
	result *checkResult,
) error {
	resultsByContainer := make(map[string]containerReport, len(result.Containers))
	for _, cr := range result.Containers {
		resultsByContainer[cr.Name] = cr
	}
	format := opts.Output
	if format == outputTable {
		format = outputYAML
	}
	fixed, err := fixPolicyFile(policyFile, data, s.out, format, opts.InPlace, deny, resultsByContainer)
	if err != nil {
		return err
	}
	printFixSummary(s.err, s.errPainter, fixed)
	return nil
}

func runOfflineCheck(
	policyFile string,
	data []byte,
	opts *checkOptions,
	s streams,
	deny *denylist.DenyList,
) error {
	format := opts.Output
	if format == outputTable {
		format = outputYAML
	}
	fixed, err := fixPolicyFile(policyFile, data, s.out, format, opts.InPlace, deny, nil)
	if err != nil {
		return err
	}
	printFixSummary(s.err, s.errPainter, fixed)
	return nil
}

// readPolicy decodes the one policy of the data. The file is the name of the
// input, for the messages.
func readPolicy(file string, data []byte, stderr io.Writer) (*v1alpha1.WorkloadPolicy, error) {
	policies, skipped, err := policydraft.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", file, err)
	}
	for _, s := range skipped {
		fmt.Fprintf(stderr, "Skipping %s %q (%s): not a policy\n", s.Kind, s.Name, s.APIVersion)
	}
	if len(policies) != 1 {
		return nil, fmt.Errorf("%s must have exactly one WorkloadPolicy or WorkloadPolicyProposal, found %d",
			file, len(policies))
	}
	return policies[0], nil
}

// workloadContainers returns the containers that are both in the policy and
// in the one workload of the file, and the match of the containers of both.
func workloadContainers(
	ctx context.Context,
	policy *v1alpha1.WorkloadPolicy,
	file string,
	stdin io.Reader,
	stderr io.Writer,
) ([]checkedContainer, workloadMatch, error) {
	workloads, err := readWorkloads(ctx, file, stdin, stderr)
	if err != nil {
		return nil, workloadMatch{}, err
	}
	if len(workloads) != 1 {
		names := make([]string, 0, len(workloads))
		for _, w := range workloads {
			names = append(names, fmt.Sprintf("%s %q", w.Kind, w.Name))
		}
		return nil, workloadMatch{}, fmt.Errorf("%s must have exactly one workload, found %s",
			file, strings.Join(names, ", "))
	}
	return matchContainers(policy, workloads[0])
}
