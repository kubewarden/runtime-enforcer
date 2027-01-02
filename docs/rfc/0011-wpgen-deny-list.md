|              |                                                                    |
| ------------ | ------------------------------------------------------------------ |
| Feature Name | `wpgen`: deny list and `check --fix`                               |
| Start Date   | 2026-12-18                                                         |
| Category     | Tooling / Policy authoring                                         |
| RFC PR       | [#1102](https://github.com/kubewarden/runtime-enforcer/pull/1102)  |
| State        | **ACCEPTED**                                                       |

# Summary

[summary]: #summary

This RFC extends `wpgen`, the policy drafting tool of RFC 0010. It adds a
deny list: the executables that a policy must never allow, for example `curl`,
`nc` or `gcc`. The deny list is made of named groups. `wpgen` has built-in
groups, and users can choose which groups apply.

The drafts of `wpgen image` and `wpgen workload` leave the denied executables
out. `wpgen check` fails when a policy allows one. A new `--fix` flag of
`wpgen check` writes a corrected policy file. Users can also give their own
deny list files.

The work has three phases. Each phase is useful without the next one:

1. The deny list, with the built-in groups.
2. `wpgen check --fix`.
3. Deny list files.

# Motivation

[motivation]: #motivation

A draft of `wpgen` allows every program and script of the image. Most base
images contain tools that a production container almost never runs, but that
an attacker uses after a break-in. Examples are network tools such as `nc`,
downloaders such as `curl`, package managers, compilers and debuggers. Today, a
reviewer must find these paths and remove them from each draft by hand. A team
cannot say once "our policies never allow these tools", and CI cannot fail when
a policy allows one.

`wpgen check` already finds stale paths and symbolic links in a policy. But the
user must then edit the policy file by hand.

## Goals

- The drafts never allow the denied tools, and `wpgen check` fails when a
  policy allows one.
- The user does not edit the policy by hand to remove them.
- The user chooses the groups, and a team can write its own list once.

## Non-goals

- This RFC does not change the enforcer, the controller or the CRDs. The deny
  list only changes what `wpgen` writes and reports.
- The deny list is not a vulnerability scanner, and it is not a complete list
  of dangerous tools.
- This RFC does not add exceptions for one policy. See
  [Unresolved questions](#unresolved-questions).

## Examples / User Stories

[examples]: #examples

- As a developer, I want my drafts to leave out tools such as `curl` and `gcc`,
  so that I do not remove them by hand.
- As a security reviewer, I want CI to fail when a policy allows a denied
  tool, so that such a policy cannot merge.
- As a security reviewer, I want to fix a policy file with one command, so that
  it no longer allows denied or stale paths.
- As a platform operator, I want to deny the shells of my images, but allow
  `curl` for a health check, so that the deny list fits my workloads.
- As a security team, I want to write our own deny list file once, so that all
  the teams use the same list in CI.

The examples below show the interface that this RFC proposes.

```console
# Drafts leave out the denied executables, and the summary counts them.
$ wpgen image docker.io/curlimages/curl:8.11.1
...
2 executables were removed by the deny list: download-tools (1), os-package-managers (1).

# Check fails when the policy allows a denied path.
$ wpgen check ./policy.yaml --image ghcr.io/example/api:2.3.0
...
1 allowed path is in the deny list:
  main: /usr/bin/curl
Use 'wpgen check --fix' to remove them from the policy.
$ echo $?
1

# Choose the groups.
$ wpgen check ./policy.yaml --image ghcr.io/example/api:2.3.0 --skip-deny-group download-tools
$ wpgen workload ./deploy/app.yaml --deny-group shells,python > policies.yaml

# Fix a policy file. Without images, this removes only the denied paths.
$ wpgen check ./policy.yaml --fix --in-place
WorkloadPolicy "deploy-web" (namespace prod), container web: removed denied: /usr/bin/curl (group download-tools)

1 allowed path was fixed.

# With images, the fix also removes stale paths and resolves symbolic links.
$ wpgen check ./policy.yaml --image ghcr.io/example/app:1.0 --fix
```

# Detailed design

[design]: #detailed-design

## Groups

A group has a name, a description, commands, paths and an `optIn` mark:

- The name has lowercase words separated by dashes, for example
  `download-tools`. A name is unique.
- A command is a file name, or a glob pattern of file names. `wpgen` denies each
  command in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` and
  `/usr/local/sbin`.
- A path is an absolute path, or a glob pattern of paths. Glob patterns use the
  syntax of Go `path.Match`.
- A group with `optIn` is denied only when the user selects it.

Each group covers only its own entries. A group name never selects another
group, and there are no parent and child groups. So the user can compute the
result of the flags by hand. The built-in groups do not overlap, and a unit
test checks this.

`wpgen` matches paths as written, and it does not resolve symbolic links. The
enforcer reports real paths, and `check --fix` without images does not read any
image. As a result, the deny list cannot deny the applets of BusyBox. For
example, in an Alpine image `/usr/bin/wget` is a link to `/bin/busybox`, and the
enforcer reports `/bin/busybox`.

## Built-in groups

The built-in groups are a YAML file that `wpgen` embeds in the binary. `wpgen`
parses it with the same code as a user file.

The rule for the default is this: a group is on by default only when a
production container almost never runs its programs. These groups are on by
default: network tools, downloaders, remote access tools, package managers of
the operating system, compilers, debuggers, tools that run commands as another
user, tools that change namespaces or mounts, clients of container runtimes
and of Kubernetes, tools that change user accounts, and tools that schedule
commands.

These groups are opt-in, because many workloads run their programs in an
entrypoint or a probe: the shells, the interpreters (`python`, `ruby`, `perl`,
`node`, `php`) and the package managers of programming languages.

[Appendix A](#appendix-a-initial-built-in-groups) lists the initial content.
The content can change in a later release without a new RFC.

## Choose the groups

All the commands accept these flags:

| Flag                     | Description                                                   |
| ------------------------ | ------------------------------------------------------------- |
| `--deny-group`           | Also deny these groups. Comma-separated, can be repeated.     |
| `--skip-deny-group`      | Do not deny these groups. Comma-separated, can be repeated.   |
| `--no-builtin-deny-list` | Do not use the built-in groups.                               |
| `--deny-list`            | Phase 3. Deny list file with paths and groups. Can be repeated. |

The denied groups are the groups that are on by default, plus `--deny-group`,
minus `--skip-deny-group`. The order of the flags does not matter. `wpgen` stops
with an error when a name is in both flags, or when a name is not a known group.
With `--no-builtin-deny-list`, `wpgen` does not load the built-in groups, so
their names are unknown.

## Drafts, `check` and `deny-groups`

- `wpgen image` and `wpgen workload` leave the denied executables out of the
  drafts. The summary has a `DENIED` column, and a line that counts the removed
  executables of each group.
- `wpgen check` reports an allowed path of the deny list with the status
  `denied`, even if the image contains the file. The `NOTE` column names the
  group. The exit code is `1`. A denied executable that the policy does not
  allow stays `not allowed`. The JSON report has a `denied` list with the path,
  the matching entry and the group.
- `wpgen deny-groups` prints the known groups, and whether the flags deny them.
  With `-o yaml` or `-o json`, it writes the denied groups as a deny list
  document.

## `check --fix`

`--fix` writes a corrected policy file. It has two modes:

- Without `--workload` and `--image`, `wpgen` removes the denied paths. It does
  not read any image, so it needs no daemon and no network.
- With `--workload` or `--image`, `wpgen` runs the full check first. Then it
  removes the denied paths and the stale paths, and replaces each symbolic link
  with its real path. It replaces a link only when the real path is an
  executable in the image and is not in the deny list. Otherwise it removes the
  link. So a new check of the fixed policy finds no stale and no denied path.

The output goes to standard output. With `--in-place` (`-i`), `wpgen` replaces
the file, and it uses a temporary file and a rename, so that a failure does not
leave a half-written file. `--in-place` needs `--fix`, and it does not work with
standard input. The policy can come from standard input.

Without images, the file can contain more than one document, and `wpgen` fixes
each `WorkloadPolicy` and `WorkloadPolicyProposal`, also inside a `List`. A
`List` stays a `List`. With images, the file must contain exactly one policy,
as for a check without `--fix`. `wpgen` keeps the content of all the documents.
It writes the fields in alphabetical order, and it removes the comments.

When the fixed documents go to standard output, the check report goes to
standard error. After the fix, `wpgen` prints the changes of each container on
standard error. The exit code is `0` when `wpgen` writes the result.

## Deny list files

`--deny-list FILE` adds a file in YAML or JSON. The file has the format of the
built-in list:

```yaml
apiVersion: wpgen.kubewarden.io/v1alpha1
kind: DenyList
paths:                # always denied
  - /usr/sbin/*
groups:
  - name: app-tools
    description: Tools of the image that the application must not run.
    commands: [migrate]
  - name: app-debug
    optIn: true
    paths: [/opt/app/bin/debug]
```

- The top-level paths belong to no group, and `wpgen` always denies them.
- Unknown fields cause an error, so that a typo does not allow a path.
- A group name must be unique across the built-in list and all the files.
- The group flags also select the groups of the files.
- A path is denied if one of the denied groups, or one of the top-level paths,
  denies it.

To keep the same result in CI after an update of `wpgen`, a team freezes the
deny list: `wpgen deny-groups -o yaml > deny.yaml`, and then it runs the
commands with `--no-builtin-deny-list --deny-list deny.yaml`.

## Decisions for reviewers

[decisions]: #decisions-for-reviewers

The design makes three choices that need an agreement.

### D1: Are the built-in groups on by default?

`wpgen` is in the releases since v0.11.0. If the groups are on by default,
`wpgen check` fails on a policy that passed before, for example a policy that
allows `/usr/bin/curl`.

- Option a: on by default, in the drafts and in `check`. A deny list that CI
  does not enforce by default gives little protection. The flags
  `--skip-deny-group` and `--no-builtin-deny-list` are the way out, and the
  release notes explain the change. Under SemVer, version 0.x makes no promise
  of a stable interface.
- Option b: opt-in. Nothing changes for existing users, but most users get no
  protection.
- Option c: on by default in the drafts. In `check`, denied paths are warnings
  in the first release, and failures in the next one.

Recommendation: option a.

### D2: What does `--fix` change?

- Option a: the denied paths, the stale paths and the symbolic links. After the
  fix, `check` passes. A stale path can come from a volume, and `--fix` removes
  it, so the user must review the result.
- Option b: only the denied paths. The user fixes the stale paths by hand.

Recommendation: option a, because `check` already fails on the stale paths, so
`--fix` fixes what `check` reports.

### D3: Do deny list files belong in the first release?

After a release, `wpgen` must keep reading the file format. The format is
`v1alpha1`, so it can still change.

- Option a: keep phase 3 in this RFC. The team builds it after phases 1 and 2,
  when the first users give feedback.
- Option b: remove phase 3 from this RFC, and write a new RFC when users ask.

Recommendation: option a.

## Implementation plan

[plan]: #implementation-plan

Each pull request includes tests and the update of the `wpgen` documentation.

| PR | Phase | Content                                                                                       |
| -- | ----- | --------------------------------------------------------------------------------------------- |
| 1  | 1     | The `denylist` package, the built-in groups, the group flags, and the drafts.                 |
| 2  | 1     | The `denied` status of `check`, the exit code, the JSON report, and `wpgen deny-groups`.       |
| 3  | 2     | `check --fix` without images, with `--in-place`, multiple documents, `List` and standard input. |
| 4  | 2     | `check --fix` with images: stale paths and symbolic links.                                    |
| 5  | 3     | `--deny-list FILE`, and the freeze of the deny list.                                          |

A prototype of the whole feature exists. The maintainers can create an epic and
issues from this table, or change the split.

# Drawbacks

[drawbacks]: #drawbacks

- The behavior of `check` changes, as described in D1.
- The deny list matches paths as written. It cannot deny the applets of
  BusyBox, which are symbolic links.
- `wpgen` denies the commands of a group only in six standard directories. A
  tool in another directory, for example `/opt/tools/bin/curl`, is not denied
  by the built-in groups.
- The built-in groups need maintenance. A new release can add entries, and
  then `check` can fail on a policy that passed before. A team can freeze the
  deny list.
- `check --fix` rewrites the whole file. It removes the comments and sorts the
  fields.
- The deny list files add a public file format.

# Alternatives

[alternatives]: #alternatives

- Do nothing. Users keep removing the tools by hand, and CI cannot enforce a
  list.
- Enforce the deny list in the controller, as a check of every
  `WorkloadPolicy`. This is a larger change of the product. `wpgen` writes the
  policies, so it is the first place for the check.
- No built-in list, only user files. Each team must write its own list, and most
  users get no protection.
- A separate `wpgen prune` command to remove denied paths. We prefer
  `check --fix`: the user checks and fixes with the same command and flags.
- One flag with an expression, for example
  `--deny-groups=default,-download-tools,shells`. The order of the items then
  changes the result, and a leading `-` needs `=`, or the shell passes it as a
  flag. Separate flags have no order and no special syntax.
- Hierarchical group names, for example `interpreter/ruby`, where
  `interpreter` selects all its children. The result is hard to compute when a
  user adds a parent and skips a child. Flat groups avoid this problem.
- Write the fixed file in place by default, as many linters do. A mistake then
  destroys the original file. Standard output is the default, and `--in-place`
  is explicit.
- Resolve symbolic links before matching. `check --fix` without images cannot
  do it, and matching as written gives the same result in all the commands.

# Unresolved questions

[unresolved]: #unresolved-questions

- Exceptions for one policy. A policy can need one denied path, for example
  `/usr/bin/curl` for a health check. Today, the user skips the whole group. An
  annotation of the policy can allow one path.
- Exit code of `check --fix` with images. Today it is `0` when `wpgen` writes
  the result, even if a container of the workload has no rules in the policy.
  `--fix` cannot fix that problem, so the exit code can be `1`.
- The content of the built-in groups. The lists are a first guess, and the team
  updates them after the first users report false positives.

# Appendix A: initial built-in groups

This list is the initial content. It is not normative. `wpgen` denies each
command in the six directories of the [Groups](#groups) section. `gosu` and
`su-exec` are not in `privilege-escalation`, because the entrypoints of many
official images use them to drop privileges.

On by default:

| Group                  | Commands                                                                                              |
| ---------------------- | ----------------------------------------------------------------------------------------------------- |
| `network-tools`        | nc, ncat, netcat, nc.openbsd, nc.traditional, socat, telnet, nmap, masscan, tcpdump, tshark, ftp, tftp |
| `download-tools`       | curl, wget, aria2c                                                                                    |
| `remote-access`        | ssh, scp, sftp, sshd, rsh, rlogin, rsync                                                              |
| `os-package-managers`  | apt, apt-get, aptitude, dpkg, dpkg-deb, yum, dnf, microdnf, rpm, zypper, apk, pacman                  |
| `compilers`            | gcc, gcc-[0-9]\*, g++, g++-[0-9]\*, cc, c++, clang, clang-[0-9]\*, clang++, tcc, ld, as, make, cmake  |
| `debuggers`            | gdb, strace, ltrace, perf, bpftrace, bpftool                                                          |
| `privilege-escalation` | sudo, su, doas, pkexec, setcap, capsh, newgrp                                                         |
| `namespace-tools`      | nsenter, unshare, chroot, pivot_root, mount, umount, insmod, modprobe, rmmod, kmod                    |
| `container-clients`    | docker, ctr, crictl, nerdctl, podman, runc, kubectl                                                   |
| `account-management`   | useradd, userdel, usermod, adduser, deluser, groupadd, groupdel, groupmod, passwd, chpasswd, chage    |
| `scheduling`           | crontab, at, batch                                                                                    |

Opt-in:

| Group                       | Commands                                                                       |
| --------------------------- | ------------------------------------------------------------------------------ |
| `shells`                    | sh, bash, dash, ash, zsh, ksh, csh, tcsh, fish                                 |
| `python`                    | python, python2\*, python3\*                                                   |
| `ruby`                      | ruby, ruby[0-9]\*, irb                                                         |
| `perl`                      | perl, perl5\*                                                                  |
| `node`                      | node, nodejs, deno, bun                                                        |
| `php`                       | php, php[0-9]\*                                                                |
| `language-package-managers` | npm, npx, yarn, pnpm, pip, pip3\*, pipx, gem, bundle, bundler, composer, cargo |
