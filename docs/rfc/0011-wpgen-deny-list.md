|              |                                                    |
| ------------ | -------------------------------------------------- |
| Feature Name | `wpgen`: deny list and `check --fix`               |
| Start Date   | 2026-12-18                                         |
| Category     | Tooling / Policy authoring                         |
| RFC PR       | [fill this in after opening PR]                    |
| State        | **ACCEPTED**                                       |

# Summary

[summary]: #summary

This RFC adds a deny list to `wpgen`, the policy drafting tool of RFC 0010.
The deny list contains the executables that a policy must never allow, for
example `curl`, `nc` or `gcc`. `wpgen` has a built-in deny list, made of named
groups. The drafts of `wpgen image` and `wpgen workload` leave the denied
executables out, and `wpgen check` fails when a policy allows one. A new
`--fix` flag of `wpgen check` removes the denied paths from a policy file.
When `check` reads the images, `--fix` also removes the stale paths and
replaces symbolic links with their real paths. A new `wpgen deny-groups`
command lists the groups.
Users can also give their own deny list files with `--deny-list`.

# Motivation

[motivation]: #motivation

A draft of `wpgen` allows every program and script of the image. Most base
images contain tools that a production container almost never runs, but that
an attacker uses after a break-in: network tools such as `nc`, downloaders
such as `curl`, package managers, compilers and debuggers. Today, a reviewer
must find these paths and remove them from each draft by hand. A team has no
way to say once "our policies never allow these tools", and to make CI fail
when a policy allows one.

`wpgen check` finds stale paths and symbolic links in a policy, but the user
must then edit the policy file by hand.

The expected outcome is:

- The drafts never allow the tools of the deny list.
- `wpgen check` fails when a policy allows a denied path, so that CI can stop
  the change.
- `wpgen check --fix` writes the corrected policy, so that the user does not
  edit the file by hand.
- The user can choose the groups of the deny list, for example to allow
  `curl` for a health check, or to also deny the shells.
- A team can write its own deny list once, and use it in all its policies.

## Examples / User Stories

[examples]: #examples

- As a developer, I want my drafts to leave out tools such as `curl` and
  `gcc`, so that I do not remove them by hand.
- As a security reviewer, I want CI to fail when a policy allows a denied
  tool, so that such a policy cannot merge.
- As a security reviewer, I want to fix a policy file with one command, so
  that it no longer allows denied or stale paths.
- As a platform operator, I want to deny the shells of my images, but allow
  `curl` for a health check, so that the deny list fits my workloads.
- As a security team, I want to write our own deny list file once, so that
  all the teams use the same list in CI.

### Drafts leave out the denied executables

```console
$ wpgen image docker.io/curlimages/curl:8.11.1
```

On standard error, the summary has a `DENIED` column, and a line that counts
the removed executables of each group:

```text
┌───────────┬──────────────────────────────────┬─────────────┬────────┬───────────────────┬───────────────┐
│ CONTAINER │ IMAGE                            │ EXECUTABLES │ DENIED │ SKIPPED LIBRARIES │ SKIPPED OTHER │
├───────────┼──────────────────────────────────┼─────────────┼────────┼───────────────────┼───────────────┤
│ main      │ docker.io/curlimages/curl:8.11.1 │          31 │      2 │                42 │             3 │
└───────────┴──────────────────────────────────┴─────────────┴────────┴───────────────────┴───────────────┘
2 executables were removed by the deny list: download-tools (1), os-package-managers (1).
```

### Check fails on a denied path

```console
$ wpgen check ./policy.yaml --image ghcr.io/example/api:2.3.0
Policy api (namespace prod)

┌───────────┬───────────────┬────────┬──────────────────────────────┐
│ CONTAINER │ PATH          │ STATUS │ NOTE                         │
├───────────┼───────────────┼────────┼──────────────────────────────┤
│    main   │ /usr/bin/curl │ denied │ in deny group download-tools │
│           │ /usr/bin/api  │ ok     │                              │
└───────────┴───────────────┴────────┴──────────────────────────────┘
...
1 allowed path is in the deny list:
  main: /usr/bin/curl
Use 'wpgen check --fix' to remove them from the policy.
$ echo $?
1
```

The `denied` status wins over all the other statuses: `check` reports the
path as `denied` even if the image contains the file.

### Choose the groups

```console
# Allow curl and wget, for example for a health check
$ wpgen check ./policy.yaml --image ghcr.io/example/api:2.3.0 --skip-deny-group download-tools

# Also deny the shells and the Python interpreters
$ wpgen workload ./deploy/app.yaml --deny-group shells,python > policies.yaml
```

### Fix a policy file

Without `--workload` and `--image`, `--fix` removes the denied paths and does
not read any image:

```console
$ wpgen check ./policy.yaml --fix > fixed.yaml

WorkloadPolicy "deploy-web" (namespace prod), container web: removed denied: /usr/bin/curl (group download-tools)

1 allowed path was fixed.
```

With `--workload` or `--image`, `--fix` also removes the stale paths and
replaces symbolic links with their real paths. `--in-place` writes the result
back to the file:

```console
$ wpgen check ./policy.yaml --image ghcr.io/example/app:1.0 --fix --in-place
...
WorkloadPolicy "deploy-app" (namespace prod), container main: removed denied: /usr/bin/curl (group download-tools); removed stale: /usr/bin/gone; resolved symlinks: /bin/sh -> /bin/busybox

3 allowed paths were fixed.
```

### List the groups

```console
$ wpgen deny-groups --deny-group shells --skip-deny-group download-tools
┌───────────────────┬────────┬─────────┬──────────┬────────────────────────────┬─────────────────────────────┐
│ GROUP             │ DENIED │ DEFAULT │ SOURCE   │ COMMANDS AND PATHS         │ DESCRIPTION                 │
├───────────────────┼────────┼─────────┼──────────┼────────────────────────────┼─────────────────────────────┤
│ network-tools     │ yes    │ on      │ built-in │ nc, ncat, netcat, ...      │ These tools can open ...    │
│ download-tools    │ no     │ on      │ built-in │ curl, wget, aria2c         │ These tools download ...    │
│ shells            │ yes    │ opt-in  │ built-in │ sh, bash, dash, ash, ...   │ Many entrypoints and ...    │
│ ...               │        │         │          │                            │                             │
└───────────────────┴────────┴─────────┴──────────┴────────────────────────────┴─────────────────────────────┘
```

### Use your own deny list file

```yaml
# deny.yaml
apiVersion: wpgen.kubewarden.io/v1alpha1
kind: DenyList
paths:                    # always denied, no group
  - /usr/local/bin/*.sh
groups:
  - name: app-maintenance
    description: Maintenance tools of our images, run only by humans.
    commands: [migrate, seed]
  - name: app-debug
    description: Debug helpers. Deny them in production only.
    optIn: true
    commands: [pprof, dlv]
```

```console
$ wpgen check ./policy.yaml --workload ./deploy/app.yaml --deny-list ./deny.yaml
```

# Detailed design

[design]: #detailed-design

## Overview

The feature changes `wpgen` in five places:

| Change                     | Description                                                        |
| -------------------------- | ------------------------------------------------------------------ |
| Built-in deny list         | Named groups of denied executables, embedded in the binary.        |
| Group flags                | All the commands accept flags that choose the groups.              |
| Drafts and `check`         | Drafts leave out the denied paths, `check` reports them and fails. |
| `check --fix`              | Writes the corrected policy file.                                  |
| `wpgen deny-groups`        | A new command that lists the groups.                               |
| Deny list files            | `--deny-list FILE` adds the paths and the groups of a file.        |

The code of the deny list is in the package `internal/wpgen/denylist`. Only
`wpgen` uses it.

## Groups

The deny list is made of groups. A group has:

- A name. The name has lowercase words separated by dashes, for example
  `download-tools`. A name is unique.
- A description.
- Commands: file names, or glob patterns of file names. `wpgen` denies each
  command in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` and
  `/usr/local/sbin`.
- Paths: absolute paths, or glob patterns of paths.
- An `optIn` mark. An opt-in group is denied only when the user selects it.

Commands and paths can be glob patterns with the syntax of Go `path.Match`. In
these patterns, `*` and `?` do not match `/`, and `[a-z]` matches a range of
characters.

Each group covers only its own entries. A group name never selects another
group. There are no parent and child groups. So, when a user skips a group,
exactly the paths of that group are no longer denied, and the user can
compute the result by hand.

`wpgen` matches paths as written and does not resolve symbolic links. The
enforcer reports real paths, and `check --fix` without images does not read
any image. As a result, the deny list cannot deny the applets of BusyBox. For
example, in an Alpine image `/usr/bin/wget` is a link to `/bin/busybox`, and
the enforcer reports `/bin/busybox`.

## Built-in deny list

The built-in deny list is the file `internal/wpgen/denylist/builtin.yaml`,
embedded in the binary with `go:embed`. `wpgen` parses it with the same code
as a user file. A unit test makes sure that the file is valid, that each
group has a description, and that no path is in two groups. The test also
makes sure that no pattern of one group matches an entry of another group.

The groups that are on by default contain programs that a production
container almost never runs:

| Group                  | Commands                                                                                          |
| ---------------------- | ------------------------------------------------------------------------------------------------- |
| `network-tools`        | nc, ncat, netcat, nc.openbsd, nc.traditional, socat, telnet, nmap, masscan, tcpdump, tshark, ftp, tftp |
| `download-tools`       | curl, wget, aria2c                                                                                |
| `remote-access`        | ssh, scp, sftp, sshd, rsh, rlogin, rsync                                                          |
| `os-package-managers`  | apt, apt-get, aptitude, dpkg, dpkg-deb, yum, dnf, microdnf, rpm, zypper, apk, pacman              |
| `compilers`            | gcc, gcc-[0-9]\*, g++, g++-[0-9]\*, cc, c++, clang, clang-[0-9]\*, clang++, tcc, ld, as, make, cmake |
| `debuggers`            | gdb, strace, ltrace, perf, bpftrace, bpftool                                                      |
| `privilege-escalation` | sudo, su, doas, pkexec, setcap, capsh, newgrp                                                     |
| `namespace-tools`      | nsenter, unshare, chroot, pivot_root, mount, umount, insmod, modprobe, rmmod, kmod                |
| `container-clients`    | docker, ctr, crictl, nerdctl, podman, runc, kubectl                                               |
| `account-management`   | useradd, userdel, usermod, adduser, deluser, groupadd, groupdel, groupmod, passwd, chpasswd, chage |
| `scheduling`           | crontab, at, batch                                                                                |

`gosu` and `su-exec` are not in `privilege-escalation`, because the
entrypoints of many official images use them to drop privileges.

The opt-in groups contain programs that many workloads run, for example an
entrypoint script, `npm start`, or `bundle exec rails`:

| Group                       | Commands                                                                   |
| --------------------------- | -------------------------------------------------------------------------- |
| `shells`                    | sh, bash, dash, ash, zsh, ksh, csh, tcsh, fish                             |
| `python`                    | python, python2\*, python3\*                                               |
| `ruby`                      | ruby, ruby[0-9]\*, irb                                                     |
| `perl`                      | perl, perl5\*                                                              |
| `node`                      | node, nodejs, deno, bun                                                    |
| `php`                       | php, php[0-9]\*                                                            |
| `language-package-managers` | npm, npx, yarn, pnpm, pip, pip3\*, pipx, gem, bundle, bundler, composer, cargo |

## Choose the groups

All the commands accept these flags:

| Flag                     | Default | Description                                                        |
| ------------------------ | ------- | ------------------------------------------------------------------ |
| `--deny-group`           | none    | Also deny these groups. Comma-separated, can be repeated.          |
| `--skip-deny-group`      | none    | Do not deny these groups. Comma-separated, can be repeated.        |
| `--no-builtin-deny-list` | `false` | Do not use the built-in groups.                                    |
| `--deny-list`            | none    | Deny list file with paths and groups. Can be repeated.             |

The denied groups are the groups that are on by default, plus `--deny-group`,
minus `--skip-deny-group`. The order of the flags does not matter.
`wpgen` stops with an error in these cases:

- A name is in both `--deny-group` and `--skip-deny-group`.
- A name is not a known group.

With `--no-builtin-deny-list`, `wpgen` does not load the built-in groups at
all. Their names become unknown, so `--deny-group shells` is an error with
this flag.

The flag names are singular, as `--image-src`, and the flags accept
comma-separated values, so that both `--deny-group shells --deny-group python`
and `--deny-group shells,python` work.

## Drafts

`wpgen image` and `wpgen workload` leave the denied executables out of the
drafts. The summary table has a `DENIED` column. A line below the table
counts the removed executables of each group, for example
`2 executables were removed by the deny list: download-tools (1), network-tools (1).`
The paths of a file that belong to no group are counted as `ungrouped paths`.

## Check

`wpgen check` reports each allowed path of the deny list with the status
`denied`. The status wins over the other statuses, even if the image contains
the file. The `NOTE` column names the group, for example
`in deny group download-tools`.
For an entry of a file that belongs to no group, the note shows the matching
entry, for example `in the deny list as /usr/sbin/*`.

A denied executable of the image that the policy does not allow stays
`not allowed`. This is the expected state.

The summary table has a `DENIED` column. In the JSON report, each container
has a `denied` list. Each item has the `path`, the matching `entry`, and the
`group` when the entry has one:

```json
"denied": [
  {"path": "/usr/bin/curl", "entry": "/usr/bin/curl", "group": "download-tools"}
]
```

The exit code is `1` when an allowed path is denied. The verdict on standard
error lists the denied paths of each container, and tells the user to run
`wpgen check --fix`. When the check passes, the verdict is
`No allowed path is stale or denied.`

## Fix a policy with `check --fix`

`--fix` writes a corrected policy file. It has two modes:

- Offline mode, without `--workload` and `--image`. `wpgen` removes the
  denied paths. It does not read any image, so it does not need a daemon or
  network access. In this mode, `--workload` and `--image` are not required.
- Image mode, with `--workload` or `--image`. `wpgen` first runs the full
  check. Then it removes the denied paths and the stale paths, and replaces
  each symbolic link with its real path in the image. `wpgen` replaces a link
  only when the real path is an executable in the image and is not in the
  deny list. Otherwise it removes the link, and the summary says why. So a new
  check of the fixed policy finds no stale path and no denied path.

Flags of `wpgen check` for this feature:

| Flag               | Default | Description                                                      |
| ------------------ | ------- | ---------------------------------------------------------------- |
| `--fix`            | `false` | Fix the policy: remove denied and stale paths, resolve links.    |
| `--in-place`, `-i` | `false` | Write the result back to POLICY_FILE. Needs `--fix`.             |

The policy file can come from standard input. `wpgen` reads the file once, and
uses the same text for the check and for the fix.

The input file can contain more than one document. A `List` counts as one
document that has many items. In offline mode, `wpgen` fixes each
`WorkloadPolicy` and `WorkloadPolicyProposal` of the file, also when the policy
is an item of a `List`. In image mode, the file must contain exactly one
policy, as for a check without `--fix`. In both modes, a proposal stays a
proposal, and a `List` stays a `List`, with its metadata and its other items.
A file without a policy is an error.

`wpgen` keeps the content of all the documents. It writes their fields in
alphabetical order, and it removes the comments of the file.

The output goes to standard output by default. With `--in-place`, `wpgen`
writes the result back to POLICY_FILE. It writes a temporary file in the same
directory, with the mode of the original file, and renames it, so that a
failure does not leave a half-written file. `wpgen` stops with an error in
these cases:

- `--in-place` without `--fix`.
- `--in-place` when POLICY_FILE is `-` (standard input).

The `-o` flag selects the format of the fixed documents: `table` and `yaml`
write YAML, and `json` writes JSON. Without `--fix`, `-o` accepts only
`table` and `json`, as before.

When the fixed documents go to standard output, the check report goes to
standard error, so that `wpgen check ./p.yaml --fix > fixed.yaml` writes a
clean file. After the fix, `wpgen` prints on standard error the changes of
each container, and the total number of fixed paths.

With `--fix`, the exit code is `0` when `wpgen` writes the result. It is `1`
only when the command fails, for example on an invalid file.

## The `deny-groups` command

`wpgen deny-groups` accepts the group flags of the other commands. It prints a
table with all the known groups. The columns are the name, whether the flags
deny the group, whether the group is on by default or opt-in, the source of
the group, its commands and paths, and its description.

With `-o yaml` or `-o json`, `wpgen` writes the denied groups and paths as a
deny list document. In this document, no group is opt-in, because the
document lists only the denied groups.

## Deny list files

`--deny-list FILE` adds a deny list file. The flag can be repeated. The file
has the format of the built-in list, in YAML or JSON:

```yaml
apiVersion: wpgen.kubewarden.io/v1alpha1
kind: DenyList
paths:               # always denied
  - /usr/sbin/*
groups:
  - name: app-tools
    description: Tools of the image that the application must not run.
    commands: [migrate]
  - name: app-debug
    optIn: true
    paths: [/opt/app/bin/debug]
```

The rules are:

- The paths at the top level belong to no group. `wpgen` always denies them.
- Unknown fields cause an error, so that a typo does not allow a path.
- A group name must be unique across the built-in list and all the files.
  For example, a file group named `shells` is an error.
- `--deny-group` and `--skip-deny-group` also select the groups of the files.
- A path is denied if one of the denied groups or files denies it.
- With `--no-builtin-deny-list`, `wpgen` uses only the files.
- A file cannot come from standard input.

The `SOURCE` column of `wpgen deny-groups` shows the file of each group.

## Freeze the deny list

The built-in list is part of the binary, so a CI job does not depend on files
on the host. But a new version of `wpgen` can add entries, and then `check`
can fail on a policy that passed before. To prevent this, a team freezes the
deny list:

```console
$ wpgen deny-groups -o yaml --deny-group shells > deny.yaml
$ wpgen check ./policy.yaml --workload ./deploy/app.yaml --no-builtin-deny-list --deny-list ./deny.yaml
```

The file contains the denied groups as groups that are not opt-in. With
`--no-builtin-deny-list`, their names do not conflict with the built-in
groups.

# Drawbacks

[drawbacks]: #drawbacks

- The behavior of `check` changes. A policy that allowed `/usr/bin/curl`
  passed before, and now fails. Users must fix the policy, or skip the group.
- The deny list matches paths as written. It cannot deny the applets of
  BusyBox, which are symbolic links to `/bin/busybox`.
- `wpgen` denies the commands of a group only in six standard directories. A
  tool in another directory, for example `/opt/tools/bin/curl`, is not
  denied by the built-in groups.
- A new version of `wpgen` can change the built-in groups, and then the result
  of `check`.
  Teams that need a stable result must freeze the deny list in a file.
- `check --fix` rewrites the whole file. It removes the comments and changes
  the order of the fields.
- In image mode, `check --fix` removes every stale path. A path that comes from
  a volume, and not from the image, is also stale, so `--fix` removes it. The
  user must review the result before applying it.

# Alternatives

[alternatives]: #alternatives

- No built-in list, only user files. Each team must then write its own list,
  and most users get no protection by default.
- A separate `wpgen prune` command to remove denied paths. An earlier version
  of this design had it. It was replaced by `check --fix`, so that the user
  checks and fixes a policy with the same command and the same flags.
- One flag with an expression, for example
  `--deny-groups=default,-download-tools,shells`. With an expression, the
  order of the items changes the result. A leading `-` needs `=`, or the shell
  passes it as a flag. Separate flags have no order and no special syntax.
- Hierarchical group names, for example `interpreter/ruby`, where
  `interpreter` selects all its children. This makes the result hard to
  compute when a user adds a parent and skips a child. Flat groups do not
  have this problem.
- `--no-builtin-deny-list` that keeps the groups that `--deny-group` names.
  With this rule, a frozen file conflicts with the built-in group names that
  it comes from. Removing the built-in list completely is simpler.
- Write the fixed file in place by default, as many linters do. A mistake
  then destroys the original file. Standard output is the default, and
  `--in-place` is explicit.
- Resolve symbolic links before matching. `check --fix` without images does
  not read any image, so `wpgen` cannot resolve links there. Matching as
  written gives the same result in all the commands.
- Replace every symbolic link with its real path, as the note of `check`
  suggests. The real path can be a file that is not an executable, or a path
  of the deny list. The fixed policy then fails the next check. `--fix`
  replaces a link only when the new path is valid.
- Enforce the deny list in the controller or in an admission webhook. This is
  a larger change of the product. `wpgen` is the tool that writes policies, so
  it is the first place for the check.

# Unresolved questions

[unresolved]: #unresolved-questions

- Exceptions for one policy. A policy can need one denied path, for example
  `/usr/bin/curl` for a health check. Today, the user skips the whole group.
  An annotation of the policy can allow one path.
- Content of the built-in groups. The lists are a first guess. The team
  updates them after the first users report false positives.
- Exit code of `check --fix` in image mode. Today it is `0` when the fix is
  written, even if a container of the workload has no rules in the policy.
  `--fix` cannot fix that problem. The exit code can be `1` in that case.
