# Recognizing programs: design

How `phoenix-local` tells which coding agent is asking, without a token file. For
using it, see [the local service](local-service.md). This page is for people who
change or review it.

## Two processes, one program

| | Service (`phoenix-local run`) | Looker (`phoenix-local look`) |
|---|---|---|
| Talks to | callers, the Phoenix server | only the service |
| Login | `phoenix-local` | a throwaway one systemd makes (`DynamicUser`) |
| Permission | none | `CAP_SYS_PTRACE`, less what it takes from itself |
| Holds | the machine's key | nothing |

Not one process, because Linux has no smaller permission for seeing the program
and folder of another login's process than `CAP_SYS_PTRACE`, and that permission
also reads every process's memory. The part that parses what callers send must
not have it. What keeps the looker itself out of other processes' memory is the filter
below: with the permission alone, `process_vm_readv` reads it. A login of its own that
is not root is a second, weaker layer. It closes only the files `/proc/<pid>/mem` and
`environ`, which belong to the other login.

**What the looker can do.** Before it reads its first question it takes from itself, for
good and in all threads, every system call but about forty
(`internal/looker/lock.go`). What is left can *refer* to a file (`openat` with
`O_PATH`) and read a link, but not open a file to read or write it, connect, start a
program, trace, or read memory. That matters because its permission also
lets it follow `/proc/<pid>/root` into any process's files, past whatever sandbox
systemd puts around it. The one file it reads is process 1's list of mounts, opened
before. So broken into, it can tell where programs and
folders are, and of any path that it can name whether it exists, its size, owner and
times, and where a link leads. It cannot list a folder or read a file.

It can start threads, but no process: `clone` is allowed for a thread only. `clone3`
does the same work, but keeps its flags in memory, where the filter cannot read them, so
it is never allowed. It fails with `ENOSYS` and not `EPERM`, because the C library, which
starts the threads in a build with cgo, then uses `clone`. For `EPERM` it gives up, and
the looker aborts.

The three systemd units come from one installer and stop, start and update together.

## The exchange

systemd owns the looker's socket (`/run/phoenix-local/look.sock`, mode 0600, for the
login `phoenix-local`) and hands it over open. The looker also asks the kernel who
connected and answers nobody else, root included. A question is one process number.
The answer is about that one process: the path of its program and of its current
folder, each `ok`, `deleted`, `foreign` or `unreadable`, and whether it sees the
machine's normal files.

**Foreign.** Same mount namespace and same root are not enough: a process there can
start a file through `/proc/<pid>/root/` of a private one, and Linux then shows the
private path. So the looker refers to the program, folder and root, and asks which
mount each is on (without asking the file system itself, which can be somebody's own
FUSE program). It must be one of process 1's mounts, and the root must be process 1's own.

The service does everything else, with no permission. The kernel gives it a handle
for the caller (`SO_PEERPIDFD`), which never comes to mean another process, and it
takes one for each parent. What every login may read, it reads itself: the four user
numbers, the parent, the systemd unit and, of an interpreter only (`node`, `python3`,
...), the command line. That is the other process's memory, so it has a time limit.
It asks the looker before and after. If any of it changed, or the
process ended, or its parent is another one by then, it starts over; the number was
the process's own only if the handle still says that it runs. A process can still change
between two looks: it could also have started the other program at once.

It stops at the first process whose user numbers are not all the caller's, at the
last parent, or after 64. Before it sends anything, and again before it answers, the
caller must still run.

## Who decides

The service sends what it saw; the server judges every request against its program
list and its rules. Nothing about rules is kept on the machine, except whether
there are any: only then does `/run/phoenix/phoenix.sock` exist.

Each process in the chain is one of:

| | When | Then |
|---|---|---|
| **Known** | the program's path is on the list, `ok`, and the process has the normal view | counts, as "by program file" |
| **Known, weakly** | the same for an interpreter, and its script's path is on the list | counts, as "by script name" |
| **Can't tell** | the program is `unreadable` or `foreign`; or its path is on the list but it is deleted or the view is not normal; or an interpreter's command line cannot be read or was rewritten; or the chain broke off (too long, a process ended or kept changing) | counts, as a program nobody can name |
| **Something else** | a readable program of this machine that is not on the list | skipped |

An interpreter that names no script, or one that is not on the list, is "something
else".

A rule is: login, optionally program, folders and unit, and one identity. For one
process every condition is yes, no, or *can't tell* (the fact it needs is missing).
Rules are read in order. The first that is not a no decides: all yes gives the
identity; a can't tell **refuses**, and later rules are not read. A rule with only a
login or a unit needs nothing but the kernel's word for it. It gives every program
the same identity, so an unclear one changes nothing. That matters: a
hardened systemd unit always has a private view, and a login of its own is the wall.

This is done for every process that counts, or once with "no program" if none
does. In this order:

- any can't tell: `CALLER_UNCLEAR`;
- no rule for the nearest one: `NOT_RECOGNIZED`, never the identity of one further up;
- another further up is a different identity, or none: `AGENT_IN_AGENT`. Its own outcome
  in the code, with both programs, so that asking a person can be put there later.

Folder: the program's current folder, the listed one or anything below it. A rule
with a folder and no program means any known program there. Unit: the first
`.service` in the caller's cgroup path, so one that a login's own systemd starts is
`user@1000.service`, whatever it calls itself.

## Rules

Kept in `caller-rules.json` next to the machines file, in an ordered list per
machine **id** (a removed machine's rules never come back with its name). A
separate file, so an older server simply does not read it. It is replaced
in one step, a rule names the identity's serial as a socket does, and every request
reads the current list: a change counts from the next request. User number 65534, which
Linux shows for any number that does not exist here, is nobody. `phoenix machine
recognize` and `forget` change it, with the rights that `machine allow`
needs. A rule without a login, or for a login that is not one, is refused, and so is
a file that holds one.

The program list is in the server and has a version, which goes on the audit line. A
program that is somewhere else can be named in a rule by its path, with `*` for one
folder name or a part of it.

Requests for access and what is granted on them are bound to the machine's enrolment,
the rule with its id, the user number and the identity's serial. Everything the rule
recognizes shares them.

The audit line gets machine, login and user number, program, folder, unit, how it
matched, the rule and the list version. Never the chain, a script's path or arguments.

## Where the paths come from

The list (`internal/recognize/programs.go`) holds the file the kernel reports for the
running program, which is behind any link. It follows what the makers publish, and they
move files: check it before a release. Raise `ListVersion` with any change, keep the
paths older versions still use, and add each new one to `realFiles` in
`judge_test.go`. Last checked on 2026-12-27, for Linux on amd64 and arm64:

| Program | Source | Version | How |
|---|---|---|---|
| Claude Code | [`install.sh`](https://claude.ai/install.sh) and [its setup page](https://code.claude.com/docs/en/setup) | 2.1.352 | run |
| | npm [`@anthropic-ai/claude-code`](https://www.npmjs.com/package/@anthropic-ai/claude-code), `install.cjs` in it, and its `-linux-*` packages | 2.1.352 | run |
| | the same before 2.1.113 (`cli.js`) | 2.1.112 | read |
| | its apt package | 2.1.345 | read |
| | Homebrew casks [`claude-code`](https://formulae.brew.sh/cask/claude-code) and `claude-code@latest` | 2.1.352, 2.1.358 | read |
| | [VS Code extension](https://open-vsx.org/extension/Anthropic/claude-code) | 2.1.358 | read |
| Codex | [`install.sh`](https://chatgpt.com/codex/install.sh) | 0.177.1, 0.179.0 | run |
| | the same for releases without a `codex-package` file, and for its background service (`CODEX_INSTALL_DAEMON_ONLY`) | the script | read |
| | npm [`@openai/codex`](https://www.npmjs.com/package/@openai/codex), `bin/codex.js` in it, and its `-linux-*` versions | 0.177.1, 0.179.0 | run |
| | the same before 0.133 (`codex/codex` for `bin/codex`), and before 0.99 (no package per system) | 0.132.0, 0.80.0 | read |
| | Homebrew cask [`codex`](https://formulae.brew.sh/cask/codex) | 0.180.0 | read |
| | [VS Code extension](https://open-vsx.org/extension/openai/chatgpt) | 26.51218 | read |
| Gemini CLI | npm [`@google/gemini-cli`](https://www.npmjs.com/package/@google/gemini-cli) | 0.73.0, 0.74.1 | run, read |
| | the same before 0.36 (`dist/index.js`) | 0.35.3 | read |
| | Homebrew formula [`gemini-cli`](https://formulae.brew.sh/formula/gemini-cli), switched off there since 2026-12-18 | 0.74.0 | read |
| OpenCode 2 | [`install`](https://opencode.ai/v2/install) | the script | read |
| | npm [`@opencode/cli`](https://www.npmjs.com/package/@opencode/cli), `postinstall.mjs` in it | 2.5.1, 2.6.7 | run, read |
| | Homebrew [`opencode`](https://formulae.brew.sh/formula/opencode) and [`anomalyco/tap/opencode-v2`](https://github.com/anomalyco/homebrew-tap) | 2.5.1, 2.6.7 | read |
| OpenCode 1 | npm [`opencode-ai`](https://www.npmjs.com/package/opencode-ai) | 1.19.6 | run |
| | the same before 1.15.1 (`bin/.opencode`, started by a script) | 1.15.0 | run |

*Run*: started, and `/proc/<pid>/exe` read. *Read*: from the script or the package's list
of files. Bun 1.4.5 was run with Claude Code 2.1.345, Codex 0.177.1 and OpenCode 1.19.6: it
puts the package for the system next to the main one instead of inside it. pnpm keeps
programs in folders named by a checksum, so its paths are not on the list. To look into an npm package without installing it:

```bash
npm view @openai/codex dist-tags bin optionalDependencies
curl -sSL https://registry.npmjs.org/@openai/codex/-/codex-0.179.0-linux-x64.tgz | tar tz
```

Two things to know when reading them. `codex.js` replaces itself with the native program
where `node` can do that, and is its parent where it cannot; both are Codex, so it
counts as `program-file` either way. A rule that names only one of the two by its path
does not fit the other, so use `--program codex` there. And the `.exe` in the names of Claude Code's
and OpenCode's npm packages is there on Linux too.

## Turning itself off

The service tries everything this rests on when the first rule arrives, on reload, and
every half minute while something fails: that the kernel gives a handle for a caller, that
a finished process is noticed, that other logins' processes can be seen, that the
looker can tell what process 1 is, and that it calls the service's own sandbox not
normal. `phoenix-local doctor` does the same as the service's login and with the running
service's own view of files and processes, so the two agree. A failure turns
recognizing off, with the reason in `doctor`, the log and the answer to a caller. One
caller that cannot be looked at only causes a test: it may be that caller's own
doing. Sockets of their own go on working.

## Limits

One login is one trust zone. Its processes can start the listed program in a listed
folder, steer one that runs, trace it, or copy it to an unlisted path so that it is
not seen as an agent. So on a shared login this is an honest name tag. The wall is a
login per agent. Root and the machine's key can claim anything, as before.

A tool that an agent runs in a private mount namespace (a sandbox) is `foreign`, so
it is refused where a rule asks for a program. Most often it does not get that far:
unless they are set to let sockets through, the sandboxes of Codex and Claude Code answer
`EPERM` to a program that opens one, and `phoenix` says that a sandbox is the likely reason.
