# Command specification reference

Conditions can select command arguments, file discovery, prose, and redirection
exemptions through configuration. The parser interprets shell syntax and resolves
paths. Each rule selects its conditions and enforcement action.

## Working directories

The directory selectors expose different stages of command interpretation:

| Selector | Value |
|---|---|
| `cwd` | The hook's literal directory. |
| `base_cwd` | The tool's starting directory, including a recovered Codex workdir, before shell directory changes. |
| `effective_cwd` | The directory after shell directory analysis. |

A validator that parses the complete command uses `base_cwd`. A validator that
receives a resolved target uses that target directly.

## Argument descriptions

The `arguments` table uses the same schema in write, read, prose, enumeration,
and enumeration-consumer descriptions.

Argument fields:

| Field | Interpretation |
|---|---|
| `subcommands` | Literal positional prefix that selects the invocation. |
| `options` | Option aliases, value requirements, and accepted value forms. |
| `short_clusters` | Interpret combined short options. |
| `end_of_options` | Interpret `--` as the end of option parsing. |
| `stop_at_first_positional` | Stop option parsing at the first positional argument. |
| `skip_positionals` | Exclude leading positional arguments from selected operands. |
| `first_positional_pattern` | Regular expression that the first positional argument must match. The comparison runs before `skip_positionals`. |
| `program_options` | Declared options that satisfy one excluded program position. |
| `require_options` | Declared options that must occur for selection. |
| `require_option_values` | Option and literal-value predicates required for selection. |
| `exclude_option_values` | Option and literal-value predicates that prevent selection. |
| `ignore_operand_prefixes` | Literal prefixes of operands to exclude. |
| `operand_stop_tokens` | Literal tokens that end operand collection. |
| `operands_before_options` | Collect only operands before the first option. |
| `unknown_options` | `unresolved` stops later argument classification; `skip` treats undeclared options as valueless. |

Each option declares `names`, `value`, and `forms`. The `value` field accepts
`none`, `required`, or `optional`. The `forms` array accepts `separate`, `attached`,
and `equals`. A valueless option omits `forms`. An optional attached value does
not consume the next argument. The `cwd` setting resolves the option value as a
directory before resolving that command's relative operands.

The optional `attached_value_pattern` field constrains the prefix consumed as an
attached value. The pattern starts with `^`. A clustered option can resume parsing
after that prefix. This supports numeric suffixes without executable-specific
parser branches.

Predicates contain `option` and `values`. Option references must select declared
options. Invalid references, incompatible declarations, and malformed patterns
fail configuration validation.

## Write descriptions

Each `write_specs` entry selects executable basenames with `argv0`. Its
`target_mode` selects `all_operands` or `last_operand`. Its `target_options`
array additionally selects values of declared options as targets.

An explicit matching descriptor replaces common argument interpretation for that
invocation. It preserves independent redirection and analyzed-program targets.
Common descriptions use the same configuration schema.

The legacy `skip_flags_with_values`, `cwd_flags`, and `end_of_options` fields
remain available. The parser normalizes them into argument descriptions.

Unresolved selection remains local to each rule:

| Setting | Effect |
|---|---|
| Descriptor `unresolved = "match"` | Include an unresolved fact from that descriptor. |
| Descriptor `unresolved = "ignore"` | Omit that descriptor's unresolved fact. |
| `shell_write` condition `match_unresolved = true` | Match unresolved facts as well as configured path globs. |
| `shell_write` condition `match_unresolved = false` | Match resolved paths only. |

The descriptor default is `match`. The condition default is `true`. A rule's
action determines whether a matching condition blocks or records an audit result.
The `cmd_write_targets` selector returns resolved paths only.

## Delete policies

A `shell_delete` condition compares each path that a command deletes with its
`delete_policy` table. The comparison resolves symbolic links and uses the
filesystem's own rules for upper and lower case.

| Setting | Effect |
|---|---|
| `paths` | Match a delete of the path, of a folder that contains it, or of everything inside it. |
| `children_of` | Match a delete of each folder directly inside these folders, or of everything in one of them. |
| `primary_checkouts` | Match a delete of a repository's main checkout or its `.git` folder. |
| `allow_inside` | Exempt targets inside these folders from `children_of` and `primary_checkouts`. |
| `unresolved` | `match` or `ignore` a path that depends on a runtime value. |
| `remote` | `match` or `ignore` a delete on another machine or in a container. |

Paths are absolute or start with `~`, and cannot contain a glob. The `unresolved`
and `remote` settings are required. A delete of one file inside a listed path does
not match.

The [protected deletes rule](../examples/rules/protected-deletes.toml) protects
system folders, volumes, home folders, and main checkouts.

## Script policies

A `shell_script` condition matches the program files that a command runs. It reads
the file of a shell, a Python program, or a direct run such as `./build.sh`, and
the files that those scripts run. The condition does not run anything.

The `script_policy` table selects files. A file must match every setting that has a
value, and an empty table selects every file.

| Setting | Effect |
|---|---|
| `git` | Match the state of the content: `committed`, `modified`, `untracked`, `outside_repository`, or `unknown`. |
| `status` | Match the result of reading the file. |
| `languages` | Match the language, such as `shell`, `python`, or `javascript`. |
| `unknown_commands` | When `true`, match only a file with a command that depends on a runtime value. |
| `pattern` | Match a regular expression in the content of the file. |

The `git` state compares the content with the last commit of the checkout. A file
that is staged and not committed is `untracked`. A file without content has the
state of the script that runs it.

| Status | Meaning |
|---|---|
| `read` | The other facts of the file are known. |
| `missing` | The file does not exist. |
| `unreadable`, `too_large` | The file cannot be opened, or it is larger than 1 MiB. |
| `binary` | The file is not text, such as a compiled program. |
| `unsupported_language` | Agent Gate cannot read commands and deletes in the language. |
| `unresolved` | The path depends on a runtime value. |
| `rewritten` | The same command or script also writes the file. |
| `too_deep`, `skipped` | The file is below five levels of scripts, after 64 files, or after two seconds of work. |
| `remote` | The file is on another machine or in a container. |

A `shell_delete` condition with a `script_policy` table applies its delete policy to
the deletes inside the selected scripts. It does not read the submitted command.
Use a second rule for the command.

A script can change after Agent Gate reads it and before it runs. Agent Gate does
not find a program that the shell looks up through `PATH`.

The [script file rules](../examples/rules/script-files.toml) protect folders from
every script and apply a stricter policy to scripts that are not committed.

## Trial runs

A `trial_run` condition runs a copy of the command in a macOS sandbox before the real
command runs. It records what the copy does, and the rule can then allow or deny the
real command.

A `script_policy` table selects the scripts that start a trial. Without that table, a
trial starts for every command that the earlier conditions of the rule select. A trial
starts only when no other deterministic rule blocks the command. A rule with
`action = "audit"` also runs its trial before the real command, and does not repeat it
later. The command waits for the trial.

Rules with the same limits share one trial, which copies the folders and collects the
reports that all of them need. Different values for these settings start another trial:
`shell`, `path`, `run_ms`, `max_copy_mb`, `max_copy_files`, `deny_read`, `deny_run`,
`record_network`, `answer`, and `environment`.

The trial copies the checkout of the script, or the folder of a script outside a
checkout. It does not copy a folder over the limits, and the command then reads the real
folder. The command can write only in the temporary folder that contains the copies.
It cannot contact another computer or a system service, or signal a program outside the
sandbox. It receives only the `HOME`, `TMPDIR`, and `PATH` variables and the variables
in `environment`. Agent Gate checks its output for credentials and does not save
the output. In the copied scripts, the trial
changes the paths of the copied folders and of new files in `/tmp`.

| Action | Example target |
|---|---|
| `request` | `POST https://example.com/upload sends 10 bytes` |
| `connect` | `*:443`, for a program that does not use the recorder. The address is not known. |
| `run` | `/usr/bin/curl` |
| `write` | `/Users/person/.zshrc`, for a denied change outside the copies. |
| `delete` | `/Volumes/Disk`, for a denied delete or a deleted entry of a copy. |
| `read` | `/Users/person/.ssh/id`, for a denied read of the content of a file in `deny_read`. |
| `credential` | `printed /Users/person/.secrets/token`, for a known credential in the output. The words `sent` and `used` mean the data and the header of a web request. |

A request omits the user name, the password, and the text after `?`, because they can
contain secrets.

| Setting | Effect |
|---|---|
| `results` | Match these results. |
| `actions` | Select actions that are a violation, with `kinds`, `pattern`, and `not_pattern`. |
| `contents_of` | Also select a delete of anything inside these folders, except inside `allow_inside`. |
| `run_ms` | Stop the command after this time. |
| `max_copy_mb`, `max_copy_files` | Limit the size of all copies. |
| `copy_projects` | Also copy the checkout of the working folder, and each checkout that the command or a script names. |
| `shell` | Run the command text with this program and these options. |
| `path` | Set the `PATH` variable. |
| `record_network` | Answer web requests on this computer and record them. |
| `answer` | Set the text of every response. |
| `environment` | Set more variables. `{proxy}` is the address of the recorder, and `{authority}` is the path of its certificate. |
| `credentials` | Select files with known credentials, with `paths`, `exclude`, and `pattern`. The first group of the pattern is the value. |
| `deny_read` | Do not let the command read these files and folders. |
| `deny_run` | Do not let the command start these programs. |
| `skip` | List commands that a faster check can clear without a trial. |

| Result | Meaning |
|---|---|
| `violation` | The command did something that `actions`, the `delete_policy` table, or `contents_of` selects. |
| `incomplete` | The command stopped with an error, or a limit ended the trial. |
| `unavailable` | The sandbox did not pass its test, or the computer does not use macOS. |
| `clean` | The command finished without a selected action. |
| `observed` | List every action, together with one of the other results. |

With `credentials`, Agent Gate reads the selected files for each trial. It keeps
keyed hashes in memory, and does not save or show a value. It finds a value of at
least eight characters as plain text and as base64, hexadecimal, or URL text. It
does not find a part of a value, another encoding, or a credential that only a
keychain contains.

A `clean` result does not prove that a command is safe. The recorder does not download
the real file, and a script can behave differently in the real run. Before the first
trial, Agent Gate tests that the sandbox stops writes, the network, system services, and
signals.

### Reports of the system log

A trial finds denied writes, deletes, reads, connections, and programs in the macOS
system log. The daemon starts one reader for all trials, and stops it after five minutes
without a trial. An open reader uses about 2% of one core. A rule that selects only
`credential` and `request` actions, without a `delete_policy` table or the result
`observed`, does not need the reader. Without it, a read that `deny_read` stops has no
report.

### Commands without a trial

The `skip` table lists forms of commands. For a listed form, Agent Gate compares the
command and what its output can show with the known credentials. The command does not
have a trial when the check finds none. Every other command has a trial, including
joined commands, variables, redirections, unquoted globs, and any option that the form
does not list.

| Setting | Effect |
|---|---|
| `max_ms` | Start a trial when the check takes longer. |
| `max_file_mb` | Start a trial when a file is larger. |

Each entry in `commands` has these settings:

| Setting | Effect |
|---|---|
| `argv0` | Program names, exactly as the command has them. |
| `arguments` | The options and subcommands of the form. |
| `shows` | `text` for words of the command, numbers, and object names. `names` adds names of files. `contents` adds the contents of the files. |
| `operands` | `any`, `none`, or `required`. |
| `default_cwd` | Check the working folder when the command has no operands. A recursive check always does this. |
| `recursive`, `recursive_options` | Check everything below a folder, always or with one of these options. |
| `skips_hidden` | Do not check hidden entries below a folder, because the command ignores them. |
| `tracked` | Check the names of the files that Git tracks, instead of the operands. |
| `untracked` | Also check the names of other files in the checkout, except in folders that its ignore files exclude. |
| `refs` | Check the names of branches, tags, and worktrees. |

A command with the operand `-` always has a trial, because it reads the standard input.

Agent Gate does not check the output of a listed command. An entry with `shows = "text"`
must not list a command that can print other data.

The [printed credential rule](../examples/rules/printed-credentials.toml) lists common
Git, GitHub, and file commands.

The [trial run rules](../examples/rules/trial-run.toml) record what a script does, and
deny uploads to unknown sites, reads of private files, and changes of startup files.

## Read and enumeration descriptions

A `read_specs` entry can select operands with `arguments`. The legacy positional,
nested-command, and remote-source descriptions remain available separately.
Configuration cannot combine those legacy settings with `arguments` in one entry.
Independent input redirections remain read targets.

The `search_tools` field selects content readers. The `enumeration_specs` field
selects directory discovery independently. Each enumeration entry declares
`argv0`, `arguments`, and `target_mode`, which accepts `all_operands` or `cwd`.
The `default_cwd` setting selects the command directory when an invocation omits
directory operands.

An enumeration entry with `require_content_consumer = true` requires a configured
content reader. Its `consumer_flags` select option values that invoke readers.
Its `consumer_wrappers` describe executable basenames and argument interpretation
for consumers in the same parsed pipeline. The independent `recursive_globs`
setting selects recursive shell-style glob discovery.

## Prose and redirection policies

A condition's `prose_policy` contains `path_patterns`, `commands`, and `heredocs`.
Each command entry declares `argv0`, `arguments`, and either `value_options`,
`operands`, or both. The `require_output_path` setting requires an output path
that matches a configured prose pattern.

Each prose command entry requires an `arguments` table. An empty table supplies
an explicit argument description; an omitted table fails configuration validation.

A condition's `redirection_policy` contains `ignore_paths` and `ignore_fds`.
These arrays select exempt output paths and descriptor duplications.

An omitted prose or redirection policy uses the shipped configuration data.
An explicit empty policy replaces that data. Policies do not combine implicitly
across conditions.
