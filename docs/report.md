# `rpl report`: a static, read-only HTML report

Status: first draft, written before the code and kept in step with it (`tests/test_report.py`). **Not part of any released version**: two pieces of evidence are still
missing, see "Before a distributed release".

One command writes ONE HTML file from the state files that exist. It runs nothing, serves nothing, listens on nothing, keeps no state of its
own, and nothing on the page can be clicked, typed into or submitted. It exists because the output of `rpl risk` is a list of rows, and what an
owner needs to read, once a week, is which applications carry which ACT rows, how sure the tool is about their exposure, and what each decision
depends on.

```bash
rpl report --out ~/rpl-report.html                 # the private report
rpl report --out ~/rpl-summary.html --share        # the aggregate export
```

## The command

`rpl report --out FILE [--share] [--force] [--allow-shared-dir]`

- Reads the state files; writes only `FILE`. It does not run `scan`, `inventory`, `risk` or `fixcheck`, applies nothing, does not lift the pause
  (it works while paused), starts no other command, and does not even create the state directory.
- There is no default output path. Without `--out` it is an error: a report must not end up in a web directory by habit.
- Exit codes: 0 written; 1 refused (the reason is printed); 2 bad usage.
- The clock is read once, at the start, and passed down: the same state and the same time give the same bytes.

## Two outputs, never mixed

**Private (default).** Complete, with the real names. A banner on the page: *This file maps the weaknesses of this host. Do not publish or send it.*

**Shareable (`--share`).** Built from a whitelist of numbers, by naming each allowed field (`share_model` in `rpl/report.py`): rows by decision
and by exposure level, the number of applications, ACT rows by fix-check verdict, the age of the oldest data, the tool version. It holds no
container, host, image, path, port, mount or vulnerability identifier, because it never takes one. ACT rows are counted, never listed.

Labels in place of names (C1, C2, ...) were considered and rejected: the identifiers, the ports, the paths and the cross-references around a label
identify a host. A shareable report therefore has no names to hide, instead of names that are hidden.

The test that matters runs on the whole document of the export, built from a state in which every name, host, image, path, port and vulnerability
identifier is a recognisable marker: none of them may appear anywhere, tags, attributes and title included.

## The file itself

- **No script**: no `<script>`, no event handler, no `javascript:` link, no form, no link, no image. A Content-Security-Policy meta tag is the first
  element of the head: `default-src 'none'; style-src 'unsafe-inline'` (the style is inline, nothing is loaded).
- **Escaping**: every value from the state is text, escaped as text. No value goes into an attribute or into the style. Control and format
  characters (including right-to-left marks) are replaced by spaces, blanks are collapsed, and a value in a table cell is cut at 300 characters.
  The catalogue's own messages are trusted and are not cut.
- **Commands to copy are fixed text** in `rpl/report.py` (`FIXED_COMMANDS`), never built from a name read in the state. A test checks the `<pre>`
  block against that tuple while the state is hostile.
- **Writing**: a private temporary file (mode 0600, same directory), written, synced and renamed over the destination; the mode is set explicitly
  and checked after the fact (whatever the umask). The command refuses an output that is a symbolic link, an existing file without `--force`, a
  directory, a missing directory, and a directory that other users can read or enter (mode `other` r or x) unless `--allow-shared-dir`. It prints
  that a file mode does not protect against copies.

## Data that does not agree is said first

The report reads the inventory, the findings, the score, the fix-check verdicts, the proposals and the nightly record. Each has a date: the
`ts` inside `findings.json`, `fixcheck.json`, `proposals.json` and `nightly.json`; for `risk.json` and `inventory.json`, which carry none, the
file modification time. The report says, for each line, which date it is.

It says in the FIRST block of the page, and hides the fix-check verdicts, the exposure levels and the replay of the score that they affect
(marked *not comparable*), when:

- the dates of these files are more than `report_max_skew_hours` apart (6 by default): they are not from the same run;
- the score file is older than the inventory or the findings it is computed from;
- any of them is older than 36 hours.

What could not be read (a file missing, unreadable, or not in the expected shape) is in that same first block, never in a footer. A missing
history (`patches.json`, `group-journal.json`) is normal and is not a warning. The version of the tool and the date of each file read are in the header.

## What the private report holds

1. **Header**: the date, the version, the state of the pause, the date of each file and where that date comes from.
2. **Summary**: ACT, PLAN, WATCH and WATCH (no fix) as distinct findings (the same finding listed several times in `risk.json` is folded into the
   highest-ranked row and the number folded is shown), the rows whose exposure is `unknown` counted apart with their cause when it is known, and a
   legend of the decisions that reads its thresholds from the score engine.
3. **Applications**: *This application publishes N hosts, exposure level X (origin), M ACT rows, no fix proven.* The origin is `declared` when
   the level rests on a list the owner wrote (the tunnel list, the gate list), `measured` when it was read from the container's own configuration
   (ports, labels), `unknown` otherwise. The gate list is *believed, not tested*, and the report says so wherever it decides a level.
4. **ACT rows**: severity, known exploited, exposure level, role, package, fixed version, and the fix-check verdict in the tool's own words. Three
   states are kept apart: **no fix published** (the check ran: `NO NEWER VERSION`), **not verified** (the check did not cover this image),
   **not evaluated** (no usable result: the file is missing, or the verdict is `UNKNOWN` or `SCAN FAILED`).
5. **What the decision depends on**: see below.
6. **Tables**: rows without a known fix and WATCH rows by exposure level, update proposals, the images that are not proposed and why, the last
   operations (patches, group applies) and the last nightly record.
7. **Commands**: fixed text. Nothing on the page acts.

## What the decision depends on

For each ACT row the report replays the score with the engine itself (`rpl/risk.py`: its constants and its `score` function, called, not copied) and
prints the arithmetic: the base (severity points, known-exploited points, sensitive-access points, role points), the exposure factor used for the
level, the score, and the threshold for ACT. It uses the roles file and the inventory as they are now.

If the replayed score is not the recorded one (the roles, the inventory or the rules changed since `rpl risk` ran), the report says that the
recorded score cannot be reproduced and shows both numbers. It never shows a calculation it cannot stand behind.

It never suggests anything. There is no sentence of the kind *classify the gateway as authenticated and this drops to PLAN*, and no advice to
reclassify. A test reads every message of that section for suggestion words. Where a level comes from the gate list, the row adds that this level
rests on a list that is believed, not tested.

## Visible text and languages

Every visible string is in `rpl/messages.py`, one dictionary per language, English only for now, with plural forms chosen by a `count`. The logic
holds no text: a test renders the report with a catalogue where every message is `[[key]]` and requires that no English word is left outside the data
and the tool's own vocabulary (ACT, PLAN, WATCH, the exposure levels, the verdicts, the file names). The command-line refusals are plain English in
the code: the catalogue holds the text of the report.

## Non interactive report exception

The project says *no API, no UI, no queue*. That is still true. `rpl report` is not a user interface: it is a file produced by a command, once,
by someone who ran it. It has no server and listens on nothing, it has no state of its own (it reads files that exist and writes the one file it
was asked for), it takes no input from the page (no form, no button, no script, nothing that sends anything anywhere), and it changes nothing on
the host, the pause included.

Two things are therefore out of scope, and stay out: an update button, and an API behind it. Either would turn a document into a program that
accepts requests and can change a host, which is another threat model (who may call it, from where, with what authority) and the one this tool is
careful not to have. A page that could trigger an update would be the Docker socket with a web page on it.

The file is a **sensitive artefact**. The private report is a map of the weaknesses of the host: the names of its applications, what they expose
and which known flaws they carry unfixed. It is for the person who ran the command. A file mode is not a protection against copies (a mail, a
synchronised folder, a screenshot): the command says so each time. The shareable export exists so that nothing has to be hidden in order to be
sent.

## Choices the specification left open

- The coherence warnings come before the banner, as the first element of the page, so that the first line is what is wrong.
- `risk.json` and `inventory.json` carry no date: their modification time is used and labelled. Giving them a date would mean changing `rpl/risk.py`
  and `rpl/inventory.py`, the files of the score, for a display need.
- The comparison covers `findings.json`, `inventory.json`, `risk.json`, `fixcheck.json`, `proposals.json` and `nightly.json`; the histories do not.
- When data is not comparable the report hides: exposure levels (private and shared), fix-check verdicts and the reasons of the not-proposed table, and the
  replay of the score. It keeps the decision counts, which come from the score file alone, with the warning above them.
- A verdict of the tool other than `NO NEWER VERSION`, `COMPLETE`, `PARTIAL` and `NONE` is *not evaluated*, with the tool's words shown in the private report.
- In the shareable export a verdict that is not one of the tool's own words is counted as `UNKNOWN`, and a level that is not one of the tool's levels as `unknown`.
- The shareable export carries the names of the tool's own state files when one is missing, and no pause state: the pause says why a person paused.
- Applications are the containers of the inventory; a container with no ACT row gets a shorter sentence.
- A new configuration key, `report_max_skew_hours`, and a new command, listed in `docs/integration.md`.

## Before a distributed release

The command can be merged into `main` and used by its owner before these two conditions are met. They are the conditions of a real, distributed
version, decided by the owner: a tag that ships `rpl report` to other people is not cut until both have happened and been written up in
`docs/results.md`. **Neither has happened.** A tag cut from `main` ships whatever `main` holds, so the release pull request has to say whether
`rpl report` is in it.

1. A dry run on a second, independent host (the `rpl` 1.1 card): does the report read the state of a host that is not the author's, and does the
   coherence rule fire when it should.
2. A reading by someone who is not its author, without help, with a written account of what they understood and what misled them. The words
   of this page (*exposure level*, *origin of the level*, *not comparable*, *no fix published* against *not verified*) are the likeliest to mislead.
