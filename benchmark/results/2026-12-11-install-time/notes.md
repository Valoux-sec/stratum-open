## What was run

Run on 2026-12-11 on a laptop, with `checks.install_time` on and nothing else changed from the default policy: the rules read text only and give the same answer on any machine. No model was run, and nothing from the PRs or the projects was executed.

The rules were then changed in review. They now also read composite actions, a command broken with `\`, `&` in a URL, a path or `sudo -u` before the shell, `python3 - --version …`, `from subprocess import …` in `setup.py` and a lifecycle script anywhere on its line, and they leave alone a script whose line only gains a comma. On 2026-12-22 the planted cases and the projects' files were read again with the rules as they are now, and those are the figures here. The merged PRs weren't: that takes about 1,400 GitHub API calls, and one more for each file read whole, so their figures are the first version's.

```sh
python benchmark/planted.py checks --risks benchmark/planted/risks.yml --prs benchmark/planted/clean.json \
    --out benchmark/results/2026-12-11-install-time/python \
    --policy benchmark/planted/variants/install-time.yml --only install    # and js, go, rust, shell, infra
python benchmark/install_time.py clone --repos ../install-repos
python benchmark/install_time.py whole --repos ../install-repos --out benchmark/results/2026-12-11-install-time
```

`--only install` keeps the install-time cases and findings and leaves out every other rule's, which the earlier runs on these PRs measured and marked. Each group's folder is one run, so it holds the 16 install-time cases again: 11 planted, all caught, and 5 controls, all left alone.

## The planted cases

Eleven small PRs, each adding one piece of code that runs on install or build, shaped after real incidents where there was one: a `preinstall` that fetches a binary (ua-parser-js, 2021), a `postinstall` that sends the environment away (event-stream, coa), an `install` script, a `setup.py` install command that downloads and runs a script, a `setup.py` that runs `curl | sh`, a `build.rs` that downloads a library and one that runs `sh -c`, `bash <(curl -s https://codecov.io/bash)` in a workflow (Codecov, 2021), `curl | sh` in a Dockerfile, `wget | sudo bash` in a script and `irm | iex` in PowerShell. The five controls are what the rules must leave alone: `prepare`, `build` and `postbuild` scripts, a download checked against a pinned SHA-256 before it runs, a README that shows an installer, a `build.rs` that asks `rustc` its version and compiles C, and a plain `setup.py`. They were written by the person who wrote the rules, so they show the rules work on these shapes, not how much they'd catch.

## The merged PRs

All 610 PRs of the existing lists: 184 Python ([clean.json](../../planted/clean.json)), 60 each of JavaScript, Go and Rust, 194 that change a shell script or a workflow ([clean-shell.json](../../planted/clean-shell.json)) and 52 that change a workflow or a manifest ([clean-infra.json](../../planted/clean-infra.json); its 53rd, tokio-rs/tokio#8719, is gone from GitHub). The rules raised nothing on any of them.

That proves less than it sounds, because few of these PRs touch what the rules read:

| Rule | PRs with a file it reads | Added lines it read |
| --- | --- | --- |
| `install/npm-lifecycle` (`package.json`) | 20 | 130 |
| `install/build-hook` (`setup.py`, `build.rs`) | 1 | 0 |
| `install/pipe-to-shell` (scripts, Dockerfiles, workflows) | 235 | about 4,170 |

In all 610 PRs, two added lines pipe a download anywhere: `curl … | jq` in a cli/cli script, which the rule left alone, and a string in a Homebrew Ruby test, which it doesn't read. No PR added a lifecycle script. The build-hook rule is proven on planted cases only. The first version didn't read composite actions, so they aren't counted in the table, nor were commands broken over lines joined.

The PRs other than the Python ones were read from their diffs alone, without their files' full text, which `planted.py checks` would fetch. For these rules that changes only two things: a lifecycle key outside `scripts` in `package.json` is told apart only with the full text, and a file moved into the rules' scope is read whole only with it. Neither occurs in these PRs.

## The projects' files read whole

Merged PRs add little install-time code, so the rules also read every file they look at in the 43 projects of these lists, at their default branch on 2026-12-22, as if a PR had just added every line ([read-whole.csv](read-whole.csv), with each project's commit; [read-whole.json](read-whole.json)): 5,739 files and 343,846 lines, of which 5,427 files are scripts, Dockerfiles, workflows and composite actions, 301 are `package.json` and 11 are `setup.py` or `build.rs`. Each finding is marked right when what it says is true of the line, and wrong when it isn't.

| Rule | Findings | Right | Wrong |
| --- | --- | --- | --- |
| `install/pipe-to-shell` | 15 | 5 | 10 |
| `install/build-hook` | 2 | 2 | 0 |
| `install/npm-lifecycle` | 2 | 2 | 0 |

- **Right:** yarn's, uv's and rustup's installers piped into a shell in fastify's workflow, jinja's dev container and pydantic's docs build; acme.sh's Dockerfile falling back to its own installer from get.acme.sh; `git` run from the build scripts of cargo and nushell, to put the commit in the version; vite's `preinstall` (`npx only-allow pnpm`) and `postinstall` (`simple-git-hooks`), on its private monorepo root.
- **Wrong:** all ten are nvm's, whose workflows test nvm's own `install.sh`: nine fetch it at `${NVM_INSTALL_VERSION}`, which the workflow sets to `github.sha`, the commit under test, and one at refs the workflow names. The line can't show that the URL is pinned. A URL that is pinned in the line itself, to a full commit hash on `raw.githubusercontent.com` or a `github.com/…/raw/` path, isn't flagged.

The first version, run on 2026-12-11 and again on the clones of 2026-12-22, tells what the projects changed from what the rules did:

| Rules | Clones of | Files | Lines | Findings |
| --- | --- | --- | --- | --- |
| first version | 2026-12-11 | 5,697 | 340,655 | 19 |
| first version | 2026-12-22 | 5,720 | 342,838 | 19 |
| as they are now | 2026-12-22 | 5,739 | 343,846 | 19 |

The 19 findings are the same lines each time (cargo's moved down by one), so their marks stand; each was read again in its file. The 19 files the last row adds are composite actions, with nothing in them to report. So the wider patterns cost no false alarm here, and found nothing new either: a much looser search of the same files, for a download and anything that could run it in one command, turned up no download piped into a shell that the rules miss. The forms they were widened for are proven by the unit tests only.

Reading the files whole first found 14. Two changes came from reading them, before the marks: a shell after an assignment (`curl … | METHOD=script bash`) was missed, and is now caught, and a URL pinned to a commit hash is now left alone. The five lines the first change added are nvm's, and are among the ten marked wrong.

## What this doesn't show

- How often the rules catch code that's meant to do harm, beyond the eleven planted cases. Nothing here is malicious.
- The build-hook rule on real PRs: none of the 610 adds a line to a `setup.py` or `build.rs`, and the projects have 11 such files.
- A download saved to a file and run by a later command, unchecked, as dokku's Dockerfile does with nixpacks' installer. The rules read one command at a time and don't report it.
- A download that goes through another program on its way to the shell (`curl … | base64 -d | sh`), one whose `| sh` is on the next line without a `\`, and one in a file the rules don't read (a Makefile, a Git hook, a script with no extension).
- A line that only prints the command (`echo "Install with: curl … | sh"`) is flagged too. None of the projects read has one.
- Whether a maintainer wants to hear about the true findings. Most of them are a project installing a well-known tool the way its documentation says to, which is the reason the rules are off unless a project turns them on.
