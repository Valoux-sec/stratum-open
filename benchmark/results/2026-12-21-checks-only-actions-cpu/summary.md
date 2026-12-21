# How long a checks-only review takes on GitHub's free runner

Run [50907899289](https://github.com/stratum-org/stratum-open/actions/runs/50907899289), 21 Dec 2026, with Stratum's code as of 631fe7a, on `ubuntu-latest` (4 CPUs, no GPU).
It reviewed the newest open PR of each of 19 projects in Python, JavaScript, TypeScript, Go and Rust, leaving out drafts and bots' PRs: 1,048 changed lines in all, a median of 45, with the model off and the default policy. Each PR had a job of its own, so each started on a fresh runner with nothing cached, as a review does.

In seconds:

| Step | Median | Fastest | Slowest |
| --- | --- | --- | --- |
| Check out the project, with its whole history | 2.8 | 1.9 | 22.8 |
| Set up Python and install Stratum with Bandit | 5.6 | 4.7 | 11.1 |
| Review | 4.0 | 2.9 | 5.1 |
| The three together | 14.6 | 9.6 | 32.8 |
| The whole job, as GitHub times it | 20 | 13 | 37 |

- **The review itself took 3 to 5 seconds** on every PR. The rest is getting ready.
- **What varies most is the checkout.** pydantic took 22.8 s and prometheus 15.3 s; no other project took over 7.8 s.

[timings.csv](timings.csv) has every PR. Each job checked out the project (`fetch-depth: 0`), set up Python 3.12, installed Stratum with `pip install "./stratum[bandit]"` and ran `stratum-open review <repo>#<pr> --no-model --checkout project`.

## What it doesn't show

- **Everything the Action does.** This command posts nothing. The Action also writes the comments and the check run, and before the review it runs two short steps, `needs-model` and `action --early`.
- **The triage queue.** From the release after 0.3.0, the example workflow has a second job that rebuilds it after each review, and that one first waits a minute.
- **The wait for a runner,** which GitHub doesn't count in a job's time and which can be far longer than the job. Here it was 6 to 37 minutes, with other benchmarks running in the same organization and at most 8 of these jobs at a time.
- **Private repositories,** which get a smaller runner.
- **Big PRs.** The largest here changes 151 lines.
- **The checks that are off by default,** such as go vet and Clippy, which [build the PR](../2026-11-21-build-checks-actions-cpu/summary.md).

The whole job is longer than the three steps because it also starts and cleans up, and here checked out Stratum's own code, about a second. The pallets/flask job ran twice: the first time, GitHub kept answering 503.
