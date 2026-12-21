# How long a checks-only review takes on GitHub's free runner

Run [50907899289](https://github.com/stratum-org/stratum-open/actions/runs/50907899289), 21 Dec 2026, with Stratum's code as of 631fe7a, on `ubuntu-latest` (no GPU).
It reviewed 19 open PRs from 19 projects in Python, JavaScript, TypeScript, Go and Rust, 1,048 changed lines in all, with the model off and the default policy. Each PR had a job of its own, so each started on a fresh runner with nothing cached, as a review does.

In seconds:

| Step | Median | Fastest | Slowest |
| --- | --- | --- | --- |
| Check out the project, with its whole history | 2.8 | 1.9 | 22.8 |
| Set up Python and install Stratum with Bandit | 5.6 | 4.7 | 11.1 |
| Review | 4.0 | 2.9 | 5.1 |
| The three together | 14.6 | 9.7 | 32.7 |
| The whole job, as GitHub times it | 20 | 13 | 37 |

- **The review itself took 3 to 5 seconds** on every PR. The rest is getting ready.
- **What varies most is the checkout.** pydantic took 22.8 s and prometheus 15.3 s; no other project took over 7.8 s.

[timings.csv](timings.csv) has every PR.

## What it doesn't show

- **Posting.** It ran `stratum-open review --no-model --checkout`, which posts nothing. The Action also writes the comments and the check run, a few more requests to GitHub.
- **The wait for a runner,** which GitHub doesn't count in a job's time.
- **Big PRs.** The largest here changes 151 lines.
- **The checks that are off by default,** such as go vet and Clippy, which [build the PR](../2026-11-21-build-checks-actions-cpu/summary.md).

The whole job is longer than the three steps because it also starts and cleans up, and here checked out Stratum's own code, about a second. The pallets/flask job ran twice: the first time, GitHub answered its request for the PR with a 503.
