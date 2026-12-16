# Contributing

Thank you for helping with Oxarium. Questions, bug reports and ideas are welcome in
[oxarium/oxarium](https://github.com/oxarium/oxarium); security problems go privately through this
repository's **Report a vulnerability** button (see `SECURITY.md`).

## Before a pull request

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Keep a change focused: one topic per pull request, with tests for what it changes.
- Run the checks from the README (formatting, lints, tests) before you push.

## Licence of your contribution

This repository is licensed under the licence in `LICENSE`. By contributing you agree that your
contribution is licensed under the same licence ("inbound = outbound").

## Sign your commits (DCO)

Every commit must carry a `Signed-off-by` line. It certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change,
or otherwise have the right to submit it under this repository's licence.

```sh
git commit -s -m "Describe the change"
```

This adds `Signed-off-by: Your Name <you@example.com>`; use your real name and an address you can be
reached at. Commits without it cannot be merged. To sign off commits you already made:
`git rebase --signoff main`.
