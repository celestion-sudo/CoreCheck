# Contributing

1. Create a focused branch from `main`.
2. Add or update a regression test in `tests/`.
3. Run `make lint` and `make test`.
4. Keep findings evidence-based, actionable, and mapped to a CWE where possible.
5. Open a pull request describing the detection logic, false-positive tradeoffs, and validation performed.

Please do not submit real credentials, private keys, malware, or unauthorized target data. Use synthetic fixtures such as `vulnscanx-test-sample.c`.
