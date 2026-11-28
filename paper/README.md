# AegisAIS arXiv paper candidate

`aegisais.tex` is a research-paper candidate based on the project's authored synthetic benchmark. It reports a full run with zero evaluation errors and includes the machine-readable result. The benchmark remains small and does not establish operational endpoint efficacy.

## Build

With Tectonic installed, run from the project root:

```bash
tectonic paper/aegisais.tex --outdir paper
```

This writes `paper/aegisais.pdf`. The TeX source uses standard packages and a self-contained bibliography; for arXiv, submit the `.tex` source rather than build intermediates or the local README.

## Before submission

- Author metadata: Kanish Patidar, LNCT Bhopal. The PDF metadata and title page include the author and affiliation; obtain the author's final review before upload.
- Full benchmark: completed with zero errors; raw JSON is `paper/benchmark-reference.json`. Reproduce with `python3 -m aegis_immune.bench --json paper/benchmark-reference.json`.
- Public source: pinned to commit `bec4b40c559308f573dc2a6e222eff6900dcb19b` in the manuscript and includes the raw benchmark report.
- The PDF has been compiled and visually checked. Before arXiv upload, review the final PDF and submit under the selected category `cs.CR`.
- Keep all reported rates explicitly scoped to the small, authored synthetic corpus; the 0/14 benign sample is not an estimate of operational false-positive rate.
