# AegisAIS arXiv paper candidate

`aegisais.tex` is a research-paper candidate based on the project's authored synthetic benchmark. It reports a full run with zero evaluation errors and includes the machine-readable result. The benchmark remains small and does not establish operational endpoint efficacy.

## Build

With Tectonic installed, run from the project root:

```bash
tectonic paper/aegisais.tex --outdir paper
```

This writes `paper/aegisais.pdf`. The TeX source uses standard packages and a self-contained bibliography; for arXiv, submit the `.tex` source rather than build intermediates or the local README.

## Before submission

- Author details supplied for this draft: Kanish Patidar, LNCT Bhopal. Confirm this metadata in the final PDF.
- The full benchmark has been re-run on an unrestricted host with zero errors; the raw machine-readable result is `paper/benchmark-reference.json`. Confirm the exact command and environment when preparing the artifact package.
- Publish an immutable source revision, add its stable URL and revision to the manuscript, and include the raw full-run JSON in that public revision.
- Compile the TeX, inspect the complete rendered PDF, verify the references and metadata, then confirm the selected arXiv category (`cs.CR`).
- Keep all reported rates explicitly scoped to the small, authored synthetic corpus; the 0/14 benign sample is not an estimate of operational false-positive rate.
