# Hybrid post-quantum key exchange in an IPsec VPN

Engineering thesis (working title: *Hybrid post-quantum key exchange in an IPsec VPN: implementation and performance evaluation*), Warsaw University of Technology, Faculty of Electronics and Information Technology.

The thesis measures what pure and hybrid ML-KEM (FIPS 203) cost in IKEv2 compared with X25519: for the initial IKE SA, for every rekeying procedure, and on constrained links. It uses an unmodified strongSwan release in a test bed of virtual machines.

## Layout

| Path | Contents |
|---|---|
| `main.tex`, `tex/` | The thesis: front matter in `main.tex`, one file per chapter in `tex/` |
| `bibliografia.bib` | Bibliography (biblatex, biber) |
| `src/` | The WUT thesis class and its title-page PDFs |
| `lab/` | The test bed: VMs, strongSwan build, configurations, checks ([lab/README.md](lab/README.md)) |
| `results/` | Reports of the lab checks ([results/README.md](results/README.md)) |
| `analysis/` | Analysis of the measurements (planned, [analysis/README.md](analysis/README.md)) |
| `scripts/` | Thesis checks and the change-marked review PDF |
| `.github/workflows/thesis.yml` | CI: builds and checks the thesis, keeps the PDF as an artifact |

## Building the PDF

TeX Live 2026 with pdflatex and biber:

```sh
latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=build main.tex
```

The PDF is `build/main.pdf`.

## Checks

`scripts/check-thesis.sh` builds the thesis from a copy of the tracked files and runs the checks that CI runs. It writes nothing into the repository when `--out` points elsewhere:

```sh
scripts/check-thesis.sh --out /tmp/thesis-check                     # draft mode
scripts/check-thesis.sh --out /tmp/thesis-check --mode submission   # final check
```

In draft mode only hard errors fail: build errors, undefined references or citations, duplicate labels, biber errors. Submission mode also fails on overfull boxes, chktex warnings, `\placeholder` and TODO markers. The list of forbidden terms is not stored in the repository: CI reads it from the `FORBIDDEN_PATTERNS` secret, a local run from `~/.config/pqc-thesis/forbidden.txt` (one extended regular expression per line).

## Review rounds

1. Tag the round with a signed tag, `git tag -s review-N -m "Review round N"`, and push it.
2. CI keeps an artifact `thesis-<run>` for 90 days: `main.pdf`, `changes-since-review-<N-1>.pdf` (latexdiff, best effort), the build logs and `SHA256SUMS`.
3. CI also publishes the PDFs and `SHA256SUMS` as a pre-release "Review round N", whose download links work without a GitHub account. It refuses an encrypted PDF, so any reader can annotate it.
4. The link goes to the supervisor by e-mail. The supervisor annotates the PDF, either in the browser (the round's viewer page on GitHub Pages, `viewer/web/review-N.html`: highlight, comment, then Download) or in any PDF reader, and sends the file back.
5. `python3 scripts/extract-comments.py annotated.pdf -o notes/supervisor/<date>-review-N-comments.md` lists the comments page by page as a checklist (needs `pip install pymupdf`). The comments are tracked outside this repository.

A tag `submission-*` runs the checks in submission mode.

## Origin and licence

The thesis class and layout come from the [WUT-Thesis](https://github.com/ArturB/WUT-Thesis) template by Artur M. Brodzki, loosely based on [EiTI-Szablon](https://github.com/pwozniak/EiTI-Szablon) by Piotr Woźniak, distributed under the GNU General Public License v3 ([LICENSE](LICENSE)).
