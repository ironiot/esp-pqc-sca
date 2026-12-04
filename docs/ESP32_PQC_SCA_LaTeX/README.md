# Quantum-Safe but Leaky? Side-Channel Attacks on Post-Quantum Cryptography for ESP32 Microcontrollers

- `main.tex`, `references.bib`: the paper (IEEEtran conference format, TikZ figures, no external image files).
- `ESP32_PQC_Side_Channel_Paper.pdf`: the compiled paper.
- `supplementary/`: scripts, positive control and raw results of the toolchain audit (see `supplementary/README.md`).

Build with `latexmk -pdf main.tex`. The IEEEtran class is in the `texlive-publishers` package on Debian and Ubuntu.

The author block and the acknowledgment are red `\todo{...}` placeholders to be completed before submission.
