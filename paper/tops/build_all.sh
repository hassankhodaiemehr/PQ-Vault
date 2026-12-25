#!/bin/bash
# builds main and supplement with cross-references (xr); run twice for stable numbers
cd "$(dirname "$0")"
for pass in 1 2; do
  pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1; [ $pass = 1 ] && bibtex main >/dev/null 2>&1
  (cd supp && pdflatex -interaction=nonstopmode supplement.tex >/dev/null 2>&1; [ $pass = 1 ] && bibtex supplement >/dev/null 2>&1)
done
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1; (cd supp && pdflatex -interaction=nonstopmode supplement.tex >/dev/null 2>&1)
for f in main supp/supplement; do echo "== $f: errors $(grep -c '^!' $f.log), undefined $(grep -c 'undefined' $f.log), overfull $(grep -c Overfull $f.log), pages $(pdfinfo $f.pdf | grep Pages | awk '{print $2}')"; done
