#!/bin/bash
pdflatex -interaction=nonstopmode main.tex > /dev/null 2>&1; bibtex main > bib.log 2>&1; pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1; pdflatex -interaction=nonstopmode main.tex > build.log 2>&1
grep -E "^!" main.log | sort | uniq -c | head; grep -E "Warning.*(undefined|multiply)" main.log | sort | uniq -c | head -30; grep -c Overfull main.log; grep -i "warning" bib.log | head; pdfinfo main.pdf | grep Pages
