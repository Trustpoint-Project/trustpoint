# Trustpoint documentation

The Sphinx sources in `docs/source/` use MyST Markdown. The generated pages
under `docs/source/development/architecture/generated/` remain reStructuredText
and are rewritten by `.github/generate_architecture_docs.py`.

Run from the repository root with a supported Python version:

```sh
uv sync --frozen --group docs
uv run --frozen sphinx-build -b html -n -W --keep-going docs/source docs/build/html
```

Open `docs/build/html/index.html`. For a clean rebuild, add `-E -a`.
PlantUML diagrams are committed as SVG; `make -C docs diagrams` re-renders them
from `docs/source/diagrams/*.puml` when a Java runtime is available.

The Makefile uses the same project environment:

```sh
make -C docs html SPHINXOPTS="-n -W --keep-going"
make -C docs clean html SPHINXOPTS="-n -W --keep-going"
```

See [Building and editing documentation](source/development/documentation.md)
for prerequisites, page structure, navigation, and hosted builds.
