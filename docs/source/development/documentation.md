# Building and editing documentation

The documentation lives in `docs/source/` and uses Sphinx with the Furo theme.
Maintained pages use MyST Markdown (`.md`). The generated architecture pages
under `development/architecture/generated/` remain reStructuredText because
`.github/generate_architecture_docs.py` produces them. Run the commands below
from the repository root.

## Build locally

Use a Python version supported by `pyproject.toml` and install the locked
documentation dependencies:

```console
uv sync --frozen --group docs
```

Sphinx renders the checked-in PlantUML diagrams from
`docs/source/diagrams/*.svg`. The diagrams are pre-rendered so hosted builds
do not need Java; after editing a `.puml` file, regenerate the SVGs with a
Java runtime on your `PATH`:

```console
make -C docs diagrams
```

Build HTML with unresolved-reference checks and warnings treated as errors:

```console
uv run --frozen sphinx-build -b html -n -W --keep-going docs/source docs/build/html
```

Open `docs/build/html/index.html` in a browser. For a clean rebuild, add
`-E -a` to the command. To use the Makefile from the repository root:

```console
make -C docs html SPHINXOPTS="-n -W --keep-going"
make -C docs clean html SPHINXOPTS="-n -W --keep-going"
```

The build initializes Django through `docs/source/conf.py`, so it needs the
project environment, not just a standalone Sphinx installation. It does not
require a running application, database migrations, or a database reset.

## Page structure and navigation

Give each page one title. Use one `#` heading followed by `##` sections and
`###` subsections. Use MyST directives for notes, tables, images, and code:

````markdown
# Page title

## Section

```{note}
A note written in MyST Markdown.
```
````

Add new pages to the appropriate `toctree`. Development guides are grouped in
{doc}`overview`; architecture pages are listed in {doc}`architecture/index`.
Link to local source documents with relative paths or Sphinx `doc`/`ref`
roles, so links also work in local builds and hosted versions. Preserve existing
page paths and explicit reference labels when reorganizing content.

After editing, run the strict HTML build and inspect the affected pages in a
browser. Check the sidebar hierarchy, page contents, code blocks, admonitions,
and section links. For the interface guidelines, also check the
{ref}`light-and-dark-mode` section link. Generated architecture pages are
maintained separately; do not edit them by hand or overwrite maintained guides
with generated output.

## Hosted builds

Read the Docs uses `.readthedocs.yaml` to select Python and install the frozen
documentation dependencies. Sphinx enables
unresolved-reference warnings in `conf.py`, and the hosted configuration treats
warnings as build failures. Pull-request previews depend on the Read the Docs
project's integration settings. See {doc}`testing/ci_cd` for the full build
configuration.
