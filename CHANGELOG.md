# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- `examples/corpus-ai-tools/` now compares eight tools: LightRAG, Khoj, smolagents, Aider and Haystack join simonw/llm,
  graphrag and private-gpt. Each new report has a validated inference layer.
- Corpus comparison includes system-level techniques (file I/O, subprocesses, network, dynamic code) in the shared
  primitives, and per pair as `shared_system`. The Jaccard index still covers only AI, algorithm and storage primitives.
- Corpus roles carry `comparison` (`DIFFERENT`, `SAME`, `UNDETERMINED`, `SINGLE_REPOSITORY`), `detected_in` and `undetected_in`.
- `compare.html`: search, filters (tool, primitive category, role, pattern, what the tools have in common), and
  links from each tool, component and evidence item to the tool's own `report.html`. A missing report is
  labelled instead of linked.

### Fixed
- Any `boto3` import counted as object storage, although boto3 covers every AWS service. Signatures can now name the
  SDK `services` they match: S3 clients are object storage, Bedrock and SageMaker runtime clients are hosted model
  inference (`aws-model-inference`).
- Importing a library only for its exception classes (`except sqlite3.OperationalError`) counted as using it.
- Django's ORM had no signature, so projects that store data through it showed no relational database.
- `examples/corpus-ai-tools/` referenced a `bundles/` folder that was never committed, so `corpus compare` failed with
  "file not found". The original three bundles are now included and were produced with v0.2; a test rebuilds the example.
- The same commit could yield different evidence order, and so a different `evidence_digest`, from run to run (ties
  between equally imported modules, environment-variable locations, component edges).
- `corpus compare` stamped the current time into its output; `generated_at` is now the date of the newest bundle, so an
  unchanged corpus reproduces the same files byte for byte.
- A role with no detected implementation in one repository was reported as "implementations differ". Only detected
  implementations are now compared, and `differs` is true only when at least two of them were found and disagree.

## [0.2.0] - 2026-10-12

### Added
- `report.html`: self-contained visual report. Evidence status is encoded with technical-drawing line
  types (continuous = fact, dashed = inference, dotted = unknown); component map as inline SVG layered by
  dependency depth; every evidence location links to the exact source line at the pinned commit.
- `repo-forensics render <dir>`: rebuilds the HTML, including `hypotheses.json` only if the bundle validates.
- Corpus layer: `repo-forensics corpus add | compare`. Fact table of triples with global evidence references
  (`owner/repo@sha12#EV-id`); comparisons by shared primitive, by role (same role, different implementation)
  and by architecture pattern with pattern families; weakest-link status for cross-repository statements;
  `compare.html` with a self-contained evidence register.
- Controlled vocabularies `data/vocab/roles.yaml` (19 roles with `implemented_by`) and `patterns.yaml`
  (12 patterns with `parent`); `hypotheses.json` now requires component `roles` and hypothesis `pattern_id`.
- Signatures: hierarchical Leiden / community detection (graspologic, graspologic_native, leidenalg),
  spaCy/NLTK, Azure Blob, Cosmos DB, Azure AI Search, pluggy/stevedore.

- Tier 1 analyzer adapters: ruff (SARIF reader), vulture, bandit; tool findings recorded as tool-output facts
  with tool versions and commands.
- Tier 2 (`--tier 2`, executes code): disposable copy, fresh venv, wheels-only install, scrubbed environment,
  CPU/file limits; entry-point probes (`--help`), pytest under coverage.py, runtime call graph via PEP 669
  `sys.monitoring` (stdlib-only probe), deptry and mypy in the installed environment; full run manifest.
- Fusion rules: dead code (static claim vs execution), runtime reachability of static orphans and signals,
  runtime-only coupling and third-party dispatchers, dependency hygiene (deptry vs static scan), security
  (bandit severity/confidence), test and type summaries. Independence and shared blind spots are explicit.
- HTML report section "Analyzers and run" with fused findings; checklist gates for analyzers, dynamic run, fusion.

### Changed
- `--ref` with an abbreviated SHA now fails with a clear message (shallow fetch needs the full SHA).

### Fixed
- Corpus role table credited every library in a component to each of its roles (e.g. an S3 client as an
  LLM-adapter implementation); implementations are now filtered by the role's `implemented_by`.
- Matrix cells counted declared-only libraries (e.g. `anthropic`) as used.
- Found while building Tier 2 on simonw/llm: the call-graph probe took the starting function's own frame
  as its caller; `<frozen ...>` pseudo-files were treated as repository files; vulture reports decorated
  functions at the decorator line (no coverage match for all Click commands); `from pkg import x`
  re-exports were reported as runtime-only coupling; dataclass-generated code was reported as an external
  dispatcher; a platform-conditional dependency was "unused" by two methods sharing one blind spot.

## [0.1.0] - 2026-10-09

### Added
- CLI `repo-forensics analyze | validate`; Python package with JSON schemas for report, evidence and hypotheses.
- Safe acquisition: single-commit shallow fetch, hooks/submodules/LFS disabled, symlinks as plain files, credentials stripped.
- Fingerprint: languages, LOC by file class, manifests, build systems, CI, package roots.
- Python measurement: AST import graph with module/lazy/TYPE_CHECKING edges, sibling-import resolution,
  fan-in/out, Tarjan SCC cycles (runtime and import-time), hubs, god-module and oversized-module signals, orphans.
- Dependency inventory from pyproject (PEP 621, PEP 735, Poetry), requirements, setup.cfg, setup.py (AST only), Pipfile.
- Entry-point detection: console scripts, entry-point groups, `__main__`, main guards, FastAPI/Flask/Celery/Typer/Click/MCP/… constructors.
- Signature database (AI, algorithms, storage, process boundaries) with DECLARED/IMPORTED/CALLED levels and call-level refinement.
- Directory-based components with dependency depth, component cycles, and automatic splitting of dominant components.
- Complexity distribution via lizard (tier 1); static test inventory.
- Evidence model with content digest; validator enforcing fact/inference separation.
- Claude Code skill (`skills/repo-forensics`) with inference guide and evidence-model reference.
- Worked example: `examples/simonw-llm/`.

### Fixed during validation on real repositories (pre-release)
- Internal modules named like third-party packages (e.g. `flask.*` inside Flask) were matched as signatures.
- Manifests under `examples/`, `tests/`, `docs/` were treated as runtime dependencies.
- `TYPE_CHECKING`-only imports were flagged as undeclared dependencies.
- `ulid` / `python-ulid` style name mismatches; added prefix/suffix heuristics.
- Declaring `numpy` was reported as declaring FFT (submodule signatures no longer use DECLARED).
- Libraries with a CLI were classified only as CLI applications.
- Packages named `demo`/`examples` were classified as auxiliary code.
- Sequential evidence ids allowed stale inferences to validate; added `evidence_digest` binding.
- Self-analysis flagged `_analyze` at cyclomatic complexity 336; refactored into phase methods.
