"""Corpus: cross-repository facts, shared primitives, role implementations, weakest-link status."""

import json
import re
import shutil
from html.parser import HTMLParser
from pathlib import Path

import pytest

from repo_forensics.analyze import run
from repo_forensics.corpus import CorpusError, add, compare, compare_implementations, weakest

from .conftest import FILES, write_repo

OTHER = {
    "pyproject.toml": '[project]\nname = "other"\nversion = "0"\ndependencies = ["hnswlib", "openai", "boto3"]\n',
    "other/__init__.py": "",
    "other/search.py": "import hnswlib\nfrom openai import OpenAI\nimport boto3\n\ndef s():\n"
                       "    hnswlib.Index('l2', 4)\n    OpenAI()\n    boto3.client('s3')\n",
}


def hypotheses(report, comp_name, roles, pattern_id, status="INFERRED", conf=0.7):
    comp = next(c for c in report["components"]["items"] if c["name"] == comp_name)
    return {
        "schema_version": "0.1.0", "commit_sha": report["provenance"]["commit_sha"],
        "evidence_digest": report["evidence_digest"],
        "components": [{"name": comp_name, "responsibility": "Searches vectors for queries.", "roles": roles,
                        "status": status, "confidence": conf, "evidence_ids": [comp["evidence_id"]],
                        "files_read": ["x.py"]}],
        "architecture_hypotheses": [{"id": "HY-01", "pattern_id": pattern_id, "pattern": pattern_id,
                                     "claim": "a claim long enough", "status": status, "confidence": conf,
                                     "evidence_ids": [comp["evidence_id"]], "counter_evidence_ids": [],
                                     "counter_evidence_notes": ["searched"], "how_to_falsify": "find something else"}],
        "primitive_roles": [], "ai_assessment": {"classification": "AI_SUPPORTING", "evidence_ids": [], "rationale": "r"},
        "unknowns": [],
    }


@pytest.fixture(scope="module")
def corpus(tmp_path_factory, demo_analysis):
    base = tmp_path_factory.mktemp("corpus")
    a_out, a_rep = demo_analysis
    a = base / "a"
    shutil.copytree(a_out, a)
    (a / "hypotheses.json").write_text(json.dumps(
        hypotheses(a_rep, "demo.retrieval", ["retrieval", "llm-provider-adapter"], "graph-rag", "SUPPORTED", 0.9)))
    other_repo = write_repo(tmp_path_factory.mktemp("other"), OTHER)
    b = base / "b"
    b_rep = run(str(other_repo), b)
    (b / "hypotheses.json").write_text(json.dumps(hypotheses(b_rep, "other.search", ["retrieval"], "rag")))
    c = base / "corpus"
    add(a, c)
    add(b, c)
    return c, compare(c)


def test_weakest_link():
    assert weakest("CONFIRMED", "SUPPORTED", "INFERRED") == "INFERRED"
    assert weakest("CONFIRMED", "UNKNOWN") == "UNKNOWN"


def test_shared_primitives_across_libraries(corpus):
    _, res = corpus
    row = next(r for r in res["primitives"] if r["primitive"] == "approximate-nearest-neighbor")
    assert row["shared"] and row["used_by"] == 2
    assert row["libraries_across_repos"] == ["faiss", "hnswlib"]       # same abstraction, different libraries
    assert next(r for r in res["primitives"] if r["primitive"] == "hosted-llm-inference")["shared"]


def test_facts_use_global_evidence_references(corpus):
    c, _ = corpus
    facts = [json.loads(x) for x in (c / "facts.jsonl").read_text().splitlines()]
    assert all("@" in ev and "#EV-" in ev for f in facts for ev in f["evidence"])
    assert {f["predicate"] for f in facts} >= {"uses_primitive", "has_component", "has_role", "exhibits_pattern"}


def test_role_implementation_is_filtered_by_vocabulary(corpus):
    _, res = corpus
    retrieval = next(r for r in res["roles"] if r["role"] == "retrieval")
    impl = {repo.split("/")[-1]: x["implementations"] for repo, x in retrieval["repos"].items()}
    other = next(v for k, v in impl.items() if k != "demo0" and "faiss" not in " ".join(v))
    assert any("hnswlib" in i for i in other)
    assert not any("boto3" in i or "openai" in i for i in other)    # S3/LLM clients do not implement retrieval
    assert retrieval["status"] == "INFERRED" and retrieval["differs"]


def build_corpus(tmp_path, repos):
    """repos: name -> (source of <name>/work.py, dependencies, roles of that component)."""
    c = tmp_path / "corpus"
    for name, (source, deps, roles) in repos.items():
        repo = write_repo(tmp_path / f"src-{name}", {
            "pyproject.toml": f'[project]\nname = "{name}"\nversion = "0"\ndependencies = {json.dumps(deps)}\n',
            f"{name}/__init__.py": "", f"{name}/work.py": source})
        out = tmp_path / name
        rep = run(str(repo), out)
        comp = rep["components"]["items"][0]["name"]
        hyp = hypotheses(rep, comp, roles, "rag")
        if rep["ai"]["status"] == "NO_AI_SIGNATURE_FOUND":
            hyp["ai_assessment"]["classification"] = "NO_AI_FOUND"
        (out / "hypotheses.json").write_text(json.dumps(hyp))
        assert add(out, c)["inference"]
    return c, compare(c)


OPENAI = "from openai import OpenAI\n\ndef f():\n    return OpenAI()\n"
ANTHROPIC = "import anthropic\n\ndef f():\n    return anthropic.Anthropic()\n"
OWN_CODE = "def f():\n    return 1\n"
READS_FILE = "def f():\n    return open('x').read()\n"


@pytest.mark.parametrize("impls, state, undetected", [
    ({"a": ["x"], "b": []}, "UNDETERMINED", ["b"]),
    ({"a": [], "b": []}, "UNDETERMINED", ["a", "b"]),
    ({"a": ["x"], "b": ["x"], "c": []}, "SAME", ["c"]),
    ({"a": ["x"], "b": ["y"], "c": []}, "DIFFERENT", ["c"]),
    ({"a": []}, "SINGLE_REPOSITORY", ["a"]),
])
def test_undetected_implementations_are_not_compared(impls, state, undetected):
    got = compare_implementations(impls)
    assert (got["comparison"], got["undetected_in"], got["differs"]) == (state, undetected, state == "DIFFERENT")


def test_undetected_implementation_is_not_a_difference(tmp_path):
    c, res = build_corpus(tmp_path, {"withlib": (OPENAI, ["openai"], ["generation"]),
                                     "owncode": (OWN_CODE, [], ["generation"])})
    role = next(r for r in res["roles"] if r["role"] == "generation")
    assert role["comparison"] == "UNDETERMINED" and not role["differs"]
    assert role["undetected_in"] == ["owncode"] and "no implementation detected in owncode" in role["claim"]
    page = (c / "compare.html").read_text()
    assert "implementations differ" not in page and "Built with: no implementation detected" in page


def test_detected_difference_survives_an_undetected_repository(tmp_path):
    c, res = build_corpus(tmp_path, {"one": (OPENAI, ["openai"], ["generation"]),
                                     "two": (ANTHROPIC, ["anthropic"], ["generation"]),
                                     "three": (OWN_CODE, [], ["generation"])})
    role = next(r for r in res["roles"] if r["role"] == "generation")
    assert role["differs"] and role["detected_in"] == ["one", "two"] and role["undetected_in"] == ["three"]
    assert "detected implementations differ" in (c / "compare.html").read_text()


def test_shared_system_level_technique_is_reported(tmp_path):
    c, res = build_corpus(tmp_path, {n: (READS_FILE, [], ["utilities"]) for n in ("one", "two", "three")})
    row = next(r for r in res["primitives"] if r["primitive"] == "filesystem-io")
    assert row["shared"] and row["used_by"] == 3 and row["category"] == "boundary"
    assert all(s["shared_system"] == ["filesystem-io"] for s in res["similarity"])
    assert all(s["jaccard"] is None and s["shared"] == [] for s in res["similarity"])    # listed, not scored
    page = (c / "compare.html").read_text()
    assert ">3 of 3 repositories import or call filesystem-io.</li>" in page and "system-level; used by 3" in page


def test_pattern_family_takes_weakest_status(corpus):
    _, res = corpus
    fam = next(f for f in res["pattern_families"] if f["family"] == "rag")
    assert fam["members"] == ["graph-rag", "rag"] and fam["in_repos"] == 2 and fam["status"] == "INFERRED"


def test_similarity_and_page(corpus):
    c, res = corpus
    s = res["similarity"][0]
    assert 0 < s["jaccard"] < 1 and "approximate-nearest-neighbor" in s["shared"]
    page = (c / "compare.html").read_text()
    assert "Shared primitives" in page and 'id="ev-' in page


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.tags = []
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def having(self, attr):
        return [a for _, a in self.tags if attr in a]

    def report_links(self):
        return [a["href"] for t, a in self.tags if t == "a" and a.get("class") == "report"]


def test_page_links_each_tool_to_its_report(corpus):
    c, res = corpus
    links = Page(c / "compare.html").report_links()
    assert {x.split("#")[0] for x in links} == {f"bundles/{p['repo'].replace('/', '__')}/report.html" for p in res["repos"]}
    fragments = [x for x in links if "#" in x]
    assert any("#comp-" in x for x in fragments) and any("#EV-" in x for x in fragments)
    for x in fragments:
        target, fragment = x.split("#")
        assert fragment in {a["id"] for a in Page(c / target).having("id")}, x


def test_missing_report_is_named_but_not_linked(corpus, tmp_path):
    src, res = corpus
    c = tmp_path / "corpus"
    shutil.copytree(src, c)
    gone, kept = (p["repo"] for p in res["repos"])
    (c / "bundles" / gone.replace("/", "__") / "report.html").unlink()
    compare(c)
    links = Page(c / "compare.html").report_links()
    assert links and all((c / x.split("#")[0]).is_file() for x in links)
    assert {x.split("/")[1] for x in links} == {kept.replace("/", "__")}
    assert "report not saved" in (c / "compare.html").read_text(encoding="utf-8")


def test_page_filters_cover_every_tool_primitive_role_and_pattern(corpus):
    c, res = corpus
    page = Page(c / "compare.html")
    assert next(a for a in page.having("id") if a["id"] == "filters").get("hidden", "") is None    # shown by the script only
    assert [a["data-name"] for a in page.having("data-name")] == [p["repo"] for p in res["repos"]]
    options = {a["value"] for t, a in page.tags if t == "option"}
    items = page.having("data-count")
    assert len(items) == len(res["primitives"]) + len(res["roles"]) + len(res["patterns"])
    assert {k for a in items for k in a["data-item"].split() if not k.startswith("primitive:")} <= options
    assert all(f"role:{r['role']}" in options for r in res["roles"])
    assert all(f"pattern:{p['pattern']}" in options for p in res["patterns"])
    ann = next(a for a in items if "primitive:approximate-nearest-neighbor" in a["data-item"].split())
    assert ann["data-used"] == "0 1"
    assert re.search(r'data-s="[^"]*hnswlib', (c / "compare.html").read_text(encoding="utf-8"))


def test_compare_is_reproducible(corpus):
    c, _ = corpus
    files = ("facts.jsonl", "compare.json", "compare.html")
    index = json.loads((c / "index.json").read_text())
    for r, day in zip(index["repos"], ("2001-01-01", "2001-01-02"), strict=True):
        r["added_at"] = f"{day}T00:00:00+00:00"
    (c / "index.json").write_text(json.dumps(index))
    assert compare(c)["generated_at"] == "2001-01-02T00:00:00+00:00"    # newest input, not the clock
    first = {f: (c / f).read_bytes() for f in files}
    compare(c)
    assert {f: (c / f).read_bytes() for f in files} == first


def test_saved_example_corpus_is_rebuildable(tmp_path):
    saved = Path(__file__).parent.parent / "examples" / "corpus-ai-tools"
    c = tmp_path / "corpus"
    shutil.copytree(saved, c)
    compare(c)
    for f in ("facts.jsonl", "compare.json", "compare.html"):
        assert (c / f).read_bytes() == (saved / f).read_bytes(), f"{f} is stale: run `corpus compare` on {saved.name}"


def test_corpus_rejects_unpinned_bundles(tmp_path):
    repo = write_repo(tmp_path / "r", FILES, git=False)
    out = tmp_path / "o"
    run(str(repo), out)
    with pytest.raises(CorpusError, match="pinned"):
        add(out, tmp_path / "c")


def test_invalid_hypotheses_are_dropped_not_ingested(tmp_path, demo_analysis):
    out, rep = demo_analysis
    b = tmp_path / "b"
    shutil.copytree(out, b)
    h = hypotheses(rep, "demo.retrieval", ["retrieval"], "rag")
    h["evidence_digest"] = "sha256:" + "0" * 32
    (b / "hypotheses.json").write_text(json.dumps(h))
    entry = add(b, tmp_path / "c")
    assert not entry["inference"] and entry["inference_rejected"]
