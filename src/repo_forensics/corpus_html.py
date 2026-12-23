"""Corpus comparison page: same visual grammar as report.html (continuous = fact,
dashed = inference, dotted = unknown), plus a usage-level glyph for the primitive matrix."""

from __future__ import annotations

from html import escape
from pathlib import Path
from urllib.parse import quote

from .html import CSS, JS, slug

STATUS_CLASS = {"CONFIRMED": "fact", "SUPPORTED": "fact-weak", "INFERRED": "infer", "UNKNOWN": "unknown"}
GLYPH_TITLE = {"CALLED": "called by production code", "IMPORTED": "imported by production code",
               "DECLARED": "declared, not imported", "NON_PRODUCTION_ONLY": "tests/examples only"}
USED_LEVELS = ("CALLED", "IMPORTED")
CATEGORY_LABEL = {"boundary": "system-level"}
COMPARISON_TAG = {"DIFFERENT": ("infer", "detected implementations differ"),
                  "SAME": ("infer", "detected implementations match"),
                  "UNDETERMINED": ("unknown", "not comparable: too few implementations detected")}


def e(x) -> str:
    return escape("" if x is None else str(x))


def anchor(ref: str) -> str:
    return "ev-" + "".join(ch if ch.isalnum() else "-" for ch in ref)


class Cites:
    """Collects every cited global evidence reference for the register at the bottom of the page."""

    def __init__(self, lookup: dict):
        self.lookup, self.used = lookup, []

    def chip(self, ref: str) -> str:
        info = self.lookup.get(ref)
        st = info["item"]["status"] if info else "UNKNOWN"
        if ref not in self.used:
            self.used.append(ref)
        short = ref.split("#", 1)[1]
        repo = ref.split("@", 1)[0].split("/")[-1]
        title = info["item"]["claim"] if info else "missing evidence"
        return (f'<a class="chip {STATUS_CLASS.get(st, "unknown")}" href="#{anchor(ref)}" title="{e(repo)}: {e(title)}">'
                f'{e(repo)}·{e(short)}</a>')

    def chips(self, refs, limit: int = 4) -> str:
        refs = list(dict.fromkeys(refs or []))
        more = f' <span class="sub">+{len(refs) - limit}</span>' if len(refs) > limit else ""
        return " ".join(self.chip(r) for r in refs[:limit]) + more


def short_repo(r: str) -> str:
    return r.split("/")[-1]


class Tools:
    """The compared repositories: column index used by the filters, and link to each saved report."""

    def __init__(self, res: dict, reports: dict[str, str]):
        self.repos = [p["repo"] for p in res["repos"]]
        self.index = {r: i for i, r in enumerate(self.repos)}
        self.reports = reports

    def ids(self, repos) -> str:
        return " ".join(str(self.index[r]) for r in self.repos if r in set(repos))

    def link(self, repo: str, label: str | None = None, fragment: str = "") -> str:
        """Link into the repository's own report, or plain text when that report was not saved."""
        text = e(label or short_repo(repo))
        href = self.reports.get(repo)
        if not href:
            return text
        return f'<a class="report" href="{e(href + fragment)}" title="{e(repo)}: open its report">{text}</a>'

    def missing(self, repo: str) -> str:
        return "" if self.reports.get(repo) else '<br><span class="sub">report not saved</span>'


def find_reports(corpus: Path) -> dict[str, str]:
    """Relative link per repository, only for reports that exist next to the page being written."""
    from .corpus import load_index
    return {r["repo"]: quote(Path(r["path"]).as_posix()) + "/report.html" for r in load_index(corpus)["repos"]
            if (corpus / r["path"] / "report.html").is_file()}


def item(keys: list[str], tools: str, text: list, used: str | None = None, count: str = "") -> str:
    """Attributes that make an element filterable: filter keys, tools it appears in, tools that use it, search text."""
    return (f' data-item="{e(" ".join(keys))}" data-tools="{tools}" data-used="{tools if used is None else used}"'
            f' data-s="{e(" ".join(str(t) for t in text if t))}"' + (f' data-count="{count}"' if count else ""))


def glyph(level: str | None, role: str | None) -> str:
    if not level:
        return '<span class="g none" title="not found">·</span>'
    ring = " central" if role == "CENTRAL" else (" supporting" if role in ("SUPPORTING", "INCIDENTAL") else "")
    t = GLYPH_TITLE[level] + (f"; role inferred: {role.lower()}" if role else "")
    return f'<span class="g {level.lower()}{ring}" title="{e(t)}"></span>'


def sec_head(res: dict, tools: Tools) -> str:
    repos = res["repos"]
    rows = "".join(f'<tr><th>{tools.link(p["repo"])}</th><td><span class="path">{e(p["ref"].split("@")[1])}</span>'
                   f'{"" if p["inference"] else " (facts only)"}{tools.missing(p["repo"])}</td></tr>' for p in repos)
    return f"""
<header class="sheet">
  <div class="headline"><p class="kicker">Repository forensics: corpus comparison</p>
  <h1>{len(repos)} repositories, one vocabulary</h1>
  <p class="lede">Common ground by primitive, by role and by pattern, built from {res["facts"]} facts. A statement that
  spans repositories takes the weakest status of its inputs.</p></div>
  <table class="titleblock" aria-label="Title block"><tr><th>Generated</th><td>{e(res["generated_at"][:16].replace("T", " "))} UTC</td></tr>{rows}</table>
</header>
<aside class="legend" aria-label="Line types">
  <span><i class="ln fact"></i>Measured fact</span><span><i class="ln infer"></i>Inference</span>
  <span><i class="ln unknown"></i>Unknown</span>
  <span><span class="g called"></span> called <span class="g imported"></span> imported <span class="g declared"></span> declared only
  <span class="g called central"></span> inferred central</span>
</aside>"""


def sec_profiles(res: dict, tools: Tools) -> str:
    rows = "".join(
        f'<tr{item([], tools.ids([p["repo"]]), [p["repo"], *p["shape"], *p["entry_types"], p["ai"], *p["deterministic_core"]])}>'
        f'<td><b>{tools.link(p["repo"], p["repo"])}</b><br><span class="sub">{e(", ".join(p["shape"]))}</span>{tools.missing(p["repo"])}</td>'
        f'<td class="num">{p["code_lines"]:,}</td><td class="num">{p["components"]}</td>'
        f'<td>{e(", ".join(p["entry_types"]))}</td><td class="num">{e(p["test_ratio"])}</td><td class="num">{e(p["cc_p95"])}</td>'
        f'<td class="infer-text">{e(p["ai"].replace("_", " ").lower())}'
        f'{("<br><span class=sub>without a model: " + e(", ".join(p["deterministic_core"])) + "</span>") if p["deterministic_core"] else ""}</td></tr>'
        for p in res["repos"])
    return (f'<section id="profiles"><h2>Profiles</h2><p class="muted">Ratios and percentiles, not raw sizes, are the '
            f'comparable numbers. The AI column is an inference.</p><div class="scroll"><table class="grid"><thead><tr>'
            f'<th>Repository</th><th>Code lines</th><th>Comp.</th><th>Entry types</th><th>Test/prod</th><th>CC P95</th>'
            f'<th>AI role</th></tr></thead><tbody>{rows}</tbody></table></div></section>')


def sec_primitives(res: dict, cites: Cites, tools: Tools) -> str:
    repos = [p["repo"] for p in res["repos"]]
    head = "".join(f'<th class="rc" data-tool="{tools.index[r]}" title="{e(r)}">{tools.link(r)}</th>' for r in repos)
    body = []
    for row in res["primitives"]:
        cells = []
        for r in repos:
            c = row["cells"].get(r)
            if not c:
                cells.append(f'<td class="rc" data-tool="{tools.index[r]}">{glyph(None, None)}</td>')
                continue
            lv = c.get("library_levels", {})
            extra = [f"{lib} (declared only)" for lib, lvl in sorted(lv.items())
                     if lvl in ("DECLARED", "NON_PRODUCTION_ONLY") and lib not in c["libraries"]]
            libs = e(", ".join(c["libraries"])) + (f'<br><span class="sub">{e(", ".join(extra))}</span>' if extra else "")
            ref = f'<br><span class="sub">{e(", ".join(c.get("refined") or []))}</span>' if c.get("refined") else ""
            found = e(" ".join([*lv, *c["libraries"], *(c.get("refined") or [])]))
            cells.append(f'<td class="rc" data-tool="{tools.index[r]}" data-s="{found}">{glyph(c["usage_level"], c.get("role"))}<br><span class="sub">{libs}</span>{ref}'
                         f'<div class="mini">{cites.chips(c["evidence"], 1)}</div></td>')
        cls = ' class="shared"' if row["shared"] else ""
        used = [r for r, c in row["cells"].items() if c["usage_level"] in USED_LEVELS]
        attrs = item(["kind:primitive", f'category:{row["category"]}', f'primitive:{row["primitive"]}'], tools.ids(row["cells"]),
                     [row["primitive"], row["category"], CATEGORY_LABEL.get(row["category"], "")], tools.ids(used), "primitive")
        body.append(f'<tr{cls}{attrs}><td><b>{e(row["primitive"])}</b><br><span class="sub">{e(CATEGORY_LABEL.get(row["category"], row["category"]))}; '
                    f'used by {row["used_by"]} of {len(repos)}</span></td>{"".join(cells)}</tr>')
    shared = [r for r in res["primitives"] if r["shared"]]
    items = lambda rows: "".join(f'<li data-follows="primitive:{e(r["primitive"])}">{e(r["claim"])}.</li>' for r in rows) or "<li>None shared yet.</li>"  # noqa: E731
    domain = items(r for r in shared if r["category"] != "boundary")
    system = items(r for r in shared if r["category"] == "boundary")
    return f"""<section id="primitives"><h2>Shared primitives</h2>
<p class="muted">What each repository computes with, named by the abstraction rather than the library. Rows used by two or
more repositories are drawn heavier.</p><div class="card"><p class="sub">AI, algorithms and storage</p><ul class="tight">{domain}</ul>
<p class="sub">System-level techniques (files, subprocesses, network, dynamic code)</p><ul class="tight">{system}</ul></div>
<div class="scroll"><table class="grid matrix"><thead><tr><th>Primitive</th>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>
</section>"""


def sec_similarity(res: dict, tools: Tools) -> str:
    rows = []
    for s in res["similarity"]:
        j = s["jaccard"] or 0
        rows.append(f'<tr data-pair{item(["kind:primitive"], tools.ids([s["a"], s["b"]]), [*s["shared"], *s["shared_system"]])}>'
                    f'<td>{tools.link(s["a"])} ↔ {tools.link(s["b"])}</td>'
                    f'<td><span class="track solid"><span class="fill solid" style="width:{j * 100:.0f}%"></span></span> {j:.2f}</td>'
                    f'<td class="sub">{e(", ".join(s["shared"]) or "nothing")}</td>'
                    f'<td class="sub">{e(", ".join(s["shared_system"]) or "nothing")}</td></tr>')
    return (f'<section id="similarity"><h2>Overlap</h2><p class="muted">Jaccard index on the sets of AI, algorithm '
            f'and storage primitives each repository imports or calls (1 = identical toolbox, 0 = nothing in common). '
            f'System-level techniques are listed but not scored, because nearly every program uses some.</p><div class="scroll">'
            f'<table class="grid"><thead><tr><th>Pair</th><th>Overlap</th><th>In common</th><th>System-level in common</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div></section>')


def sec_roles(res: dict, cites: Cites, tools: Tools) -> str:
    repos = [p["repo"] for p in res["repos"]]
    cards = []
    for r in res["roles"]:
        cols = []
        for repo in repos:
            x = r["repos"].get(repo)
            if not x:
                cols.append(f'<div class="rcol absent" data-tool="{tools.index[repo]}"><p class="sub">{e(short_repo(repo))}: no component assigned this role</p></div>')
                continue
            comps = "".join(f'<li><b>{tools.link(repo, c["name"].split(".")[-1], "#comp-" + slug(c["name"]))}</b> <span class="sub">({e(c["confidence"])})</span><br>'
                            f'<span class="sub">{e(c["responsibility"])}</span></li>' for c in x["components"])
            impl = e(", ".join(x["implementations"])) or "no implementation detected"
            found = e(" ".join([*(f'{c["name"]} {c["responsibility"]}' for c in x["components"]), *x["implementations"]]))
            cols.append(f'<div class="rcol" data-tool="{tools.index[repo]}" data-s="{found}"><h4>{tools.link(repo)}</h4><ul class="tight">{comps}</ul>'
                        f'<p class="sub">Built with: {impl}</p><p class="cite">{cites.chips(x["evidence"], 2)}</p></div>')
        cls, label = COMPARISON_TAG.get(r["comparison"], ("", ""))
        badge = f'<span class="tag {cls}">{label}</span>' if label else ""
        attrs = item(["kind:role", f'role:{r["role"]}'], tools.ids(r["repos"]), [r["role"], r.get("definition")], count="role")
        cards.append(f'<div class="card infer role"{attrs}><div class="hyp-head"><h3 title="{e(r.get("definition"))}">{e(r["role"])}</h3>'
                     f'<span class="sub">{r["in_repos"]} of {len(repos)} repositories {badge}</span></div>'
                     f'<p class="sub">{e(r.get("definition"))}</p><div class="rgrid">{"".join(cols)}</div></div>')
    return (f'<section id="roles"><h2>Same role, different implementation</h2><p class="muted">Roles come from the '
            f'controlled vocabulary and are assigned by inference, so every card is dashed. "Built with" lists the '
            f'measured library signals inside those components that can implement the role (per the vocabulary). '
            f'"No implementation detected" means the scan found no such signal: the code may be the repository\'s own or use an '
            f'unrecognized library, so it is never counted as a difference.</p>{"".join(cards)}</section>')


def sec_patterns(res: dict, cites: Cites, tools: Tools) -> str:
    repos = [p["repo"] for p in res["repos"]]
    head = "".join(f'<th class="rc" data-tool="{tools.index[r]}" title="{e(r)}">{tools.link(r)}</th>' for r in repos)
    rows = []
    for p in res["patterns"]:
        cells = []
        for repo in repos:
            x = p["repos"].get(repo)
            if not x:
                cells.append(f'<td class="rc" data-tool="{tools.index[repo]}"><span class="sub">not proposed</span></td>')
                continue
            conf = x["confidence"] or 0
            cells.append(f'<td class="rc" data-tool="{tools.index[repo]}" data-s="{e(x["claim"])}" title="{e(x["claim"])}"><span class="track"><span class="fill" style="width:{conf * 100:.0f}%">'
                         f'</span></span><br><span class="sub">{conf:.2f} {e(x["status"].lower())}</span>'
                         f'<div class="mini">{cites.chips(x["evidence"], 1)}</div></td>')
        attrs = item(["kind:pattern", f'pattern:{p["pattern"]}'], tools.ids(p["repos"]),
                     [p["pattern"], p.get("definition"), p.get("family")], count="pattern")
        rows.append(f'<tr{attrs}><td><b>{e(p["pattern"])}</b></td>{"".join(cells)}</tr>')
    fams = "".join(
        f'<li{item(["kind:pattern", *("pattern:" + m for m in f["members"])], tools.ids(f["repos"]), [f["family"], "family", *f["members"]])}>'
        f'<b>{e(f["family"])}</b> family ({e(", ".join(f["members"]))}): {f["in_repos"]} of {len(repos)} repositories, '
        + ", ".join(f'{e(short_repo(r))} as {e(x["pattern"])} {x["confidence"]:.2f}' for r, x in sorted(f["repos"].items()))
        + f' <span class="sub">({e(f["status"].lower())}: weakest input)</span></li>' for f in res.get("pattern_families", []))
    fam_html = f'<div class="card infer"><p class="sub">Pattern families</p><ul class="tight">{fams}</ul></div>' if fams else ""
    return (f'<section id="patterns"><h2>Architecture patterns</h2>{fam_html}<p class="muted">Confidence of each pattern hypothesis '
            f'per repository; "not proposed" means no hypothesis was written, not that the pattern is absent.</p>'
            f'<div class="scroll"><table class="grid matrix"><thead><tr><th>Pattern</th>{head}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div></section>')


def sec_register(cites: Cites, tools: Tools) -> str:
    out = []
    for ref in cites.used:
        info = cites.lookup.get(ref)
        if not info:
            out.append(f'<details class="ev unknown" data-evidence id="{anchor(ref)}"><summary>{e(ref)}: missing</summary></details>')
            continue
        x = info["item"]
        repo, eid = info["repo"], ref.split("#", 1)[1]
        in_report = f'<p class="cite">{tools.link(repo, f"See {eid} in the {short_repo(repo)} report", "#" + eid)}</p>' if repo in tools.reports else ""
        locs = []
        for lc in x["evidence"][:6]:
            f, ln = lc.get("file"), lc.get("line")
            link = ""
            if f:
                url = f'https://github.com/{info["repo"]}/blob/{info["sha"]}/{f}' + (f"#L{ln}" if ln else "")
                link = f'<a class="path" href="{e(url)}" target="_blank" rel="noopener">{e(f)}{f":{ln}" if ln else ""}</a>'
            locs.append(f'<li>{link} {e(lc.get("symbol") or "")} <span class="sub">{e(lc.get("detail") or "")}</span></li>')
        found = e(" ".join([x["claim"], *(str(lc.get(k)) for lc in x["evidence"][:6] for k in ("file", "symbol") if lc.get(k))]))
        out.append(f'<details class="ev {STATUS_CLASS[x["status"]]}" data-evidence="{tools.index.get(repo, "")}" data-s="{found}" id="{anchor(ref)}"><summary><span class="eid">{e(ref)}</span>'
                   f'<span class="st">{e(x["status"].lower())}</span> {e(x["claim"])}</summary><div class="evbody">'
                   f'<ul class="locs">{"".join(locs)}</ul>{in_report}</div></details>')
    return (f'<section id="evidence"><h2>Evidence register</h2><p class="muted">Global references '
            f'(<span class="path">owner/repo@commit#EV-id</span>) to every bundle cited on this page; source links '
            f'point to each pinned commit.</p>{"".join(out)}</section>')


def sec_filters(res: dict, tools: Tools) -> str:
    """Search and filters. Hidden until the script runs, so the page still reads in full without JavaScript."""
    def options(kind: str, names) -> str:
        return "".join(f'<option value="{e(f"{kind}:{n}")}">{e(CATEGORY_LABEL.get(n, n))}</option>' for n in sorted(set(names)))

    boxes = "".join(f'<label title="{e(r)}"><input type="checkbox" name="tool" value="{i}" data-name="{e(r)}">{e(short_repo(r))}</label>'
                    for i, r in enumerate(tools.repos))
    return f"""<form id="filters" class="filters" role="search" aria-label="Search and filter the comparison" autocomplete="off" hidden>
  <label class="q">Search <input type="search" name="q" placeholder="primitive, library, role, pattern"></label>
  <label>Show <select name="show"><option value="">Everything</option>
    <optgroup label="Primitives"><option value="kind:primitive">All primitives</option>{options("category", (r["category"] for r in res["primitives"]))}</optgroup>
    <optgroup label="Roles"><option value="kind:role">All roles</option>{options("role", (r["role"] for r in res["roles"]))}</optgroup>
    <optgroup label="Patterns"><option value="kind:pattern">All patterns</option>{options("pattern", (p["pattern"] for p in res["patterns"]))}</optgroup>
  </select></label>
  <label>In common <select name="common"><option value="">Any</option><option value="shared">Shared by 2 or more tools</option>
    <option value="all">Used by every selected tool</option><option value="one">Used by only one tool</option></select></label>
  <fieldset><legend>Tools</legend>{boxes}</fieldset>
  <p class="count"><span id="count" role="status"></span> <button type="reset">Clear filters</button></p>
</form>
<p id="nomatch" class="card" hidden>Nothing in the comparison matches these filters.</p>"""


FILTER_JS = """
(function(){
var form=document.getElementById('filters'),f=form.elements,all=function(q,root){return Array.from((root||document).querySelectorAll(q));};
var norm=function(s){return (s||'').toLowerCase().replace(/[^\\p{L}\\p{N}]+/gu,' ').trim();};
var ids=function(s){return s?s.split(' '):[];};
var items=all('[data-item]').map(function(el){return {el:el,keys:ids(el.dataset.item),tools:ids(el.dataset.tools),used:ids(el.dataset.used),
  text:norm(el.dataset.s),count:el.dataset.count,pair:'pair' in el.dataset,
  cells:all('[data-tool][data-s]',el).map(function(c){return {tool:c.dataset.tool,text:norm(c.dataset.s)};})};});
var cells=all('[data-tool]'),follows=all('[data-follows]'),boxes=all('input[name=tool]',form);
var evidence=all('[data-evidence]').map(function(el){return {el:el,tool:el.dataset.evidence,text:norm(el.dataset.s)};});
var sections=all('main > section'),blocks=all('main > section .scroll, main > section > .card:not([data-item])');
function apply(){
  var terms=norm(f.q.value).split(' ').filter(Boolean),show=f.show.value,common=f.common.value;
  var sel=boxes.filter(function(b){return b.checked;}).map(function(b){return b.value;});
  var on=function(t){return !sel.length||sel.includes(t);};
  var hit=function(text){return terms.every(function(t){return text.includes(t);});};
  var totals={primitive:[0,0],role:[0,0],pattern:[0,0]},keys=new Set();
  items.forEach(function(it){
    var ok=it.pair&&sel.length>1?it.tools.every(on):it.tools.some(on);
    ok=ok&&(!show||it.keys.includes(show));
    if(ok&&common&&it.keys.length&&!it.pair){
      ok=it.used.some(on)&&(common==='shared'?it.used.length>1:common==='one'?it.used.length===1:
        boxes.every(function(b){return !on(b.value)||it.used.includes(b.value);}));}
    ok=ok&&hit([it.text].concat(it.cells.filter(function(c){return on(c.tool);}).map(function(c){return c.text;})).join(' '));
    it.el.hidden=!ok;
    if(it.count){totals[it.count][1]++;if(ok)totals[it.count][0]++;}
    if(ok)it.keys.forEach(function(k){keys.add(k);});
  });
  cells.forEach(function(c){c.hidden=!on(c.dataset.tool);});
  follows.forEach(function(el){el.hidden=!keys.has(el.dataset.follows);});
  var active=terms.length||show||common;
  var cited=new Set(all('[data-item]:not([hidden]) a.chip').filter(function(a){return !a.closest('[hidden]');})
    .map(function(a){return a.getAttribute('href').slice(1);}));
  evidence.forEach(function(x){x.el.hidden=!(on(x.tool)&&(!active||cited.has(x.el.id)||(terms.length&&!show&&!common&&hit(x.text))));});
  var gone=function(el){var inner=all('[data-item],[data-follows],[data-evidence]',el);
    return inner.length>0&&inner.every(function(x){return x.hidden;});};
  blocks.concat(sections).forEach(function(el){el.hidden=(active||sel.length>0)&&gone(el);});
  document.getElementById('nomatch').hidden=sections.some(function(s){return !s.hidden;});
  document.getElementById('count').textContent=Object.keys(totals).map(function(k){
    return totals[k][0]+' of '+totals[k][1]+' '+k+'s';}).join(', ');
  form.querySelector('button').disabled=!(active||sel.length);
}
function save(){
  var p=new URLSearchParams();
  ['q','show','common'].forEach(function(k){if(f[k].value)p.set(k,f[k].value);});
  boxes.forEach(function(b){if(b.checked)p.append('tool',b.dataset.name);});
  var q=p.toString();
  try{history.replaceState(null,'',location.pathname+(q?'?'+q:'')+location.hash);}catch(err){}
}
function load(){
  var p=new URLSearchParams(location.search);
  f.q.value=p.get('q')||'';
  ['show','common'].forEach(function(k){f[k].value=p.get(k)||'';if(f[k].selectedIndex<0)f[k].value='';});
  boxes.forEach(function(b){b.checked=p.getAll('tool').includes(b.dataset.name);});
}
form.addEventListener('input',function(){apply();save();});
form.addEventListener('submit',function(ev){ev.preventDefault();});
form.addEventListener('reset',function(){setTimeout(function(){apply();save();});});
form.hidden=false;load();apply();
})();
"""

EXTRA_CSS = """
[hidden]{display:none!important}
.filters{background:var(--paper);border-bottom:2px solid var(--ink);margin:0 -16px;padding:10px 16px;display:flex;flex-wrap:wrap;
gap:8px 16px;align-items:center;font-size:.93rem}
.filters label{display:inline-flex;gap:6px;align-items:center}.filters .q{flex:1 1 260px}.filters .q input{flex:1;min-width:0}
.filters input[type=search],.filters select,.filters button{font:inherit;color:var(--ink);background:var(--card);border:1.5px solid var(--ink);
padding:4px 8px;border-radius:0;max-width:100%}
.filters :focus-visible{outline:2px solid var(--link);outline-offset:2px}.filters button{cursor:pointer}
.filters button:disabled{opacity:.45;cursor:default}
.filters fieldset{border:0;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:4px 14px;align-items:center;min-width:0}
.filters legend{float:left;padding:0;margin-right:10px}
.filters .count{margin:0 0 0 auto;color:var(--ink-2)}.filters .count button{margin-left:8px}
@media (min-width:721px) and (min-height:600px){.filters{position:sticky;top:calc(env(safe-area-inset-top,0px) + 41px);z-index:4}
[id]{scroll-margin-top:calc(env(safe-area-inset-top,0px) + 150px)}}

.matrix th.rc,.matrix td.rc{text-align:center;min-width:110px}
.matrix tr.shared td:first-child{border-left:4px solid var(--ink)}
.g{display:inline-block;width:16px;height:16px;vertical-align:middle;margin:0 2px;border:2px solid var(--ink)}
.g.called{background:var(--ink)}.g.imported{background:linear-gradient(135deg,var(--ink) 50%,transparent 50%)}
.g.declared{background:transparent}.g.non_production_only{border-style:dotted;border-color:var(--phantom)}
.g.none{border:none;width:auto;height:auto;color:var(--ink-2)}
.g.central{outline:2.5px dashed var(--hidden);outline-offset:3px}
.g.supporting{outline:1.5px dashed var(--rule);outline-offset:3px}
.mini{margin-top:4px}.mini .chip{font-size:.7rem}
.rgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:8px}
.rcol{background:var(--card);border:1px solid var(--rule);padding:8px 10px}.rcol.absent{border-style:dotted;border-color:var(--phantom);background:transparent}
.rcol h4{margin:0 0 4px;font-family:"Barlow Condensed",system-ui,sans-serif;font-size:1.05rem}
.track.solid{border:1.5px solid var(--ink)}.fill.solid{background:var(--ink)}
"""


def render_compare(res: dict, path: Path, lookup: dict) -> Path:
    cites = Cites(lookup)
    tools = Tools(res, find_reports(Path(path).parent))
    parts = [sec_head(res, tools),
             '<nav class="toc" aria-label="Sections"><a href="#primitives">Primitives</a><a href="#similarity">Overlap</a>'
             '<a href="#roles">Roles</a><a href="#patterns">Patterns</a><a href="#profiles">Profiles</a>'
             '<a href="#evidence">Evidence</a></nav>',
             sec_filters(res, tools),
             sec_primitives(res, cites, tools), sec_similarity(res, tools), sec_roles(res, cites, tools),
             sec_patterns(res, cites, tools), sec_profiles(res, tools)]
    parts.append(sec_register(cites, tools))
    parts.append(f'<footer>Generated by repo-forensics corpus compare from {res["facts"]} facts across '
                 f'{len(res["repos"])} validated bundles. {e(res["rule"])}</footer>')
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Corpus comparison: repo-forensics</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Barlow:wght@400;600&family=Barlow+Condensed:wght@600&family=JetBrains+Mono&display=swap" rel="stylesheet">
<style>{CSS}{EXTRA_CSS}</style></head><body><main>{"".join(parts)}</main><script>{FILTER_JS}{JS}</script></body></html>
"""
    path.write_text(doc, encoding="utf-8")
    return path
