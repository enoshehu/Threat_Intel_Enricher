import json
from pathlib import Path

from threat_intel_enricher.evaluation import dataset, metrics, run
from threat_intel_enricher.scoring import ScoringConfig

FEEDS = Path(__file__).parent / "fixtures" / "feeds"


def test_parse_feodo_skips_comments_headers_private_and_duplicates():
    values = dataset.parse_feed(dataset.FEEDS["feodo"], FEEDS / "feodo.txt")
    assert values == ["45.33.32.156", "8.8.4.4"]


def test_parse_urlhaus_and_tranco():
    assert len(dataset.parse_feed(dataset.FEEDS["urlhaus"], FEEDS / "urlhaus.txt")) == 2
    tranco = dataset.parse_feed(dataset.FEEDS["tranco"], FEEDS / "tranco.csv", limit=2)
    assert tranco == ["google.com", "microsoft.com"]


def test_parse_zipped_feed(tmp_path):
    import zipfile
    path = tmp_path / "tranco.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.write(FEEDS / "tranco.csv", "top-1m.csv")
    assert dataset.parse_feed(dataset.FEEDS["tranco"], path)[0] == "google.com"


def test_build_is_reproducible_and_roundtrips(tmp_path):
    raw = {"feodo": FEEDS / "feodo.txt", "tranco": FEEDS / "tranco.csv"}
    a = dataset.build(raw, per_source=2, seed=7)
    b = dataset.build(raw, per_source=2, seed=7)
    assert a == b
    assert {r.label for r in a} == {"malicious", "benign"}
    out = tmp_path / "labeled.csv"
    dataset.write(a, out, {"seed": 7})
    assert dataset.read(out) == a
    assert json.loads(out.with_suffix(".meta.json").read_text())["seed"] == 7


def test_metrics_math():
    samples = [metrics.Sample(True, 90), metrics.Sample(True, 40), metrics.Sample(True, None),
               metrics.Sample(False, 60), metrics.Sample(False, 10), metrics.Sample(False, None)]
    p = metrics.at_threshold(samples, 50)
    assert (p.tp, p.fn, p.fp, p.tn) == (1, 2, 1, 2)
    assert p.precision == 0.5 and round(p.recall, 3) == 0.333 and round(p.fpr, 3) == 0.333
    best = metrics.recall_at_fpr(samples, 0.0)
    assert best.threshold == 61 and best.recall == 1 / 3


def _answers(source, found, **data):
    return {"source": source, "found": found, "data": data}


def test_score_from_collected_results_without_network(tmp_path):
    results = tmp_path / "results.jsonl"
    vt_bad = _answers("virustotal", True, malicious=30, suspicious=0, harmless=5, undetected=30)
    vt_clean = _answers("virustotal", True, malicious=0, suspicious=0, harmless=70, undetected=5)
    rows = [
        {"value": "a", "type": "sha256", "label": "malicious", "source": "malwarebazaar",
         "answers": {"virustotal": vt_bad}, "errors": {}},
        {"value": "b", "type": "domain", "label": "benign", "source": "tranco",
         "answers": {"virustotal": vt_clean}, "errors": {}},
        {"value": "c", "type": "domain", "label": "benign", "source": "tranco",
         "answers": {}, "errors": {"virustotal": "quota"}},
    ]
    results.write_text("".join(json.dumps(r) + "\n" for r in rows))
    rep = run.report(results, ScoringConfig())
    assert rep["errored"] == 1
    assert rep["at_fpr"].recall == 1.0
    text = run.to_markdown(rep)
    assert "upper bound" in text and "noisy_or" in text and "weighted_mean" in text


def test_collect_is_resumable(tmp_path):
    from test_enricher import VT_BAD, FakeSource

    from threat_intel_enricher.enricher import Enricher

    rows = [dataset.Row("example-c2.top", "domain", "malicious", "x"),
            dataset.Row("example.org", "domain", "benign", "y")]
    src = FakeSource({"example-c2.top": VT_BAD})
    out = tmp_path / "r.jsonl"
    assert run.collect(rows, Enricher([src]), out) == 2
    assert run.collect(rows, Enricher([src]), out) == 0
    assert src.calls == 2
