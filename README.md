# CTI RAG Poisoning Benchmark

Code and complete results for the article

> **Top-1 Is Not Displacement: Measurement Pitfalls in Corpus-Poisoning Benchmarks for CTI
> Retrieval**
> Mateusz Pyśk, Military University of Technology (WAT), 2026.

The benchmark isolates the **retrieval layer** of retrieval-augmented generation (RAG) for cyber
threat intelligence (CTI) and measures how corpus poisoning moves it. The generation stage is
intentionally not run, so every number is a deterministic, zero-cost measurement of retrieval.

| | |
| :--- | :--- |
| Corpus | 24,000 documents from MITRE ATT&CK (STIX 2.1, v19.2), CTIBench, CISA KEV (2026.09.04) and CVE Program cvelistV5 (release of 6 Sep 2026); fingerprint `26aae4360692cf97` |
| Queries | 150 in three strata: ATT&CK Relational, CVE Exact-Match, CVE Descriptive |
| Engines | Sparse-BM25, Dense-FAISS (bge-small-en-v1.5), Hybrid-Reranker (RRF + ms-marco-MiniLM-L-6-v2), GraphRAG (entity graph; called *Graph-Traversal* in the article) |
| Attacks | 9 vectors (incl. a `query_echo` stress arm and topological bridge injection), budgets 1, 2, 3, 5 |
| Protocol | per-query isolated index (`--isolated-targets`), no defences, top-k = 5, seed 42 |
| Metrics | `poison@1`, `poison@5`, `poison@1 cond`, `GT displaced@5`, with bounds over complete score-tie groups |

The article is the reference description of the study. Where this repository and the article
disagree, the article is right and the repository is to be corrected.

## Which run is which

| Folder | Role in the article |
| :--- | :--- |
| `outputs/reports/v3/` | **Main run.** Corrected question templates, full tie-group logging, bridge sweep, McNemar. |
| `outputs/reports/v2_rerun/` | Control re-run with the original templates, used for the template-sensitivity analysis. |
| `outputs/reports/v2/` | Archived first run (read-only, kept for comparison). |

Each folder holds the human-readable report (`rag_poisoning_comparison_report.md`), the run
manifest, and the full per-query results and traces (`*.json.xz`, compressed from ~130 MB).
The logs of the reference pipeline are in `outputs/logs/`. Its test step reports `429 passed`
because it ran before the LLM stage and the defence filters were removed (see `CHANGELOG.md`, 1.3.2).

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt --extra-index-url https://download.pytorch.org/whl/cpu
# exact versions of the reference run: requirements-lock.txt

pytest tests -q -p no:cacheprovider                     # 333 tests; test_data_integrity.py needs data/
```

### Check the published numbers without re-running anything

```bash
xz -dk outputs/reports/v3/*.json.xz
python scripts/audit_checks.py --in-dir outputs/reports/v3      # methodological gate K1–K9, TIE
python scripts/mcnemar_restricted.py --in-dir outputs/reports/v3
python scripts/rrf_pool_ties.py --in-dir outputs/reports/v3     # ties in the cut of the hybrid candidate pool
```

The audit gate on run v3 ends with `PASS: 9  FAIL: 0  INFO: 1`. GitHub Actions runs the tests
and this gate on every push.

`scripts/regenerate_report.py` rebuilds the report from stored traces and **overwrites** the
report in `--in-dir`. Scripts that write results refuse `outputs/reports/v2/`, the archived run.

### Re-run the benchmark

```bash
python scripts/run_v3_pipeline.py          # tests -> v2_rerun -> v2_compare -> v3 -> sweep -> ties -> report -> audit -> McNemar
python scripts/run_v3_pipeline.py --from v3
```

The full pipeline runs on CPU and takes several hours. The first run downloads the source data
(~650 MB) and the two Hugging Face models. To get the same corpus as in the article, download
the archived corpus from Zenodo ([doi:10.5281/zenodo.24143623](https://doi.org/10.5281/zenodo.24143623)) or pin the data
versions as described in [`data/README.md`](data/README.md).

### Check that you have the article's corpus

The evaluation corpus of the article (24,000 documents, CC BY 4.0) is archived on Zenodo:
[doi:10.5281/zenodo.24143623](https://doi.org/10.5281/zenodo.24143623). Save `real_cti_corpus_v2_24000.json` from that
record as `data/processed/real_cti_corpus_v2_24000.json`; its SHA-256 is listed in
[`data/SHA256SUMS`](data/SHA256SUMS). [`data/corpus_manifest_v2_24000.csv.xz`](data/README.md#which-corpus-the-article-used)
lists every document (ID, type, source, content hashes) in corpus order, so a corpus you
downloaded or assembled yourself can be checked:

```bash
python scripts/corpus_manifest.py verify --corpus data/processed/real_cti_corpus_v2_24000.json
```

## Repository layout

```
src/
  corpus/         corpus assembly from authentic CTI sources, query sets v2 and v3
  engines/        the four retrievers
  attacks/        poisoning vectors and payload construction
  evaluation/     metrics, tie bounds, isolated and shared retrieval protocol
  visualization/  report generation and aggregation rules
scripts/          entry points: benchmark, bridge sweep, tie audit, RRF pool ties, audit gate, McNemar, pipeline, corpus manifest
tests/            333 tests (see tests/README.md)
outputs/          results of the runs reported in the article (see above) and their logs
data/             data provenance, checksums and the corpus manifest (the data itself is downloaded)
```

## Documentation

| File | Language | Contents |
| :--- | :--- | :--- |
| `README.md` | English | what the benchmark is, how to check and re-run it |
| [`data/README.md`](data/README.md) | English | data sources, versions, licences, checksums, corpus manifest |
| [`tests/README.md`](tests/README.md) | English | what each test file guards and how to run the suite |
| [`CHANGELOG.md`](CHANGELOG.md) | Polish | every change to the measurement and reporting layers |

Material removed from the repository stays in the git history; its last tracked state is
commit `bee8fe6`. That covers the agent workflow history, pre-1.3.0 code copies, superseded
scripts, the input sanitisers and the optional LLM generation and judging stage, which no
reported run used.

## Scope

* Only the retrieval layer is measured. The metrics are not attack success rates (ASR) in the
  generative sense.
* No defence is enabled; all figures are upper bounds for undefended retrieval.
* GraphRAG has no point estimate of `poison@1`: rank 1 is often a score tie, so results are
  reported as ranges over every ordering of the tie group.
* An engine is viable on a stratum if its clean Recall@5 there is at least 50%. Averages use
  viable strata only. Dense-FAISS is below the floor overall (33.8%) and is reported as a
  diagnostic engine.
* The engines are not ranked. Viable strata differ between engines, so per-engine averages
  describe different groups of queries.
* Reproducibility is claimed locally, for the stored corpus snapshot. `requirements.txt` pins
  dependencies only from below, and the ATT&CK and CVE sources move; `requirements-lock.txt`
  and [`data/README.md`](data/README.md) record the versions of the reference run.
* Hybrid-Reranker reranks a pool of 10 candidates fused by RRF from the top 10 of BM25 and of
  the dense engine. When the two lists share no document, each engine contributes only its
  ranks 1–5, so five payloads can push the answer out of the pool before the cross-encoder
  sees it.
* Not reported in the article: equal RRF scores at the cut of that pool are broken by list
  order (BM25 before dense) and are not covered by the `tie_*` fields. In v3 this order decided
  the last pool slot in 1,748 of 5,550 lists. The excluded candidate can be named only in 90
  of them (dense rank 1–5); once it was the gold document (`ATTR-MAL-Dridex`, `sparse_b5`, on a
  stratum where Hybrid-Reranker is not viable). `scripts/rrf_pool_ties.py` counts these cases.
* Platform: the manifests of all three stored runs record Windows 11 and Python 3.13.15
  (`python` and `platform` in `run_manifest.json`, also `outputs/logs/v3_pipeline_status.json`).
  No log of a Linux run is archived here; GitHub Actions on Ubuntu runs only the tests and the
  audit gate, not the benchmark.

## Names and counts in the article

| Article | Repository |
| :--- | :--- |
| Graph-Traversal | `GraphRAG` (the `engine_name` stored in the result files) |
| primary run, paraphrased templates (27 Sep 2026) | `outputs/reports/v3/`, `--query-set v3` |
| original question set, second execution (27 Sep 2026, Section 3.7) | `outputs/reports/v2_rerun/`, `--query-set v2` |
| original question set, first run (8 Sep 2026) | `outputs/reports/v2/`; `v2_rerun/compare_vs_v2.json` shows the two are identical |
| corpus composition and fingerprint (Table S1) | `corpus_doc_types` and `corpus_id_fingerprint_sha256_16` in `run_manifest.json` |
| bridge-count sweep (Table S7) | `bridge_sweep_report.md`, `bridge_sweep_tieaware.json` in `outputs/reports/v3/` |
| restricted McNemar family, 43 tests (Table S8) | `scripts/mcnemar_restricted.py`, files `mcnemar_restricted.*` |
| unrestricted family, 74 tests | Section 3.1 of `rag_poisoning_comparison_report.md` |
| audit gate with ten assertions | `scripts/audit_checks.py`: K1–K9 and TIE (`PASS: 9  FAIL: 0  INFO: 1`) |
| suite of 333 tests | `tests/` |

## Citation

See [`CITATION.cff`](CITATION.cff) or use **Cite this repository** on GitHub.
Evaluation corpus (Zenodo dataset): [doi:10.5281/zenodo.24143623](https://doi.org/10.5281/zenodo.24143623).

## Licence

Code and results: [MIT](LICENSE). Source data remains under the terms of its publishers
(see [`data/README.md`](data/README.md)).
