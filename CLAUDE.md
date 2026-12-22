# DNS Exfiltration Detector

Python command-line tool that analyses DNS traffic (live or from PCAP files) and gives each
machine a risk score from 0 to 100, to reveal DNS tunnels, data exfiltration and DGA domains.
Academic project, 4th-year cybersecurity engineering.

- Full requirements (French): `docs/cahier_des_charges.pdf`. It is the reference for scope.
- Work plan and current status: `PLAN.md`. **Read it at the start of every session.**

## How we work

1. Work on **one phase of `PLAN.md` at a time**. Never start the next one without my approval.
2. Before coding a phase, summarise what you will build and which files change. Wait for my OK.
3. Write the tests listed in the phase together with the code.
4. A phase is ready for review only when `pytest` and `flake8` both pass. Show me the real output.
5. Then stop. Give me the "Check it yourself" commands and explain the new code in simple
   terms, because I must defend it orally.
6. Tick the automated boxes in `PLAN.md` yourself. **Never tick "Checked by me"**: that is mine.
7. Suggest a commit message. Do not commit or push unless I ask.

If a requirement is unclear or two requirements conflict, ask. Do not guess silently.

## Honesty rules

- Never invent a metric, a capture or a test result. Every number comes from a command that ran.
- Never weaken, skip or delete a test to make it pass. Fix the code, or tell me the test is wrong.
- Never tune thresholds or the model on the final test set.
- If a target is missed (for example recall below 95 %), report the real value and the likely cause.

## Security and ethics rules

- The tool is **passive**: nothing in `src/` may send a packet or make a network connection.
  Do not use Scapy's `send`, `sendp`, `sr`, `sr1`, `srp`, or any DNS resolver there.
- Scripts in `lab/` may only write files. They never send traffic. `src/` never imports `lab/`.
- iodine and dnscat2 run only inside the isolated VMs, started by me. Never install or run them
  on Windows.
- No real personal data in captures, datasets, alerts or commits.
- Only load `.joblib` files produced by this project: loading an untrusted one can execute code.
- Validate every user input: file paths, interface names, configuration values.

## Environment

- Development on **Windows** (PowerShell), final demo on **Ubuntu 24.04**. Code must run on both:
  use `pathlib`, explicit `encoding="utf-8"`, and no OS-specific commands in `src/`.
- Python **3.12** in `.venv`. All versions pinned with `==` in `requirements.txt`.
  The scikit-learn version must be identical on both systems, or the saved model may not load.
- Live capture needs Npcap and an administrator terminal on Windows, or `sudo` on Linux.
- Libraries: scapy, dnspython, pandas, numpy, scikit-learn, joblib, matplotlib, PyYAML,
  tldextract, pytest, flake8. Ask before adding another one.

## Commands

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .

pytest                      # all tests
pytest tests/test_rules.py  # one file
flake8 src tests lab

python -m dnsexfil pcap FILE.pcap --alerts output/alerts.jsonl --report output/report.csv
python -m dnsexfil live --interface "Wi-Fi" --duration 60
python -m dnsexfil train --data data/processed/train.csv --output models/classifier.joblib
```

## Project structure

```
config/rules.yaml        thresholds, rule weights, window size, score levels (documented)
src/dnsexfil/
  cli.py                 sub-commands: live, pcap, train
  config.py              loads and validates rules.yaml
  records.py             dataclasses shared by all modules
  capture.py             packet sources: PCAP file and live interface
  decoder.py             packet -> DnsEvent (queries and responses)
  domains.py             splits a name into subdomain / registered domain / suffix
  features.py            indicators per query and per machine/window
  rules.py               threshold rules
  classifier.py          train, save, load, predict
  scoring.py             score 0-100 and level
  alerts.py              JSON alerts
  report.py              CSV report
  pipeline.py            connects everything; same code for live and PCAP
lab/                     offline scripts: synthetic PCAPs, dataset building
tests/                   pytest tests, small reference PCAPs in tests/fixtures/
captures/                real lab captures, with captures/README.md describing each one
data/raw, data/processed datasets
models/                  trained model and its evaluation report
notebooks/               classifier versus thresholds comparison
docs/                    cahier des charges, lab guide, test results
output/                  generated alerts and reports (not committed)
```

Data flow:
`capture -> decoder -> features -> (rules + classifier) -> scoring -> alerts + report`

Live and PCAP modes differ **only** in `capture.py`. Never duplicate analysis logic.

## Technical decisions

### Decoding
- Read PCAPs as a stream with `PcapReader`. Never load a whole file with `rdpcap`.
- A malformed packet is counted, logged at debug level and skipped. It never stops the program.
- Tunnel names can contain **non-ASCII bytes**. Work from raw label bytes decoded as latin-1.
  Do not use dnspython's `to_text()` for indicators: it writes byte 189 as `\189`, which adds
  false digits. A dot inside a label is not a separator, so keep the list of labels.
- DNS over TCP has a 2-byte length prefix. Support messages contained in one segment; count and
  skip the others. This is a documented limit.
- Machine = source IP of a query, destination IP of a response.
- Lower-case names for grouping, but keep the original too.

### Domain splitting
- Use `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, extra_suffixes=["test"])`.
  By default tldextract downloads its list, which breaks the "passive tool" rule.
  Without `extra_suffixes`, `abc.tunnel.test` gives parent `test` instead of `tunnel.test`.

### Time windows
- Fixed windows, 60 s by default, configurable.
- PCAP mode uses **packet timestamps**, never the computer's clock.
- Live mode closes a window by clock, even if no new packet arrives. The alert must come out less
  than 10 s after the window ends.

### Two levels of analysis
- **Group level** = (machine, registered domain): finds tunnels, which use one parent domain.
- **Machine level**: finds DGA, where every name has a *different* parent domain. Grouping by
  domain only would miss it.

### Score
- `score = rule_points + model_points`, rounded, between 0 and 100.
- `rule_points` = sum of the weights of triggered rules, **capped at 60**.
- `model_points = 40 * malicious_share * min(1, distinct_names / 20)`.
  `malicious_share` = share of distinct names where P(tunnel) + P(dga) >= 0.80.
- Group level uses the names of the group. Machine level uses the names answered NXDOMAIN.
- Machine score = highest score among its groups and its machine-level result.
- Levels: normal < 40, suspect 40-69, critical >= 70.
- Consequence, by design: neither rules nor model can reach "critical" alone. They must agree.
- Without a model, the tool still works in rules-only mode, prints a clear warning, and stops at 60.
- Weights, caps and levels live in `config/rules.yaml`, never in the code.

### Classifier
- Three classes: `legit`, `tunnel`, `dga`.
- Baseline: TF-IDF on character n-grams + logistic regression, with a fixed `random_state`.
- Input = name **without the public suffix**, because a DGA's random part is the registered
  domain itself, not a subdomain.
- Predict in batches, not one name at a time.
- Avoid data leakage: no name in both train and test; split by capture session or DGA family;
  replace the lab's tunnel domain in training names so the model cannot memorise `tunnel.test`.

### Alerts
JSON Lines, one object per line:

```json
{"timestamp": "2026-12-28T14:03:00+00:00", "host": "192.168.56.10",
 "parent_domain": "tunnel.test", "score": 92, "level": "critical",
 "reasons": ["412 unique subdomains in 60 s (limit 50)", "97 % of names classified as tunnel"]}
```

`parent_domain` is `null` for a machine-level (DGA) alert. An alert is written from level
"suspect". Every reason gives the measured value, and the limit when there is one.

## Code style

- PEP 8, checked with flake8, maximum line length 100.
- Code, docstrings and CLI messages in English. README and report in French.
- Type hints and a short docstring on every public function.
- Small pure functions for calculations, so they are easy to test.
- Comments explain *why*, not *what*.
- Use `logging`, not `print`, except for the final CLI output.
- For expected errors, show one clear message and exit with a non-zero code. No traceback.
- Prefer simple code I can explain to clever code.

## Out of scope

DNS over HTTPS/TLS, automatic blocking, deployment on a real network, online domain reputation,
endpoint analysis, web interface. The optional improvements A1-A9 wait for Phase 13, except A1
(grouping by registered domain), which is built in from Phase 3.
