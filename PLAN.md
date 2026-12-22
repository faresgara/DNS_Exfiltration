# Development plan: DNS Exfiltration Detector

## How to use this file

For each phase:

1. Open a fresh Claude Code session in the project folder and paste the phase's **Prompt**.
2. Read its summary, correct it if needed, then approve.
3. When it stops, run **Check it yourself** and compare with the expected result.
4. If it matches, tick "Checked by me" and commit. If not, paste what you saw to Claude Code.

Do not start a phase while the previous one is unchecked.

## Overview

| Phase | Result | Covers | Where |
|---|---|---|---|
| 0 | Empty project that installs and tests | Maintainability | Windows |
| 1 | Reads a PCAP and lists DNS queries | BF2 | Windows |
| 2 | Indicators for each query | BF3 | Windows |
| 3 | Indicators for each machine | BF4, A1 | Windows |
| 4 | Threshold rules | BF5 | Windows |
| 5 | Score, JSON alerts, CSV report | BF7, BF8, BF9 | Windows |
| 6 | Live capture | BF1 | Windows |
| 7 | Real attack captures | O3 | **VMs** |
| 8 | Dataset and trained classifier | BF6, BF10 | Windows |
| 9 | Classifier added to the score | BF6, BF7 | Windows |
| 10 | Comparison notebook | BF11, T6 | Windows |
| 11 | Robustness and speed | T7, performance | Windows |
| 12 | Full validation T1-T7 and demo | All | **VMs** |
| 13 | Optional improvements | A2-A9 | Both |
| 14 | README and final deliverables | Section 11 | Windows |

Milestones:

- **End of Phase 5:** a working detector, without AI.
- **End of Phase 9:** the complete detector.
- **End of Phase 12:** everything required is validated. If time is short, skip Phase 13.

---

## Phase 0: Project setup

**Goal:** a clean project where the tests and the style check run.

**Before you start:** install Python 3.12, Git, VS Code and Claude Code. Create an empty folder,
put `CLAUDE.md` and `PLAN.md` at its root and the PDF at `docs/cahier_des_charges.pdf`.

**Prompt**
> Read CLAUDE.md and PLAN.md, then do Phase 0 only. Create the folder structure, pinned
> requirements.txt for Python 3.12, pyproject.toml, .flake8, .gitignore, and a CLI skeleton with
> live, pcap and train sub-commands that only print "not implemented yet".

**Tasks**
- [ ] Folder structure from `CLAUDE.md`, package installable with `pip install -e .`
- [ ] `requirements.txt` with exact versions
- [ ] `.gitignore`: `.venv`, `output/`, caches, `data/raw/`
- [ ] CLI skeleton with `--help`

**Automated tests** (`tests/test_cli.py`)
- [ ] `--help` works for the program and for each sub-command
- [ ] An unknown sub-command returns a non-zero exit code

**Check it yourself**
```powershell
python --version              # 3.12.x
python -m dnsexfil --help     # shows live, pcap, train
pytest                        # all pass
flake8 src tests lab          # prints nothing
```

- [ ] **Checked by me**, commit: `chore: project setup`

---

## Phase 1: Read and decode PCAP files (BF2)

**Goal:** turn a PCAP into a clean list of DNS events.

**Prompt**
> Do Phase 1 of PLAN.md. Start with lab/generate_pcaps.py, which writes synthetic PCAPs to disk
> without sending any packet. Then build records.py, capture.py (PCAP only) and decoder.py.

**Tasks**
- [ ] `lab/generate_pcaps.py` with a fixed random seed, creating:
  - [ ] `normal.pcap`: ordinary names, A/AAAA queries and their responses
  - [ ] `tunnel.pcap`: long base32 names under `tunnel.test`, TXT and NULL types
  - [ ] `dga.pcap`: random names, mostly answered NXDOMAIN
  - [ ] `mixed.pcap`: three machines, one for each behaviour
  - [ ] `corrupted.pcap`: a truncated file, and `malformed.pcap`: some broken DNS packets
- [ ] `DnsEvent`: timestamp, machine, query or response, name, labels, type, response code, size
- [ ] Stream reader, and decoder for UDP and TCP port 53
- [ ] `pcap` command prints totals: packets, queries, responses, skipped

**Automated tests** (`tests/test_decoder.py`, `tests/test_capture.py`)
- [ ] The number of decoded queries equals the number generated
- [ ] Names, types, machines and NXDOMAIN codes are correct
- [ ] One DNS message over TCP is decoded
- [ ] A name with non-ASCII bytes is decoded without error and without extra digits
- [ ] Malformed packets are counted and skipped, and the valid ones are kept
- [ ] Traffic that is not DNS is ignored

**Check it yourself**
```powershell
python lab/generate_pcaps.py --output tests/fixtures
python -m dnsexfil pcap tests/fixtures/mixed.pcap
```
Open `mixed.pcap` in Wireshark and filter with `dns.flags.response == 0`. The number of displayed
packets must equal the number of queries printed by your tool.

- [ ] **Checked by me**, commit: `feat: decode DNS traffic from PCAP files`

---

## Phase 2: Indicators per query (BF3)

**Goal:** measure how suspicious a single name looks.

**Prompt**
> Do Phase 2 of PLAN.md: domains.py and the per-query part of features.py, as pure functions.

**Tasks**
- [ ] Split names into subdomain, registered domain and suffix, without any network access
- [ ] Total length, longest label, number of labels, record type
- [ ] Shannon entropy of the subdomain, ignoring dots (0 when there is no subdomain)
- [ ] Digit ratio of the subdomain, ignoring dots

**Automated tests** (`tests/test_domains.py`, `tests/test_features.py`)
- [ ] Entropy: `aaaa` = 0, `aabb` = 1, `abcd` = 2, empty string = 0
- [ ] The example from the cahier des charges, `mzxw6ytboi.4a2f.attaquant.com`:

  | Indicator | Expected |
  |---|---|
  | Total length | 29 |
  | Longest label | 10 |
  | Number of labels | 4 |
  | Entropy | 3.807 |
  | Digit ratio | 0.214 (3 of 14) |

- [ ] `a.b.co.uk` gives parent `b.co.uk`, and `x.y.com.tn` gives `y.com.tn`
- [ ] `abc.def.tunnel.test` gives parent `tunnel.test`
- [ ] `localhost`, the root name and an empty name do not crash

**Check it yourself**
```powershell
pytest tests/test_domains.py tests/test_features.py -v
python -c "from dnsexfil.features import shannon_entropy as e; print(e('google'), e('mzxw6ytboi4a2f'))"
```
The second value must be clearly higher than the first (about 1.92 and 3.81).

- [ ] **Checked by me**, commit: `feat: per-query indicators`

---

## Phase 3: Indicators per machine (BF4, A1)

**Goal:** measure each machine's behaviour over time.

**Prompt**
> Do Phase 3 of PLAN.md: time windows, group-level and machine-level indicators. Respect the
> "Two levels of analysis" section of CLAUDE.md.

**Tasks**
- [ ] Configurable window, 60 s by default, based on packet timestamps
- [ ] For each (machine, registered domain): queries per minute, unique subdomains, share of
      TXT and NULL, mean entropy, mean subdomain length
- [ ] For each machine: NXDOMAIN rate, number of distinct registered domains answered NXDOMAIN
- [ ] `pcap --verbose` prints the indicators as a table

**Automated tests** (`tests/test_windows.py`)
- [ ] Hand-written events give exact expected values
- [ ] Events at 59.9 s and 60.0 s fall in two different windows
- [ ] Two machines querying the same domain are never mixed
- [ ] A window without any response gives an NXDOMAIN rate of 0, not a division error
- [ ] An old PCAP gives the same result whatever today's date is

**Check it yourself**
```powershell
python -m dnsexfil pcap tests/fixtures/mixed.pcap --verbose
```
The tunnel machine has many unique subdomains under **one** domain. The DGA machine has a high
NXDOMAIN rate over **many** domains. The normal machine has neither.

- [ ] **Checked by me**, commit: `feat: per-machine indicators`

---

## Phase 4: Threshold rules (BF5)

**Goal:** configurable rules that explain why they trigger.

**Prompt**
> Do Phase 4 of PLAN.md: config.py, a documented config/rules.yaml and rules.py. Use the starting
> values from the table in the plan.

**Starting values** (guesses, to be calibrated in Phase 9)

| Rule | Level | Triggers when | Weight |
|---|---|---|---|
| R1 | Group | mean subdomain length >= 40 | 10 |
| R2 | Group | mean entropy >= 3.8 | 10 |
| R3 | Group | queries per minute >= 100 | 10 |
| R4 | Group | unique subdomains >= 50 | 20 |
| R5 | Group | TXT + NULL share >= 50 % | 10 |
| R6 | Machine | NXDOMAIN rate >= 50 % | 20 |
| R7 | Machine | distinct NXDOMAIN domains >= 20 | 10 |

Rules using an average or a share (R1, R2, R5, R6) need at least 20 samples in the window. One odd
query is not evidence.

**Tasks**
- [ ] YAML loader that rejects missing keys, wrong types, negative values and unknown rules
- [ ] A rule result contains its id, measured value, limit, weight and a readable reason
- [ ] Each rule can be disabled in the file

**Automated tests** (`tests/test_config.py`, `tests/test_rules.py`)
- [ ] For every rule: just below the limit = no trigger, exactly at the limit = trigger
- [ ] Below the minimum number of samples = no trigger
- [ ] Each invalid configuration gives a message naming the faulty key
- [ ] `normal.pcap` triggers nothing

**Check it yourself**

Run the tool with `--verbose` on `tunnel.pcap`: several rules trigger. Set R4 to `100000` in
`config/rules.yaml` and run again: R4 disappears. Write `abc` as a limit: you get a clear error
without a traceback. Restore the file afterwards.

- [ ] **Checked by me**, commit: `feat: configurable threshold rules`

---

## Phase 5: Score, alerts and report (BF7, BF8, BF9)

**Goal:** the first complete version, without AI.

**Prompt**
> Do Phase 5 of PLAN.md: scoring.py, alerts.py, report.py and pipeline.py. The model part of the
> score must already exist in the formula, but use rules-only mode for now.

**Tasks**
- [ ] Score and levels exactly as described in `CLAUDE.md`
- [ ] Alerts in JSON Lines, written from level "suspect"
- [ ] CSV report, one line per machine, sorted by highest score
- [ ] Clear warning when no model is loaded

**Automated tests** (`tests/test_scoring.py`, `tests/test_alerts.py`, `tests/test_pipeline.py`)
- [ ] Score examples:

  | Rule points | Distinct names | Malicious share | Score | Level |
  |---|---|---|---|---|
  | 0 | 30 | 0 | 0 | normal |
  | 20 | 10 | 0.5 | 30 | normal |
  | 0 | 20 | 1.0 | 40 | suspect |
  | 30 | 20 | 1.0 | 70 | critical |
  | 60 | 30 | 1.0 | 100 | critical |

- [ ] Rule weights adding up to more than 60 are capped at 60
- [ ] Every alert is valid JSON with all required fields and at least one reason
- [ ] `mixed.pcap`: the tunnel machine is ranked first and the normal machine has no alert

**Check it yourself**
```powershell
python -m dnsexfil pcap tests/fixtures/mixed.pcap --alerts output/alerts.jsonl --report output/report.csv
Get-Content output/alerts.jsonl
Import-Csv output/report.csv | Format-Table
```
The tunnel machine is **suspect**, with understandable reasons. It cannot be "critical" yet,
because rules alone stop at 60. That is normal until Phase 9.

- [ ] **Checked by me**, commit: `feat: risk score, JSON alerts and CSV report`

---

## Phase 6: Live capture (BF1)

**Goal:** the same analysis on real-time traffic.

**Before you start:** install Npcap (included with Wireshark) and open the terminal as administrator.

**Prompt**
> Do Phase 6 of PLAN.md: live capture in capture.py, reusing the existing pipeline unchanged.
> The tests must not need administrator rights: feed the pipeline with a fake packet source.

**Tasks**
- [ ] `live --interface NAME [--duration SECONDS]`, and `live --list-interfaces`
- [ ] Capture UDP and TCP port 53
- [ ] Windows close by clock, even when traffic stops
- [ ] Ctrl+C stops cleanly and still writes the report
- [ ] Clear errors for an unknown interface, missing Npcap or missing rights

**Automated tests** (`tests/test_live.py`)
- [ ] The same packets give the same alerts through the fake live source and through the PCAP
- [ ] A window closes less than 10 s after its end with no new packet
- [ ] An unknown interface gives an error message and a non-zero exit code
- [ ] No file in `src/` uses a Scapy sending function

**Check it yourself**
```powershell
python -m dnsexfil live --list-interfaces
python -m dnsexfil live --interface "Wi-Fi" --duration 90 --verbose
```
In another terminal, run `nslookup example.com`: the query must be counted. If you see nothing
while browsing, your browser probably uses DNS over HTTPS, which is out of scope. `nslookup` still
works. Do not commit captures of your own browsing.

- [ ] **Checked by me**, commit: `feat: live DNS capture`

---

## Phase 7: Real captures in the lab (O3)

**Goal:** real tunnel traffic to train and test on. **You do this phase yourself in the VMs.**

**Prompt (Windows)**
> Do Phase 7 of PLAN.md: write docs/lab_guide.md, a step-by-step guide for the lab described in
> the cahier des charges, and a captures/README.md template. Do not run any lab tool yourself.

**Lab setup**
- [ ] VM 1 "victim": Ubuntu 24.04, for example 192.168.56.10
- [ ] VM 2 "attacker": Kali, for example 192.168.56.20
- [ ] Give the VMs Internet access (NAT) only to install the tools and capture normal traffic
- [ ] For attacks, disable NAT and keep only the VirtualBox internal network
- [ ] Check the isolation: `ping 8.8.8.8` must fail on both VMs
- [ ] Take a snapshot of both VMs

**Points to watch**
- **iodine:** use the `-r` option on the client. Otherwise it detects that the server is directly
  reachable and switches to raw UDP, which is not real DNS.
- **dnscat2:** configure a domain (`tunnel.test`) as well as the server address. Otherwise all
  names start with `dnscat.` and the model would only learn that word.
- `tunnel.test` needs no registration: `.test` is reserved for testing.
- Capture on the VM's network interface, not on `lo` and not on iodine's tunnel interface.
- Use only dummy files created for the test.

**Captures to record on the victim** (Wireshark or tshark, filter `port 53`)

| File | Content |
|---|---|
| `normal_1.pcap`, `normal_2.pcap` | Browsing, updates, `dig`; at least 30 min each |
| `iodine_1.pcap`, `iodine_2.pcap` | 1 MB dummy file sent through iodine, two sessions |
| `dnscat2_1.pcap`, `dnscat2_2.pcap` | Command session with dnscat2, two sessions |

Files ending in `_1` are for training and tuning. Files ending in `_2` are for the final test: **do
not look at their results before Phases 10 and 12**. For normal browsing, use no personal account.

- [ ] For each capture, write down in `captures/README.md`: date, tool, options, start time of the
      attack, amount of data sent. You need this to measure the detection delay.

**Check it yourself**

Open `iodine_1.pcap` in Wireshark. The packets must be decoded as **DNS**, with long names ending
in `tunnel.test`. If they are not DNS, `-r` is missing. Then, on Windows:
```powershell
python -m dnsexfil pcap captures/iodine_1.pcap --verbose
python -m dnsexfil pcap captures/dnscat2_1.pcap --verbose
python -m dnsexfil pcap captures/normal_1.pcap --verbose
```
The tunnels must clearly stand out. If the tool crashes on a real packet, fix that and add the
case to the tests before going on.

- [ ] **Checked by me**, commit: `data: laboratory captures`

---

## Phase 8: Dataset and classifier (BF6, BF10)

**Goal:** a model that separates legitimate, tunnel and DGA names.

**Data sources**

| Class | Source |
|---|---|
| legit | Cisco Umbrella top 1M (contains full names with subdomains), plus `normal_1.pcap` |
| dga | UMUDGA dataset, 50 malware families: https://data.mendeley.com/datasets/y8ph45msv8/1 |
| tunnel | Names from `iodine_1.pcap` and `dnscat2_1.pcap`, plus synthetic variants (base32, hex) |

Umbrella list: https://s3-us-west-1.amazonaws.com/umbrella-static/index.html.
Do not use only a list of bare domains such as `google.com` for the legitimate class: the model
would learn "has a subdomain = tunnel".

**Prompt**
> Do Phase 8 of PLAN.md: lab/build_dataset.py, classifier.py and the train command. I downloaded
> the raw files into data/raw. Follow the data leakage rules in CLAUDE.md strictly.

**Tasks**
- [ ] Balanced CSV with the columns `name`, `label`, `source`, `family`, and no duplicates
- [ ] `train.csv`, `validation.csv` and `test.csv`
- [ ] Test tunnel names come from the `_2` captures only
- [ ] For DGA, two test sets: new names from known families (target of T4), and complete families
      never seen in training (reported separately, harder)
- [ ] Tunnel parent domain replaced by varied domains in the training names
- [ ] `train` saves the model, the library versions and the validation metrics

**Automated tests** (`tests/test_dataset.py`, `tests/test_classifier.py`)
- [ ] No name appears in two splits
- [ ] `tunnel.test` does not appear in the training names
- [ ] Training on a tiny dataset, saving and reloading gives identical predictions
- [ ] The three probabilities add up to 1
- [ ] Training twice with the same seed gives the same result
- [ ] An unusual name (empty, 1 character, non-ASCII) does not crash the prediction

**Check it yourself**
```powershell
python lab/build_dataset.py
python -m dnsexfil train --data data/processed/train.csv --output models/classifier.joblib
```
Open `train.csv` and read about 20 lines of each class: do the labels make sense? Then ask Claude
Code to show 20 validation errors and check that you understand them. A score of 99.9 % is a
reason to look for leakage, not to celebrate.

- [ ] **Checked by me**, commit: `feat: dataset and domain classifier`

---

## Phase 9: Complete detector (BF6, BF7)

**Goal:** rules and classifier work together, with calibrated thresholds.

**Prompt**
> Do Phase 9 of PLAN.md: connect the classifier to the pipeline, then calibrate config/rules.yaml
> using only the _1 captures and the validation set. Show me before and after for each change.

**Tasks**
- [ ] `--model` option, with batch prediction for each window
- [ ] Reasons mention the classifier's result
- [ ] Calibrated thresholds, each justified by a measurement in a YAML comment
- [ ] Clear error if the model file is missing, invalid or from another scikit-learn version

**Automated tests**
- [ ] `tunnel.pcap` and `dga.pcap` reach "critical", and `normal.pcap` stays "normal"
- [ ] The DGA alert has `parent_domain` set to `null`
- [ ] Rules-only mode still works

**Check it yourself**
```powershell
python -m dnsexfil pcap captures/iodine_1.pcap --model models/classifier.joblib
python -m dnsexfil pcap captures/dnscat2_1.pcap --model models/classifier.joblib
python -m dnsexfil pcap captures/normal_1.pcap --model models/classifier.joblib
```
Expected: iodine is critical (>= 70), dnscat2 raises an alert classified "tunnel", and normal
traffic has no critical alert.

- [ ] **Checked by me**, commit: `feat: combine rules and classifier`

---

## Phase 10: Classifier versus thresholds (BF11, T4, T6)

**Goal:** measure honestly whether the AI brings something. The AI part is worth 6 points of 20.

**Prompt**
> Do Phase 10 of PLAN.md: notebooks/comparison.ipynb. Compare the classifier with simple thresholds
> on the same test set. Do not change the model or the thresholds based on these results.

**Tasks**
- [ ] Same test set for both methods
- [ ] Fair comparison: simple thresholds cannot separate tunnel from DGA, so compare
      "malicious or legitimate" for both, then show the three classes for the model only
- [ ] Precision, recall, F1 and confusion matrices
- [ ] DGA recall: known families (target >= 90 %) and unseen families
- [ ] Examples of errors from each method, with an explanation
- [ ] Short conclusion, including cases where simple thresholds do as well or better

**Automated tests**
- [ ] The notebook runs from start to finish without error
- [ ] The metric functions give the right values on a small example computed by hand

**Check it yourself**

Open the notebook, choose "Restart and run all", and check that the numbers do not change. Take one
confusion matrix and recompute the precision and recall by hand.

- [ ] **Checked by me**, commit: `docs: classifier versus thresholds comparison`

---

## Phase 11: Robustness and speed (T7, section 6)

**Goal:** the tool never crashes badly and meets the performance targets.

**Prompt**
> Do Phase 11 of PLAN.md: error handling for every invalid input, and a benchmark script that
> measures the performance targets with 100,000 queries.

**Tasks and automated tests** (`tests/test_robustness.py`)
- [ ] Clear message, no traceback and non-zero exit code for: missing file, empty file, file that is
      not a PCAP, directory instead of a file, invalid YAML, invalid model, unknown interface
- [ ] A truncated PCAP is analysed up to the damage, with a warning
- [ ] A PCAP without any DNS says so clearly
- [ ] `lab/benchmark.py` measures the time for 100,000 queries (target < 60 s) and the prediction
      time per name (target < 1 ms)

**Check it yourself**
```powershell
python -m dnsexfil pcap does_not_exist.pcap
python -m dnsexfil pcap PLAN.md
python -m dnsexfil pcap tests/fixtures/corrupted.pcap
python lab/benchmark.py
```
Every error must be one readable sentence. Run the benchmark three times and keep the slowest value.

- [ ] **Checked by me**, commit: `feat: robust error handling and benchmark`

---

## Phase 12: Final validation in the VMs (T1 to T7)

**Goal:** prove every requirement in the real lab.

**Prompt (Windows, before going to the VMs)**
> Do Phase 12 of PLAN.md: write docs/demo_guide.md with exact Ubuntu installation steps and a
> 15-minute demo script, and docs/test_results.md with an empty table for T1 to T7.

**On Ubuntu**
- [ ] Python 3.12, same `requirements.txt`, and `pytest` passes
- [ ] The tool runs live with `sudo .venv/bin/python -m dnsexfil live ...`

| Test | Action | Expected | Measured |
|---|---|---|---|
| T1 | 30 min of normal traffic, live | No critical alert, < 1 % false alerts | |
| T2 | 1 MB dummy file through iodine, live | Score >= 70, detection delay measured | |
| T3 | dnscat2 session, live | Names classified "tunnel", JSON alert with reasons | |
| T4 | DGA names never seen in training | Recall >= 90 % | |
| T5 | PCAPs of T1 to T3 analysed offline | Same detections as live, CSV created | |
| T6 | Train, then evaluate | Model saved, metrics for model and thresholds | |
| T7 | Corrupted PCAP, unknown interface | Clear message, no crash | |

**How to measure**
- **False alerts:** windows of normal traffic at "suspect" or above, divided by all windows. 30 minutes
  gives only 30 windows of 60 s, so a single false alert is already 3.3 %. Also use `normal_2.pcap`,
  and report the number of windows with the percentage.
- **Recall on tunnels:** tunnel windows that raised an alert, divided by all tunnel windows
  (target >= 95 %).
- **Detection delay:** time of the first alert minus the start of the attack.
- **T5:** record a PCAP during the live tests. Window boundaries can differ slightly between live and
  offline, so compare machines, levels and domains rather than exact scores.

**Demo safety net**
- [ ] VM snapshots just before the demo
- [ ] Backup PCAPs of each attack, in case a VM fails
- [ ] Full rehearsal, timed, under 15 minutes

- [ ] **Checked by me**, commit: `test: laboratory validation T1-T7`

---

## Phase 13: Optional improvements

Only when Phase 12 is complete. One improvement at a time, each with its own tests. Suggested order,
from best value for the effort:

1. [ ] **A7** Operational metrics: detection delay and data stolen before the alert
2. [ ] **A4** Train on iodine and test on dnscat2, then the opposite
3. [ ] **A5** Slow exfiltration: use synthetic PCAPs with lower and lower rates to find the detection limit
4. [ ] **A6** Dictionary-based DGA, to show the limit of character n-grams
5. [ ] **A2** Second model based on behaviour (Random Forest)
6. [ ] **A3** Response indicators, **A8** Zeek logs, **A9** RPZ rule

**Prompt**
> Do improvement A7 from Phase 13 of PLAN.md. Propose the design and the tests first.

A9 only generates a rule file for the lab's resolver. The tool itself still never blocks traffic.

---

## Phase 14: Final deliverables

**Prompt**
> Do Phase 14 of PLAN.md: write README.md in French, then check every deliverable in the list and
> tell me what is missing. Use only results that exist in the repository.

- [ ] Commented source code in modules, on Git
- [ ] `README.md`: installation, dependencies, examples, legal notice about authorised networks
- [ ] Labelled dataset, or a script and links to rebuild it if a licence or size forbids sharing it
- [ ] PCAP captures: iodine, dnscat2, normal
- [ ] Trained `.joblib` model and evaluation report
- [ ] Documented `rules.yaml`
- [ ] Example JSON alerts and CSV report
- [ ] Comparison notebook
- [ ] Project report, 10 to 15 pages, including the limits
- [ ] Demo ready
- [ ] Final test: clone the repository into a new folder, follow only the README, and it works

**Be ready to answer**
- Why logistic regression rather than a neural network?
- Why do the rules and the model have to agree to reach "critical"?
- How did you prevent data leakage?
- What can your tool **not** detect? (DNS over HTTPS, very slow exfiltration, dictionary DGA)
- Why does a DGA need machine-level analysis?

- [ ] **Checked by me**, commit: `docs: final deliverables`
