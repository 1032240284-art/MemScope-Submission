<div align="center">

# 🔍 MemScope

### Windows Memory Forensics & Incident Response Platform

*Turn raw memory dumps into clear, defensible investigation leads.*

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Volatility 3](https://img.shields.io/badge/Volatility-3-orange)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Platform](https://img.shields.io/badge/Target-Windows%20Memory%20Images-0078D6?logo=windows&logoColor=white)
![Purpose](https://img.shields.io/badge/Use-Educational%20%26%20Authorized-green)

</div>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Key Features](#-key-features)
- [How It Works](#-how-it-works)
- [Tech Stack](#️-tech-stack)
- [Project Structure](#-project-structure)
- [Installation](#️-installation)
- [Generating Forensic Results](#-generating-forensic-results)
- [Running the Dashboard](#️-running-the-dashboard)
- [Example Analysis Results](#-example-analysis-results)
- [Evidence Integrity & Security](#-evidence-integrity--security)
- [Limitations](#️-limitations)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [Disclaimer](#-disclaimer)

---

## 📌 Overview

**MemScope** is a Python-based platform that helps investigators analyze Windows memory images and surface potentially suspicious system activity.

It uses **[Volatility 3](https://github.com/volatilityfoundation/volatility3)** to extract forensic artifacts from memory dumps and presents them in an interactive **Streamlit** dashboard. Investigators can examine running processes, compare different process-enumeration techniques, inspect network artifacts, verify evidence integrity, review a rule-based threat assessment, and export a downloadable PDF report.

### 🎯 Objectives

- Perform structured Windows memory forensic analysis.
- Identify and investigate potentially suspicious processes.
- Cross-check process data obtained through different forensic techniques.
- Examine network artifacts recovered from memory.
- Preserve evidence integrity with SHA-256 hashing.
- Produce an explainable threat assessment.
- Generate professional, downloadable forensic reports.

---

## ✨ Key Features

| # | Feature | Description | Volatility 3 Plugin |
|:-:|---|---|---|
| 1 | **Memory Image Analysis** | Analyze Windows memory images end to end | — |
| 2 | **Process Analysis** | List processes active in memory | `windows.pslist` |
| 3 | **Process Comparison** | Compare pslist vs. psscan to reveal additional process records | `windows.psscan` |
| 4 | **Process Tree Analysis** | Inspect parent–child process relationships | `windows.pstree` |
| 5 | **Network Analysis** | Extract available network artifacts | `windows.netscan` |
| 6 | **Suspicious Memory Analysis** | Inspect potentially suspicious memory regions | `windows.malfind` |
| 7 | **Evidence Integrity** | Compute SHA-256 hash of the evidence file | — |
| 8 | **Threat Assessment** | Illustrative rule-based risk score and classification | — |
| 9 | **PDF Reporting** | Export a downloadable investigation report | — |
| 10 | **Interactive Dashboard** | Explore all results visually in Streamlit | — |

---

## 🧭 How It Works

```text
┌──────────────┐   ┌────────────────┐   ┌──────────────┐   ┌──────────────────┐
│ memory.raw   │──▶│ Volatility 3   │──▶│ JSON results │──▶│ MemScope modules │
│ (evidence)   │   │ plugins        │   │ (results/)   │   │ analysis + score │
└──────┬───────┘   └────────────────┘   └──────────────┘   └────────┬─────────┘
       │                                                            │
       ▼                                                            ▼
 SHA-256 hash                                        Streamlit dashboard + PDF report
```

1. **Acquire / provide** an authorized Windows memory image.
2. **Hash** the image to record its integrity baseline.
3. **Extract** artifacts with Volatility 3 and save them as JSON.
4. **Analyze** processes, network data, and memory regions with MemScope's modules.
5. **Score** the findings using a transparent, rule-based model.
6. **Review & report** through the dashboard and export a PDF.

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| **Python** | Core programming language |
| **Volatility 3** | Memory forensic analysis engine |
| **Streamlit** | Interactive web dashboard |
| **Pandas** | Data processing and tabulation |
| **Plotly** | Interactive data visualization |
| **ReportLab** | PDF report generation |
| **SHA-256** | Evidence integrity verification |

---

## 📂 Project Structure

```text
MemScope/
│
├── app.py                      # Streamlit dashboard entry point
├── requirements.txt            # Python dependencies
├── README.md
├── .gitignore
│
├── modules/
│   ├── process_analysis.py     # pslist / psscan / pstree analysis
│   ├── network_analysis.py     # netscan artifact handling
│   ├── threat_scoring.py       # rule-based risk scoring
│   └── report_generator.py     # PDF report creation
│
├── utils/
│   ├── hashing.py              # SHA-256 evidence hashing
│   └── volatility_runner.py    # Volatility 3 command wrapper
│
├── evidence/                   # 🔒 local only
│   └── memory.raw
│
└── results/                    # 🔒 local only
    ├── pslist.json
    ├── psscan.json
    ├── netscan.json
    ├── pstree.json
    └── malfind.json
```

> **Note:** `evidence/` and `results/` hold sensitive local forensic data and are excluded from the repository via `.gitignore`.

---

## ⚙️ Installation

**Prerequisites:** Python 3.9+ and `git`.

```bash
# 1. Clone the repository
git clone https://github.com/1032240284-art/MemScope.git
cd MemScope

# 2. Create a virtual environment
python -m venv venv

# 3. Activate it
#    Windows PowerShell:
.\venv\Scripts\Activate.ps1
#    Linux / macOS:
# source venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Install Volatility 3
pip install volatility3
```

Verify that the `vol` command is available:

```bash
vol -h
```

---

## 🧪 Generating Forensic Results

For a fresh investigation, place your **authorized** memory image at `evidence/memory.raw`, then record its hash and run the plugins:

```powershell
# Record the evidence hash (PowerShell)
Get-FileHash .\evidence\memory.raw -Algorithm SHA256

# Extract artifacts with Volatility 3
vol -f evidence/memory.raw -r json windows.pslist  > results/pslist.json
vol -f evidence/memory.raw -r json windows.psscan  > results/psscan.json
vol -f evidence/memory.raw -r json windows.pstree  > results/pstree.json
vol -f evidence/memory.raw -r json windows.netscan > results/netscan.json
vol -f evidence/memory.raw -r json windows.malfind > results/malfind.json
```

> Plugin runtime depends on image size and your hardware. `malfind` and `netscan` can take several minutes.

---

## ▶️ Running the Dashboard

```bash
streamlit run app.py
```

The dashboard loads the saved JSON files from the local `results/` directory and presents them as interactive tables, charts, and a downloadable PDF report.

---

## 📊 Example Analysis Results

Results from the development memory image:

| Analysis | Result |
|---|---:|
| Processes identified by `pslist` | **370** |
| Processes identified by `psscan` | **394** |
| Additional PIDs found by `psscan` | **28** |
| Network connection records | **0** |
| Illustrative risk score | **30 / 100** |
| Risk classification | **Medium** |

> These values describe a single development analysis and are **not universal results**.

### Why compare `pslist` and `psscan`?

`pslist` walks the operating system's active process list, while `psscan` scans memory for process structures. Differences between the two can include **terminated processes** whose structures remain in memory, or in some cases processes that have been **hidden or unlinked**. Either way, the extra entries are *leads to investigate*, not conclusions.

---

## 🔐 Evidence Integrity & Security

- **Hash first.** MemScope uses SHA-256 so you can demonstrate the evidence was not altered during analysis.
- **Treat dumps as sensitive.** Memory images can contain credentials, tokens, and private data.
- **Never publish evidence.** Do not commit memory images or result files to a public repository.
- **Work on copies.** Keep the original image preserved and analyze a verified copy where possible.
- **Document everything.** Record acquisition details, hashes, and analysis steps for chain of custody.

---

## ⚠️ Limitations

- Extra processes found by `psscan` are **investigation leads, not proof of malicious activity**.
- An empty `netscan` result does **not** prove that no network activity occurred.
- The rule-based threat score is **illustrative** and is **not a probability of infection**.
- Findings require further investigation and contextual validation by a qualified analyst.
- The dashboard requires the corresponding local result files to display saved analysis.

---

## 🚀 Roadmap

- [ ] Advanced suspicious-process detection
- [ ] MITRE ATT&CK technique mapping
- [ ] Interactive process tree visualization
- [ ] Improved network artifact correlation
- [ ] Richer, customizable forensic reports
- [ ] Threat intelligence integration

---

## 🤝 Contributing

Suggestions and improvements are welcome. To contribute:

1. Fork the repository.
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "Add your feature"`
4. Push the branch and open a Pull Request.

Please never include real evidence files or sensitive data in issues or pull requests.

---

## 👩‍💻 Project Purpose

MemScope was developed as a cybersecurity and digital forensics project to demonstrate practical applications of memory analysis, evidence integrity verification, process investigation, and incident response using Python.

---

## 📜 Disclaimer

This project is intended for **educational and authorized digital forensic investigations only**. Always obtain appropriate authorization before acquiring or analyzing memory evidence. The authors accept no responsibility for misuse.