# MSc Thesis — Comparative ML Analysis of Security Vulnerabilities in AI-Generated vs. Human-Written Code

**Author:** Aziz  
**Institution:** University of Roehampton — MSc Computing  
**Supervisor:** Mr. Shahan  
**Year:** 2026

---

## 📖 Overview

This repository contains the full artefact for the MSc thesis **"A Comparative Machine Learning Analysis of Security Vulnerabilities in AI-Generated vs. Human-Written Code."**

The project investigates whether machine learning models can (a) distinguish AI-generated from human-written source code on the basis of security-relevant features, (b) detect vulnerabilities at comparable or better accuracy than traditional SAST tools on AI-generated code, and (c) explain their predictions in terms of code-level features that matter in practice.

## 🎯 Research Objectives

1. **Dataset construction and comparative vulnerability analysis** — build a labelled dataset by merging the AI AppSec Index corpus with the Devign and Big-Vul benchmarks, and quantify the difference in vulnerability density and CWE distribution between AI- and human-authored code.
2. **Machine learning model development and evaluation** — train classical classifiers (Logistic Regression, Random Forest, XGBoost) and a CodeBERT-based pipeline, and evaluate them for vulnerability detection and origin classification.
3. **Explainability analysis** — apply SHAP to identify which code-level features are most predictive of vulnerabilities in AI-generated code.

## 📁 Repository Structure

```
.
├── README.md                       ← this file
├── requirements.txt                ← Python dependencies
├── main_pipeline.ipynb             ← end-to-end Colab notebook (run this!)
├── data/
│   └── README.md                   ← dataset sources & download instructions
├── docs/
│   ├── thesis.docx                 ← final MSc report
│   ├── proposal_revised.docx       ← revised project proposal
│   └── project-management/
│       └── gantt_chart.png         ← 4-week Gantt chart
├── src/
│   ├── data_loader.py              ← unified dataset loader
│   ├── features.py                 ← hand-crafted feature extraction
│   ├── embeddings.py               ← CodeBERT feature extractor
│   ├── models.py                   ← model training utilities
│   └── explain.py                  ← SHAP analysis utilities
├── tests/
│   └── test_pipeline.py            ← pytest integration tests
└── results/
    ├── figures/                    ← generated plots
    └── tables/                     ← generated CSVs
```

## 🚀 Quick Start (Google Colab)

The fastest way to reproduce every experiment:

1. Open `main_pipeline.ipynb` in [Google Colab](https://colab.research.google.com/)
2. `Runtime → Change runtime type → T4 GPU`
3. Upload your `kaggle.json` API key when prompted (required to download the AI AppSec Index dataset)
4. `Runtime → Run all`

End-to-end runtime on the free T4 tier: **≈ 60 minutes**.

## 🔧 Local setup (optional)

```bash
git clone https://github.com/[your-username]/msc-ai-code-vuln-comparative.git
cd msc-ai-code-vuln-comparative
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
jupyter notebook main_pipeline.ipynb
```

A CUDA GPU is recommended for the CodeBERT embedding step; CPU will work but takes ~4× longer.

## 📊 Datasets

| Dataset | Origin | Language | Size | Licence | Reference |
|---|---|---|---|---|---|
| AI AppSec Index | AI-generated | Python | 48+ CVEs + samples | Kaggle (research) | [Kaggle link](https://www.kaggle.com/datasets/alphaoneindex/ai-appsec-index) |
| Devign | Human-authored | C | ~27k functions | MIT | Zhou et al., NeurIPS 2019 |
| Big-Vul | Human-authored | C/C++ | 3,754 CVE-linked | Research | Fan et al., MSR 2020 |

The notebook normalises all three sources into a single schema `{id, source, origin, language, code, cwe, is_vulnerable}`, balances the origin classes to ~3,250 samples each, and produces an 80/10/10 train/val/test split.

## 📈 Key Results

*(To be populated after running the notebook)*

| Task | Best Model | F1 | MCC |
|---|---|---|---|
| Vulnerability detection | XGBoost + CodeBERT | TBD | TBD |
| Origin classification | XGBoost + CodeBERT | TBD | TBD |

See `results/tables/` for the full benchmark grid and `results/figures/` for plots.

## 🎓 Citation

If you use this work, please cite:

```bibtex
@mastersthesis{aziz2026comparative,
  author = {Aziz},
  title  = {A Comparative Machine Learning Analysis of Security Vulnerabilities in AI-Generated vs. Human-Written Code},
  school = {University of Roehampton},
  year   = {2026},
  note   = {MSc Computing}
}
```

## ⚖️ Ethics and Licensing

- This project uses only publicly available datasets under research-compatible licences.
- No personal data or proprietary code is collected.
- Source code in this repository is released under the MIT License (see `LICENSE`).
- Any vulnerabilities observed in specific projects during analysis are treated under responsible-disclosure principles; the focus of the analysis is pattern-level aggregation.

## 📮 Contact

For questions about the research or reproducing the results, please open an issue on this repository.
