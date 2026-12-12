# Real data samples

These files contain **real records** from public intrusion-detection datasets.
No row, label or feature value is generated. The samples are small enough for
tests and for the free 512 MB deployment.

## UNSW-NB15

- Official page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- Official paper: N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set
  for network intrusion detection systems", MilCIS 2015.
- File used: `UNSW_NB15_training-set.csv` (official training partition).
- Public mirror used for download:
  https://huggingface.co/datasets/Mouwiya/UNSW-NB15/resolve/main/UNSW_NB15_training-set.csv
- Original rows: 175,341. Original columns: 45.
- Source SHA-256: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`
- Sample: `unsw_nb15_real_sample_10000.csv`, 10,000 rows, stratified by
  `attack_cat`, `random_state=42`.
- Sample SHA-256: `63528f688b360f98ec01d8c34621e7a19dcf328d2d9d6cce9279b1893d2dfc43`

## CICIDS2017

- Official page: https://www.unb.ca/cic/datasets/ids-2017.html
- Official paper: I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward
  Generating a New Intrusion Detection Dataset and Intrusion Traffic
  Characterization", ICISSP 2018.
- File used: `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
  (official machine-learning CSV for the Friday DDoS capture).
- Public mirror used for download:
  https://huggingface.co/datasets/c01dsnap/CIC-IDS-2017/resolve/main/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
- Original rows: 225,745. Original columns: 79.
- Source SHA-256: `6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee`
- Sample: `cicids2017_ddos_real_sample_5000.csv`, 5,000 rows, stratified by
  class, `random_state=42`.
- Sample SHA-256: `c8115ce23eda5ddd2c1d5757d481706c57fcaa1dc5ca0a3e600a01f3afc83a7c`

## How the samples were made

```python
import pandas as pd
from sklearn.model_selection import train_test_split

frame = pd.read_csv("official_file.csv")
sample, _ = train_test_split(
    frame, train_size=10000, stratify=frame["attack_cat"], random_state=42
)
sample.to_csv("unsw_nb15_real_sample_10000.csv", index=False)
```

The pipeline removes duplicate rows before training. The sample file has 10,000
rows; the analysis report shows 8,171 unique rows after deduplication.

## Full-dataset benchmark

The full UNSW-NB15 training partition was also run on a machine with enough
memory. See [docs/METHODOLOGY.md](../../docs/METHODOLOGY.md) for the measured
results and the memory limit of the free Render instance.

## Terms

Both datasets are published for research. Cite the papers above in any report,
paper or presentation. Check the official pages for the current licence terms
before commercial use.
