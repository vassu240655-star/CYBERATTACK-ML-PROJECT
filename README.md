# Cybersecurity Attack Prediction - Machine Learning Project

## Project Overview

This project aims to develop a machine learning pipeline to predict the type of cyber-attack based on network traffic data and security logs. The dataset contains 25 metrics and approximately 59,000 rows of cybersecurity attack data.

## Project Structure

```
cyberattack-ml-project/
├── data/
│   ├── cybersecurity_attacks.csv/          # Original dataset (25 attributes)
│   │   └── cybersecurity_attacks.csv
│   └── cybersecurity_attacks_filtered.csv  # Filtered dataset (8 attributes)
├── notebooks/
│   ├── 01_EDA.ipynb          # Exploratory Data Analysis
│   └── 02_EDA_8_Points.ipynb # EDA on 8 selected features
├── scripts/
│   ├── filter_dataset.py     # Script to filter dataset
│   └── eda_comprehensive.py # Comprehensive EDA analysis script
├── models/                    # Saved ML models
├── src/                       # Source code for web application
├── Project Objectives.txt     # Project requirements
├── requirements.txt          # Python dependencies
├── EDA_Analysis_Points.md    # EDA analysis documentation
├── QUICK_START.md            # Quick start guide
├── VS_CODE_SETUP.md          # VS Code setup instructions
└── README.md                 # This file
```

## Dataset Information

The filtered dataset includes 8 attributes (from the original 25):
1. **Packet Length** - Length of network packets
2. **Traffic Type** - Type of network traffic (HTTP, DNS, etc.)
3. **Anomaly Scores** - Numerical anomaly detection scores
4. **Attack Signature** - Known attack patterns and signatures
5. **User Information** - User details associated with the traffic
6. **Device Information** - Device/browser information
7. **Network Segment** - Network segment identifier
8. **Proxy Information** - Proxy server information (if applicable)

**Note:** The original dataset with 25 attributes is preserved in `data/cybersecurity_attacks.csv/`. The filtered dataset used for this project is located at `data/cybersecurity_attacks_filtered.csv`.

## Getting Started

### Prerequisites

- Python 3.8 or higher
- pip package manager

### Installation

1. Clone the repository:
```bash
git clone https://github.com/vassu240655-star/CYBERATTACK-ML-PROJECT.git
cd CYBERATTACK-ML-PROJECT
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

### Running the EDA

1. Start Jupyter Notebook:
```bash
jupyter notebook
```

2. Open `notebooks/01_EDA.ipynb` and run all cells to perform exploratory data analysis.

## Project Objectives

The main goal is to:
- Perform comprehensive exploratory data analysis
- Engineer and select relevant features
- Train and compare multiple machine learning models
- Deploy a web application that accepts input and returns attack type predictions

## Deliverables

- [x] EDA Notebook (`notebooks/01_EDA.ipynb`)
- [x] EDA on 8 Features (`notebooks/02_EDA_8_Points.ipynb`)
- [x] Comprehensive EDA Script (`scripts/eda_comprehensive.py`)
- [x] GitHub Repository
- [ ] Feature Engineering and Model Training Notebook
- [ ] Web Application (Flask/Streamlit)
- [ ] Project Report (PDF)
- [ ] Demo Video

## License

This project is for educational purposes.








