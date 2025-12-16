# Visual Studio Code Setup Guide

## How to Install Visual Studio Code

### Method 1: Official Website (Recommended)
1. Go to: https://code.visualstudio.com/
2. Click "Download for Windows"
3. Run the installer (.exe file)
4. Follow the installation wizard
5. Check "Add to PATH" during installation (optional but recommended)
6. Click "Install"

### Method 2: Using Winget (Windows Package Manager)
Open PowerShell as Administrator and run:
```powershell
winget install Microsoft.VisualStudioCode
```

### Method 3: Using Chocolatey
If you have Chocolatey installed:
```powershell
choco install vscode
```

## After Installation

1. **Open VS Code**
2. **Install Python Extension:**
   - Press `Ctrl+Shift+X` to open Extensions
   - Search for "Python" (by Microsoft)
   - Click "Install"

3. **Open Your Project:**
   - File → Open Folder
   - Navigate to: `C:\Users\WESSER\Desktop\cyberattack-ml-project`
   - Click "Select Folder"

## Running the EDA Script

### Option 1: Run in VS Code Terminal
1. Open VS Code in your project folder
2. Press `` Ctrl+` `` (backtick) to open terminal
3. Navigate to scripts folder:
   ```powershell
   cd scripts
   ```
4. Run the script:
   ```powershell
   python eda_comprehensive.py
   ```

### Option 2: Run from Command Prompt/PowerShell
1. Open PowerShell or Command Prompt
2. Navigate to project:
   ```powershell
   cd C:\Users\WESSER\Desktop\cyberattack-ml-project\scripts
   ```
3. Run the script:
   ```powershell
   python eda_comprehensive.py
   ```

### Option 3: Run in VS Code with Debugger
1. Open `scripts/eda_comprehensive.py` in VS Code
2. Press `F5` or click "Run and Debug"
3. Select "Python File" configuration

## What the Script Does

The `eda_comprehensive.py` script performs comprehensive EDA analysis on all 8 features:

1. **Packet Length** - Statistical analysis, distribution, outliers, anomaly detection
2. **Traffic Type** - Distribution, service analysis, encrypted vs unencrypted
3. **Anomaly Scores** - Statistical summary, threshold analysis, correlations
4. **Attack Signature** - Signature distribution, patterns, frequency analysis
5. **User Information** - User distribution, activity patterns, security analysis
6. **Device Information** - Device types, browser/OS analysis, mobile vs desktop
7. **Network Segment** - Segment distribution, vulnerability assessment
8. **Proxy Information** - Proxy presence, usage patterns, risk analysis

## Output

- **Console Output:** Detailed statistics and analysis for each feature
- **Plots:** Saved to `output/plots/` directory:
  - `01_packet_length_analysis.png`
  - `02_traffic_type_analysis.png`
  - `03_anomaly_scores_analysis.png`
  - `04_attack_signature_analysis.png`
  - `05_user_information_analysis.png`
  - `06_device_information_analysis.png`
  - `07_network_segment_analysis.png`
  - `08_proxy_information_analysis.png`

## Requirements

Make sure you have installed all required packages:
```powershell
pip install -r requirements.txt
```

Required packages:
- pandas
- numpy
- matplotlib
- seaborn
- scipy

## Troubleshooting

### Issue: "python is not recognized"
**Solution:** Add Python to PATH or use full path:
```powershell
C:\Users\WESSER\AppData\Local\Programs\Python\Python313\python.exe eda_comprehensive.py
```

### Issue: "Module not found"
**Solution:** Install missing packages:
```powershell
pip install pandas numpy matplotlib seaborn scipy
```

### Issue: "File not found" error
**Solution:** Make sure you're running from the `scripts` folder, or update the data path in the script:
```python
data_path = 'data/cybersecurity_attacks_filtered.csv'  # If running from project root
```

## VS Code Tips

1. **Python Interpreter:**
   - Press `Ctrl+Shift+P`
   - Type "Python: Select Interpreter"
   - Choose your Python 3.13.7 installation

2. **Run Code:**
   - Right-click in the editor → "Run Python File in Terminal"
   - Or press `F5` to debug

3. **Install Extensions:**
   - Python (Microsoft)
   - Jupyter (Microsoft) - for notebook support
   - Python Docstring Generator
   - Code Runner

## Quick Start Commands

```powershell
# Navigate to project
cd C:\Users\WESSER\Desktop\cyberattack-ml-project

# Install dependencies (if not already installed)
pip install -r requirements.txt

# Run EDA script
cd scripts
python eda_comprehensive.py
```

---

**Note:** The script will create an `output/plots/` directory automatically to save all visualization files.


