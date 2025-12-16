"""
Comprehensive EDA Analysis Script
Based on EDA_Analysis_Points.md

This script performs detailed exploratory data analysis on the 8 selected columns:
1. Packet Length
2. Traffic Type
3. Anomaly Scores
4. Attack Signature
5. User Information
6. Device Information
7. Network Segment
8. Proxy Information
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import warnings
from scipy import stats
from scipy.stats import skew, kurtosis
import os

warnings.filterwarnings('ignore')

# Set plotting style
plt.style.use('seaborn-v0_8-darkgrid')
sns.set_palette("husl")

# Display settings
pd.set_option('display.max_columns', None)
pd.set_option('display.max_rows', 100)
pd.set_option('display.width', None)
pd.set_option('display.max_colwidth', 50)

# Create output directory for plots (relative to project root)
script_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.dirname(script_dir)
output_dir = os.path.join(project_root, 'output', 'plots')
os.makedirs(output_dir, exist_ok=True)


def load_data():
    """Load the filtered dataset."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(script_dir)
    data_path = os.path.join(project_root, 'data', 'cybersecurity_attacks_filtered.csv')
    df = pd.read_csv(data_path)
    print(f"Dataset loaded: {df.shape[0]:,} rows, {df.shape[1]} columns")
    return df


def analyze_packet_length(df):
    """Analyze Packet Length feature."""
    print("\n" + "="*80)
    print("1. PACKET LENGTH ANALYSIS")
    print("="*80)
    
    col = 'Packet Length'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Convert to numeric
    df[col] = pd.to_numeric(df[col], errors='coerce')
    
    # Statistical Summary
    print("\nStatistical Summary:")
    print("-" * 80)
    stats_dict = {
        'Mean': df[col].mean(),
        'Median': df[col].median(),
        'Mode': df[col].mode().iloc[0] if not df[col].mode().empty else None,
        'Std Deviation': df[col].std(),
        'Minimum': df[col].min(),
        'Maximum': df[col].max(),
        'Range': df[col].max() - df[col].min(),
        'Q1 (25th percentile)': df[col].quantile(0.25),
        'Q2 (50th percentile)': df[col].quantile(0.50),
        'Q3 (75th percentile)': df[col].quantile(0.75),
        'Skewness': skew(df[col].dropna()),
        'Kurtosis': kurtosis(df[col].dropna())
    }
    
    for key, value in stats_dict.items():
        if value is not None:
            print(f"{key:25s}: {value:.4f}")
    
    # Distribution Analysis
    print("\nDistribution Analysis:")
    print("-" * 80)
    print(f"Total non-null values: {df[col].notna().sum():,}")
    print(f"Missing values: {df[col].isna().sum():,} ({df[col].isna().sum()/len(df)*100:.2f}%)")
    
    # Outlier Detection (IQR Method)
    Q1 = df[col].quantile(0.25)
    Q3 = df[col].quantile(0.75)
    IQR = Q3 - Q1
    lower_bound = Q1 - 1.5 * IQR
    upper_bound = Q3 + 1.5 * IQR
    outliers = df[(df[col] < lower_bound) | (df[col] > upper_bound)]
    print(f"\nOutliers (IQR method): {len(outliers):,} ({len(outliers)/len(df)*100:.2f}%)")
    print(f"Lower bound: {lower_bound:.2f}, Upper bound: {upper_bound:.2f}")
    
    # Anomaly Detection
    small_packets = df[df[col] < 64]
    large_packets = df[df[col] > 1500]
    print(f"\nAnomaly Detection:")
    print(f"  Extremely small packets (< 64 bytes): {len(small_packets):,}")
    print(f"  Extremely large packets (> 1500 bytes): {len(large_packets):,}")
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Histogram with density curve
    axes[0, 0].hist(df[col].dropna(), bins=50, edgecolor='black', alpha=0.7, density=True)
    df[col].dropna().plot.density(ax=axes[0, 0], color='red', linewidth=2)
    axes[0, 0].set_title('Packet Length Distribution with Density Curve')
    axes[0, 0].set_xlabel('Packet Length')
    axes[0, 0].set_ylabel('Density')
    axes[0, 0].grid(True, alpha=0.3)
    
    # Box plot
    axes[0, 1].boxplot(df[col].dropna(), vert=True)
    axes[0, 1].set_title('Packet Length Box Plot')
    axes[0, 1].set_ylabel('Packet Length')
    axes[0, 1].grid(True, alpha=0.3)
    
    # Violin plot (if we have attack type)
    if 'Attack Type' in df.columns:
        attack_types = df['Attack Type'].unique()[:5]  # Limit to top 5
        data_for_violin = [df[df['Attack Type'] == at][col].dropna() for at in attack_types]
        axes[1, 0].violinplot(data_for_violin, positions=range(len(attack_types)))
        axes[1, 0].set_xticks(range(len(attack_types)))
        axes[1, 0].set_xticklabels(attack_types, rotation=45, ha='right')
        axes[1, 0].set_title('Packet Length Distribution by Attack Type')
        axes[1, 0].set_ylabel('Packet Length')
        axes[1, 0].grid(True, alpha=0.3)
    else:
        axes[1, 0].text(0.5, 0.5, 'Attack Type column not available', 
                        ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].set_title('Packet Length by Attack Type (N/A)')
    
    # Scatter plot vs Anomaly Scores
    if 'Anomaly Scores' in df.columns:
        sample_size = min(1000, len(df))
        sample_df = df.sample(n=sample_size, random_state=42)
        axes[1, 1].scatter(sample_df[col], sample_df['Anomaly Scores'], alpha=0.5)
        axes[1, 1].set_xlabel('Packet Length')
        axes[1, 1].set_ylabel('Anomaly Scores')
        axes[1, 1].set_title('Packet Length vs Anomaly Scores')
        axes[1, 1].grid(True, alpha=0.3)
    else:
        axes[1, 1].text(0.5, 0.5, 'Anomaly Scores column not available', 
                        ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('Packet Length vs Anomaly Scores (N/A)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '01_packet_length_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    # Feature Engineering suggestions
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Packet length categories: small (< 64), medium (64-1500), large (> 1500)")
    print("  - Packet length bins: Create bins for different size ranges")
    print("  - Z-scores: Standardize packet length values")
    print("  - Percentiles: Create percentile-based features")


def analyze_traffic_type(df):
    """Analyze Traffic Type feature."""
    print("\n" + "="*80)
    print("2. TRAFFIC TYPE ANALYSIS")
    print("="*80)
    
    col = 'Traffic Type'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Traffic Distribution
    print("\nTraffic Distribution:")
    print("-" * 80)
    traffic_counts = df[col].value_counts()
    traffic_percent = df[col].value_counts(normalize=True) * 100
    
    traffic_df = pd.DataFrame({
        'Traffic Type': traffic_counts.index,
        'Count': traffic_counts.values,
        'Percentage': traffic_percent.values
    })
    print(traffic_df.to_string(index=False))
    
    print(f"\nUnique traffic types: {df[col].nunique()}")
    print(f"Most common: {traffic_counts.index[0]} ({traffic_counts.iloc[0]:,} occurrences)")
    print(f"Rare types (appearing < 10 times): {(traffic_counts < 10).sum()}")
    
    # Service Analysis
    print("\nService Analysis:")
    print("-" * 80)
    web_traffic = df[df[col].str.contains('HTTP', case=False, na=False)]
    dns_traffic = df[df[col].str.contains('DNS', case=False, na=False)]
    ftp_traffic = df[df[col].str.contains('FTP', case=False, na=False)]
    
    print(f"Web traffic (HTTP/HTTPS): {len(web_traffic):,} ({len(web_traffic)/len(df)*100:.2f}%)")
    print(f"DNS traffic: {len(dns_traffic):,} ({len(dns_traffic)/len(df)*100:.2f}%)")
    print(f"FTP traffic: {len(ftp_traffic):,} ({len(ftp_traffic)/len(df)*100:.2f}%)")
    
    # Encrypted vs Unencrypted
    encrypted = df[df[col].str.contains('HTTPS', case=False, na=False)]
    unencrypted = df[df[col].str.contains('HTTP', case=False, na=False) & 
                    ~df[col].str.contains('HTTPS', case=False, na=False)]
    print(f"\nEncrypted (HTTPS): {len(encrypted):,} ({len(encrypted)/len(df)*100:.2f}%)")
    print(f"Unencrypted (HTTP): {len(unencrypted):,} ({len(unencrypted)/len(df)*100:.2f}%)")
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Bar chart
    top_10 = traffic_counts.head(10)
    axes[0, 0].barh(range(len(top_10)), top_10.values, color='steelblue')
    axes[0, 0].set_yticks(range(len(top_10)))
    axes[0, 0].set_yticklabels(top_10.index)
    axes[0, 0].set_xlabel('Count')
    axes[0, 0].set_title('Top 10 Traffic Types Distribution')
    axes[0, 0].grid(True, alpha=0.3, axis='x')
    
    # Pie chart
    top_5 = traffic_counts.head(5)
    axes[0, 1].pie(top_5.values, labels=top_5.index, autopct='%1.1f%%', startangle=90)
    axes[0, 1].set_title('Top 5 Traffic Types (Percentage)')
    
    # Heatmap by Attack Type (if available)
    if 'Attack Type' in df.columns:
        crosstab = pd.crosstab(df[col], df['Attack Type'])
        top_traffic = traffic_counts.head(10).index
        crosstab_filtered = crosstab.loc[top_traffic]
        sns.heatmap(crosstab_filtered, annot=True, fmt='d', cmap='YlOrRd', ax=axes[1, 0])
        axes[1, 0].set_title('Traffic Type by Attack Type Heatmap')
        axes[1, 0].set_xlabel('Attack Type')
        axes[1, 0].set_ylabel('Traffic Type')
    else:
        axes[1, 0].text(0.5, 0.5, 'Attack Type column not available', 
                      ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].set_title('Traffic Type by Attack Type (N/A)')
    
    # Stacked bar by Severity (if available)
    if 'Severity Level' in df.columns:
        crosstab_severity = pd.crosstab(df[col], df['Severity Level'])
        top_5_traffic = traffic_counts.head(5).index
        crosstab_severity_filtered = crosstab_severity.loc[top_5_traffic]
        crosstab_severity_filtered.plot(kind='bar', stacked=True, ax=axes[1, 1], 
                                        color=['#FF6B6B', '#4ECDC4', '#45B7D1', '#FFA07A'])
        axes[1, 1].set_title('Traffic Type by Severity Level')
        axes[1, 1].set_xlabel('Traffic Type')
        axes[1, 1].set_ylabel('Count')
        axes[1, 1].legend(title='Severity Level', bbox_to_anchor=(1.05, 1), loc='upper left')
        axes[1, 1].tick_params(axis='x', rotation=45)
    else:
        axes[1, 1].text(0.5, 0.5, 'Severity Level column not available', 
                       ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('Traffic Type by Severity (N/A)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '02_traffic_type_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Traffic type encoding: One-hot or label encoding")
    print("  - Traffic category: web, dns, file_transfer, other")
    print("  - Encrypted flag: 1 for HTTPS, 0 for HTTP")


def analyze_anomaly_scores(df):
    """Analyze Anomaly Scores feature."""
    print("\n" + "="*80)
    print("3. ANOMALY SCORES ANALYSIS")
    print("="*80)
    
    col = 'Anomaly Scores'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Convert to numeric
    df[col] = pd.to_numeric(df[col], errors='coerce')
    
    # Statistical Summary
    print("\nStatistical Summary:")
    print("-" * 80)
    stats_dict = {
        'Mean': df[col].mean(),
        'Median': df[col].median(),
        'Std Deviation': df[col].std(),
        'Minimum': df[col].min(),
        'Maximum': df[col].max(),
        'Range': df[col].max() - df[col].min(),
        'Q1 (25th percentile)': df[col].quantile(0.25),
        'Q2 (50th percentile)': df[col].quantile(0.50),
        'Q3 (75th percentile)': df[col].quantile(0.75),
        'Skewness': skew(df[col].dropna()),
        'Kurtosis': kurtosis(df[col].dropna())
    }
    
    for key, value in stats_dict.items():
        print(f"{key:25s}: {value:.4f}")
    
    # Score Distribution
    print("\nScore Distribution:")
    print("-" * 80)
    print(f"Total non-null values: {df[col].notna().sum():,}")
    print(f"Missing values: {df[col].isna().sum():,} ({df[col].isna().sum()/len(df)*100:.2f}%)")
    
    # Score Ranges
    low_scores = df[df[col] < df[col].quantile(0.33)]
    medium_scores = df[(df[col] >= df[col].quantile(0.33)) & (df[col] < df[col].quantile(0.67))]
    high_scores = df[df[col] >= df[col].quantile(0.67)]
    
    print(f"\nScore Categories:")
    print(f"  Low scores (< 33rd percentile): {len(low_scores):,} ({len(low_scores)/len(df)*100:.2f}%)")
    print(f"  Medium scores (33rd-67th percentile): {len(medium_scores):,} ({len(medium_scores)/len(df)*100:.2f}%)")
    print(f"  High scores (>= 67th percentile): {len(high_scores):,} ({len(high_scores)/len(df)*100:.2f}%)")
    
    # Threshold Analysis
    print("\nThreshold Analysis:")
    print("-" * 80)
    thresholds = [df[col].quantile(0.5), df[col].quantile(0.75), df[col].quantile(0.90), df[col].quantile(0.95)]
    for threshold in thresholds:
        above_threshold = df[df[col] >= threshold]
        print(f"  Score >= {threshold:.2f}: {len(above_threshold):,} ({len(above_threshold)/len(df)*100:.2f}%)")
    
    # Correlation with Packet Length
    if 'Packet Length' in df.columns:
        df['Packet Length'] = pd.to_numeric(df['Packet Length'], errors='coerce')
        correlation = df[col].corr(df['Packet Length'])
        print(f"\nCorrelation with Packet Length: {correlation:.4f}")
    
    # Visualizations
    fig, axes = plt.subplots(2, 3, figsize=(18, 12))
    
    # Histogram with density curve
    axes[0, 0].hist(df[col].dropna(), bins=50, edgecolor='black', alpha=0.7, density=True)
    df[col].dropna().plot.density(ax=axes[0, 0], color='red', linewidth=2)
    axes[0, 0].set_title('Anomaly Scores Distribution with Density Curve')
    axes[0, 0].set_xlabel('Anomaly Score')
    axes[0, 0].set_ylabel('Density')
    axes[0, 0].grid(True, alpha=0.3)
    
    # Box plot by Attack Type
    if 'Attack Type' in df.columns:
        attack_types = df['Attack Type'].unique()[:5]
        data_for_box = [df[df['Attack Type'] == at][col].dropna() for at in attack_types]
        axes[0, 1].boxplot(data_for_box, labels=attack_types)
        axes[0, 1].set_title('Anomaly Scores by Attack Type')
        axes[0, 1].set_ylabel('Anomaly Score')
        axes[0, 1].tick_params(axis='x', rotation=45)
        axes[0, 1].grid(True, alpha=0.3)
    else:
        axes[0, 1].boxplot(df[col].dropna())
        axes[0, 1].set_title('Anomaly Scores Box Plot')
        axes[0, 1].set_ylabel('Anomaly Score')
        axes[0, 1].grid(True, alpha=0.3)
    
    # Violin plot
    if 'Attack Type' in df.columns:
        attack_types = df['Attack Type'].unique()[:5]
        data_for_violin = [df[df['Attack Type'] == at][col].dropna() for at in attack_types]
        axes[0, 2].violinplot(data_for_violin, positions=range(len(attack_types)))
        axes[0, 2].set_xticks(range(len(attack_types)))
        axes[0, 2].set_xticklabels(attack_types, rotation=45, ha='right')
        axes[0, 2].set_title('Anomaly Scores Distribution by Attack Type')
        axes[0, 2].set_ylabel('Anomaly Score')
        axes[0, 2].grid(True, alpha=0.3)
    else:
        axes[0, 2].text(0.5, 0.5, 'Attack Type column not available', 
                        ha='center', va='center', transform=axes[0, 2].transAxes)
        axes[0, 2].set_title('Anomaly Scores by Attack Type (N/A)')
    
    # Threshold analysis plot
    thresholds_plot = [df[col].quantile(q) for q in [0.5, 0.75, 0.9, 0.95]]
    threshold_counts = [len(df[df[col] >= t]) for t in thresholds_plot]
    axes[1, 0].bar(range(len(thresholds_plot)), threshold_counts, color='coral')
    axes[1, 0].set_xticks(range(len(thresholds_plot)))
    axes[1, 0].set_xticklabels([f'{t:.2f}' for t in thresholds_plot], rotation=45)
    axes[1, 0].set_xlabel('Threshold Value')
    axes[1, 0].set_ylabel('Count Above Threshold')
    axes[1, 0].set_title('Threshold Analysis')
    axes[1, 0].grid(True, alpha=0.3, axis='y')
    
    # Heatmap by Attack Type
    if 'Attack Type' in df.columns:
        df['Score_Category'] = pd.cut(df[col], bins=5, labels=['Very Low', 'Low', 'Medium', 'High', 'Very High'])
        crosstab = pd.crosstab(df['Score_Category'], df['Attack Type'])
        sns.heatmap(crosstab, annot=True, fmt='d', cmap='YlOrRd', ax=axes[1, 1])
        axes[1, 1].set_title('Anomaly Score Categories by Attack Type')
        axes[1, 1].set_xlabel('Attack Type')
        axes[1, 1].set_ylabel('Score Category')
        df.drop('Score_Category', axis=1, inplace=True)
    else:
        axes[1, 1].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('Anomaly Scores by Attack Type (N/A)')
    
    # Scatter plot vs Packet Length
    if 'Packet Length' in df.columns:
        sample_size = min(1000, len(df))
        sample_df = df.sample(n=sample_size, random_state=42)
        axes[1, 2].scatter(sample_df['Packet Length'], sample_df[col], alpha=0.5)
        axes[1, 2].set_xlabel('Packet Length')
        axes[1, 2].set_ylabel('Anomaly Score')
        axes[1, 2].set_title('Anomaly Score vs Packet Length')
        axes[1, 2].grid(True, alpha=0.3)
    else:
        axes[1, 2].text(0.5, 0.5, 'Packet Length column not available', 
                       ha='center', va='center', transform=axes[1, 2].transAxes)
        axes[1, 2].set_title('Anomaly Score vs Packet Length (N/A)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '03_anomaly_scores_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Score categories: low, medium, high, critical")
    print("  - Score bins: Create bins for different score ranges")
    print("  - Z-scores: Standardize anomaly scores")
    print("  - Above threshold flag: Binary flag for scores above threshold")


def analyze_attack_signature(df):
    """Analyze Attack Signature feature."""
    print("\n" + "="*80)
    print("4. ATTACK SIGNATURE ANALYSIS")
    print("="*80)
    
    col = 'Attack Signature'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Signature Distribution
    print("\nSignature Distribution:")
    print("-" * 80)
    signature_counts = df[col].value_counts()
    signature_percent = df[col].value_counts(normalize=True) * 100
    
    signature_df = pd.DataFrame({
        'Attack Signature': signature_counts.index,
        'Count': signature_counts.values,
        'Percentage': signature_percent.values
    })
    
    print(f"Total unique signatures: {df[col].nunique()}")
    print(f"\nTop 10 Signatures:")
    print(signature_df.head(10).to_string(index=False))
    
    print(f"\nMost common signature: {signature_counts.index[0]} ({signature_counts.iloc[0]:,} occurrences)")
    print(f"Rare signatures (appearing < 5 times): {(signature_counts < 5).sum()}")
    
    # Signature Patterns
    print("\nSignature Patterns:")
    print("-" * 80)
    unique_signatures = df[col].nunique()
    total_records = len(df)
    print(f"Signature uniqueness ratio: {unique_signatures/total_records:.4f}")
    print(f"Average occurrences per signature: {total_records/unique_signatures:.2f}")
    
    # Signature by Attack Type (if available)
    if 'Attack Type' in df.columns:
        print("\nSignature by Attack Type:")
        print("-" * 80)
        crosstab = pd.crosstab(df[col], df['Attack Type'])
        print(f"Cross-tabulation shape: {crosstab.shape}")
        print("\nTop 5 signatures by attack type:")
        print(crosstab.head().to_string())
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Bar chart - Top 20 signatures
    top_20 = signature_counts.head(20)
    axes[0, 0].barh(range(len(top_20)), top_20.values, color='steelblue')
    axes[0, 0].set_yticks(range(len(top_20)))
    axes[0, 0].set_yticklabels(top_20.index, fontsize=8)
    axes[0, 0].set_xlabel('Count')
    axes[0, 0].set_title('Top 20 Attack Signatures Distribution')
    axes[0, 0].grid(True, alpha=0.3, axis='x')
    
    # Heatmap by Attack Type
    if 'Attack Type' in df.columns:
        top_10_sigs = signature_counts.head(10).index
        crosstab_filtered = crosstab.loc[top_10_sigs]
        sns.heatmap(crosstab_filtered, annot=True, fmt='d', cmap='YlOrRd', ax=axes[0, 1])
        axes[0, 1].set_title('Top 10 Signatures by Attack Type')
        axes[0, 1].set_xlabel('Attack Type')
        axes[0, 1].set_ylabel('Attack Signature')
        axes[0, 1].tick_params(axis='y', labelsize=8)
    else:
        axes[0, 1].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[0, 1].transAxes)
        axes[0, 1].set_title('Signatures by Attack Type (N/A)')
    
    # Signature frequency distribution
    freq_dist = signature_counts.value_counts().sort_index()
    axes[1, 0].bar(freq_dist.index[:20], freq_dist.values[:20], color='coral')
    axes[1, 0].set_xlabel('Frequency (Number of Occurrences)')
    axes[1, 0].set_ylabel('Number of Signatures')
    axes[1, 0].set_title('Signature Frequency Distribution')
    axes[1, 0].grid(True, alpha=0.3, axis='y')
    
    # Pie chart - Top 5 signatures
    top_5 = signature_counts.head(5)
    other_count = signature_counts.iloc[5:].sum() if len(signature_counts) > 5 else 0
    if other_count > 0:
        pie_data = list(top_5.values) + [other_count]
        pie_labels = list(top_5.index) + ['Others']
    else:
        pie_data = top_5.values
        pie_labels = top_5.index
    axes[1, 1].pie(pie_data, labels=pie_labels, autopct='%1.1f%%', startangle=90)
    axes[1, 1].set_title('Top 5 Attack Signatures (Percentage)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '04_attack_signature_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Signature encoding: Label encoding or one-hot encoding")
    print("  - Signature category: Group similar signatures")
    print("  - Known vs unknown pattern flag: Binary flag")
    print("  - Signature frequency score: Normalized frequency")


def analyze_user_information(df):
    """Analyze User Information feature."""
    print("\n" + "="*80)
    print("5. USER INFORMATION ANALYSIS")
    print("="*80)
    
    col = 'User Information'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # User Distribution
    print("\nUser Distribution:")
    print("-" * 80)
    user_counts = df[col].value_counts()
    user_percent = df[col].value_counts(normalize=True) * 100
    
    print(f"Total unique users: {df[col].nunique()}")
    print(f"Total records: {len(df):,}")
    print(f"\nTop 20 Most Active Users:")
    top_20_users = pd.DataFrame({
        'User': user_counts.head(20).index,
        'Count': user_counts.head(20).values,
        'Percentage': user_percent.head(20).values
    })
    print(top_20_users.to_string(index=False))
    
    # User Activity Patterns
    print("\nUser Activity Patterns:")
    print("-" * 80)
    print(f"Most active user: {user_counts.index[0]} ({user_counts.iloc[0]:,} occurrences)")
    print(f"Average activity per user: {len(df)/df[col].nunique():.2f}")
    print(f"Users with single occurrence: {(user_counts == 1).sum()}")
    print(f"Users with > 100 occurrences: {(user_counts > 100).sum()}")
    
    # Users by Attack Type (if available)
    if 'Attack Type' in df.columns:
        print("\nUsers by Attack Type:")
        print("-" * 80)
        crosstab = pd.crosstab(df[col], df['Attack Type'])
        print(f"Cross-tabulation shape: {crosstab.shape}")
        print("\nTop 5 users by attack type:")
        top_5_users = user_counts.head(5).index
        print(crosstab.loc[top_5_users].to_string())
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Top 20 users bar chart
    top_20 = user_counts.head(20)
    axes[0, 0].barh(range(len(top_20)), top_20.values, color='steelblue')
    axes[0, 0].set_yticks(range(len(top_20)))
    axes[0, 0].set_yticklabels([str(u)[:30] for u in top_20.index], fontsize=8)
    axes[0, 0].set_xlabel('Activity Count')
    axes[0, 0].set_title('Top 20 Most Active Users')
    axes[0, 0].grid(True, alpha=0.3, axis='x')
    
    # User activity distribution
    activity_bins = [1, 5, 10, 50, 100, 500, float('inf')]
    activity_labels = ['1', '2-5', '6-10', '11-50', '51-100', '101-500', '500+']
    user_activity_binned = pd.cut(user_counts, bins=activity_bins, labels=activity_labels, right=False)
    activity_dist = user_activity_binned.value_counts().sort_index()
    axes[0, 1].bar(range(len(activity_dist)), activity_dist.values, color='coral')
    axes[0, 1].set_xticks(range(len(activity_dist)))
    axes[0, 1].set_xticklabels(activity_dist.index, rotation=45, ha='right')
    axes[0, 1].set_xlabel('Activity Range')
    axes[0, 1].set_ylabel('Number of Users')
    axes[0, 1].set_title('User Activity Distribution')
    axes[0, 1].grid(True, alpha=0.3, axis='y')
    
    # Heatmap by Attack Type
    if 'Attack Type' in df.columns:
        top_10_users = user_counts.head(10).index
        crosstab_filtered = crosstab.loc[top_10_users]
        sns.heatmap(crosstab_filtered, annot=True, fmt='d', cmap='YlOrRd', ax=axes[1, 0])
        axes[1, 0].set_title('Top 10 Users by Attack Type')
        axes[1, 0].set_xlabel('Attack Type')
        axes[1, 0].set_ylabel('User')
        axes[1, 0].tick_params(axis='y', labelsize=8)
    else:
        axes[1, 0].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].set_title('Users by Attack Type (N/A)')
    
    # User activity over time (if timestamp available)
    if 'Timestamp' in df.columns:
        df['Timestamp'] = pd.to_datetime(df['Timestamp'], errors='coerce')
        top_5_users = user_counts.head(5).index
        for user in top_5_users:
            user_data = df[df[col] == user]
            user_data = user_data.sort_values('Timestamp')
            user_data['Cumulative'] = range(1, len(user_data) + 1)
            axes[1, 1].plot(user_data['Timestamp'], user_data['Cumulative'], 
                           label=str(user)[:20], alpha=0.7)
        axes[1, 1].set_xlabel('Timestamp')
        axes[1, 1].set_ylabel('Cumulative Activity')
        axes[1, 1].set_title('Top 5 Users Activity Over Time')
        axes[1, 1].legend(bbox_to_anchor=(1.05, 1), loc='upper left', fontsize=8)
        axes[1, 1].grid(True, alpha=0.3)
    else:
        axes[1, 1].text(0.5, 0.5, 'Timestamp column not available', 
                        ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('User Activity Over Time (N/A)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '05_user_information_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - User hash: Create hash for privacy/anonymization")
    print("  - User activity count: Count of activities per user")
    print("  - User risk score: Calculate based on attack patterns")
    print("  - User category: If roles available, create categories")


def analyze_device_information(df):
    """Analyze Device Information feature."""
    print("\n" + "="*80)
    print("6. DEVICE INFORMATION ANALYSIS")
    print("="*80)
    
    col = 'Device Information'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Device Distribution
    print("\nDevice Distribution:")
    print("-" * 80)
    device_counts = df[col].value_counts()
    device_percent = df[col].value_counts(normalize=True) * 100
    
    print(f"Total unique devices: {df[col].nunique()}")
    print(f"\nTop 20 Most Common Devices:")
    top_20_devices = pd.DataFrame({
        'Device': device_counts.head(20).index,
        'Count': device_counts.head(20).values,
        'Percentage': device_percent.head(20).values
    })
    print(top_20_devices.to_string(index=False))
    
    # Device Categories Analysis
    print("\nDevice Categories Analysis:")
    print("-" * 80)
    
    # Try to extract browser information
    browsers = ['Chrome', 'Firefox', 'Safari', 'Edge', 'Opera', 'Internet Explorer']
    browser_counts = {}
    for browser in browsers:
        count = df[col].str.contains(browser, case=False, na=False).sum()
        if count > 0:
            browser_counts[browser] = count
    
    if browser_counts:
        print("Browser Distribution:")
        for browser, count in sorted(browser_counts.items(), key=lambda x: x[1], reverse=True):
            print(f"  {browser}: {count:,} ({count/len(df)*100:.2f}%)")
    
    # Try to extract OS information
    os_list = ['Windows', 'Linux', 'Mac', 'Android', 'iOS', 'Unix']
    os_counts = {}
    for os_name in os_list:
        count = df[col].str.contains(os_name, case=False, na=False).sum()
        if count > 0:
            os_counts[os_name] = count
    
    if os_counts:
        print("\nOperating System Distribution:")
        for os_name, count in sorted(os_counts.items(), key=lambda x: x[1], reverse=True):
            print(f"  {os_name}: {count:,} ({count/len(df)*100:.2f}%)")
    
    # Mobile vs Desktop
    mobile_keywords = ['Mobile', 'Android', 'iOS', 'iPhone', 'iPad']
    desktop_keywords = ['Windows', 'Linux', 'Mac', 'Desktop']
    
    mobile_count = df[col].str.contains('|'.join(mobile_keywords), case=False, na=False).sum()
    desktop_count = df[col].str.contains('|'.join(desktop_keywords), case=False, na=False).sum()
    
    print(f"\nDevice Type:")
    print(f"  Mobile: {mobile_count:,} ({mobile_count/len(df)*100:.2f}%)")
    print(f"  Desktop: {desktop_count:,} ({desktop_count/len(df)*100:.2f}%)")
    
    # Devices by Attack Type (if available)
    if 'Attack Type' in df.columns:
        print("\nDevices by Attack Type:")
        print("-" * 80)
        crosstab = pd.crosstab(df[col], df['Attack Type'])
        print(f"Cross-tabulation shape: {crosstab.shape}")
        print("\nTop 5 devices by attack type:")
        top_5_devices = device_counts.head(5).index
        print(crosstab.loc[top_5_devices].to_string())
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Device type distribution bar chart
    top_15 = device_counts.head(15)
    axes[0, 0].barh(range(len(top_15)), top_15.values, color='steelblue')
    axes[0, 0].set_yticks(range(len(top_15)))
    axes[0, 0].set_yticklabels([str(d)[:40] for d in top_15.index], fontsize=8)
    axes[0, 0].set_xlabel('Count')
    axes[0, 0].set_title('Top 15 Device Types Distribution')
    axes[0, 0].grid(True, alpha=0.3, axis='x')
    
    # Browser distribution pie chart
    if browser_counts:
        axes[0, 1].pie(browser_counts.values(), labels=browser_counts.keys(), 
                      autopct='%1.1f%%', startangle=90)
        axes[0, 1].set_title('Browser Distribution')
    else:
        axes[0, 1].text(0.5, 0.5, 'Browser information not available', 
                       ha='center', va='center', transform=axes[0, 1].transAxes)
        axes[0, 1].set_title('Browser Distribution (N/A)')
    
    # OS distribution bar chart
    if os_counts:
        axes[1, 0].bar(range(len(os_counts)), list(os_counts.values()), color='coral')
        axes[1, 0].set_xticks(range(len(os_counts)))
        axes[1, 0].set_xticklabels(list(os_counts.keys()), rotation=45, ha='right')
        axes[1, 0].set_ylabel('Count')
        axes[1, 0].set_title('Operating System Distribution')
        axes[1, 0].grid(True, alpha=0.3, axis='y')
    else:
        axes[1, 0].text(0.5, 0.5, 'OS information not available', 
                        ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].set_title('OS Distribution (N/A)')
    
    # Device by Attack Type heatmap
    if 'Attack Type' in df.columns:
        top_10_devices = device_counts.head(10).index
        crosstab_filtered = crosstab.loc[top_10_devices]
        sns.heatmap(crosstab_filtered, annot=True, fmt='d', cmap='YlOrRd', ax=axes[1, 1])
        axes[1, 1].set_title('Top 10 Devices by Attack Type')
        axes[1, 1].set_xlabel('Attack Type')
        axes[1, 1].set_ylabel('Device')
        axes[1, 1].tick_params(axis='y', labelsize=8)
    else:
        axes[1, 1].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('Devices by Attack Type (N/A)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '06_device_information_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Device type extraction: Parse device type from string")
    print("  - Browser extraction: Extract browser name")
    print("  - OS extraction: Extract operating system")
    print("  - Mobile vs desktop flag: Binary flag")
    print("  - Device risk score: Calculate based on vulnerability patterns")


def analyze_network_segment(df):
    """Analyze Network Segment feature."""
    print("\n" + "="*80)
    print("7. NETWORK SEGMENT ANALYSIS")
    print("="*80)
    
    col = 'Network Segment'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Segment Distribution
    print("\nSegment Distribution:")
    print("-" * 80)
    segment_counts = df[col].value_counts()
    segment_percent = df[col].value_counts(normalize=True) * 100
    
    segment_df = pd.DataFrame({
        'Network Segment': segment_counts.index,
        'Count': segment_counts.values,
        'Percentage': segment_percent.values
    })
    print(segment_df.to_string(index=False))
    
    print(f"\nTotal unique segments: {df[col].nunique()}")
    print(f"Most common segment: {segment_counts.index[0]} ({segment_counts.iloc[0]:,} occurrences)")
    print(f"Average records per segment: {len(df)/df[col].nunique():.2f}")
    
    # Segment Patterns
    print("\nSegment Patterns:")
    print("-" * 80)
    print(f"Segments with single occurrence: {(segment_counts == 1).sum()}")
    print(f"Segments with > 100 occurrences: {(segment_counts > 100).sum()}")
    
    # Segments by Attack Type (if available)
    if 'Attack Type' in df.columns:
        print("\nSegments by Attack Type:")
        print("-" * 80)
        crosstab = pd.crosstab(df[col], df['Attack Type'])
        print(f"Cross-tabulation shape: {crosstab.shape}")
        print("\nSegment distribution by attack type:")
        print(crosstab.to_string())
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Segment distribution bar chart
    axes[0, 0].bar(range(len(segment_counts)), segment_counts.values, color='steelblue')
    axes[0, 0].set_xticks(range(len(segment_counts)))
    axes[0, 0].set_xticklabels(segment_counts.index, rotation=45, ha='right')
    axes[0, 0].set_xlabel('Network Segment')
    axes[0, 0].set_ylabel('Count')
    axes[0, 0].set_title('Network Segment Distribution')
    axes[0, 0].grid(True, alpha=0.3, axis='y')
    
    # Pie chart
    axes[0, 1].pie(segment_counts.values, labels=segment_counts.index, 
                  autopct='%1.1f%%', startangle=90)
    axes[0, 1].set_title('Network Segment Distribution (Percentage)')
    
    # Heatmap by Attack Type
    if 'Attack Type' in df.columns:
        sns.heatmap(crosstab, annot=True, fmt='d', cmap='YlOrRd', ax=axes[1, 0])
        axes[1, 0].set_title('Network Segment by Attack Type')
        axes[1, 0].set_xlabel('Attack Type')
        axes[1, 0].set_ylabel('Network Segment')
    else:
        axes[1, 0].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].set_title('Segments by Attack Type (N/A)')
    
    # Segment vulnerability ranking
    if 'Attack Type' in df.columns:
        # Calculate vulnerability score (total attacks per segment)
        vulnerability_scores = segment_counts.sort_values(ascending=False)
        axes[1, 1].barh(range(len(vulnerability_scores)), vulnerability_scores.values, color='coral')
        axes[1, 1].set_yticks(range(len(vulnerability_scores)))
        axes[1, 1].set_yticklabels(vulnerability_scores.index)
        axes[1, 1].set_xlabel('Total Attacks')
        axes[1, 1].set_title('Segment Vulnerability Ranking')
        axes[1, 1].grid(True, alpha=0.3, axis='x')
    else:
        axes[1, 1].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('Segment Vulnerability Ranking (N/A)')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '07_network_segment_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Segment encoding: Label encoding or one-hot encoding")
    print("  - Segment risk score: Calculate based on attack frequency")
    print("  - Segment category: Group segments by characteristics")
    print("  - Segment isolation flag: Binary flag for isolated segments")


def analyze_proxy_information(df):
    """Analyze Proxy Information feature."""
    print("\n" + "="*80)
    print("8. PROXY INFORMATION ANALYSIS")
    print("="*80)
    
    col = 'Proxy Information'
    if col not in df.columns:
        print(f"Column '{col}' not found in dataset")
        return
    
    # Proxy Distribution
    print("\nProxy Distribution:")
    print("-" * 80)
    
    # Check for proxy presence vs absence
    proxy_present = df[col].notna() & (df[col].astype(str).str.strip() != '')
    proxy_absent = ~proxy_present
    
    print(f"Proxy present: {proxy_present.sum():,} ({proxy_present.sum()/len(df)*100:.2f}%)")
    print(f"Proxy absent: {proxy_absent.sum():,} ({proxy_absent.sum()/len(df)*100:.2f}%)")
    
    # Unique proxy IPs
    proxy_data = df[col].dropna()
    proxy_data = proxy_data[proxy_data.astype(str).str.strip() != '']
    unique_proxies = proxy_data.nunique()
    print(f"\nUnique proxy IPs: {unique_proxies}")
    
    if len(proxy_data) > 0:
        proxy_counts = proxy_data.value_counts()
        proxy_percent = proxy_data.value_counts(normalize=True) * 100
        
        print(f"\nTop 10 Most Common Proxies:")
        top_10_proxies = pd.DataFrame({
            'Proxy IP': proxy_counts.head(10).index,
            'Count': proxy_counts.head(10).values,
            'Percentage': proxy_percent.head(10).values
        })
        print(top_10_proxies.to_string(index=False))
        
        print(f"\nMost common proxy: {proxy_counts.index[0]} ({proxy_counts.iloc[0]:,} occurrences)")
    
    # Proxy Patterns
    print("\nProxy Patterns:")
    print("-" * 80)
    print(f"Proxy usage percentage: {proxy_present.sum()/len(df)*100:.2f}%")
    print(f"Average occurrences per proxy: {len(proxy_data)/unique_proxies:.2f}" if unique_proxies > 0 else "N/A")
    
    # Proxy by Attack Type (if available)
    if 'Attack Type' in df.columns:
        print("\nProxy by Attack Type:")
        print("-" * 80)
        df['Proxy_Present'] = proxy_present
        crosstab = pd.crosstab(df['Proxy_Present'], df['Attack Type'])
        print("Proxy Presence by Attack Type:")
        print(crosstab.to_string())
        
        if len(proxy_data) > 0:
            crosstab_proxy = pd.crosstab(df[col], df['Attack Type'])
            top_5_proxies = proxy_counts.head(5).index
            print(f"\nTop 5 Proxies by Attack Type:")
            print(crosstab_proxy.loc[top_5_proxies].to_string())
    
    # Visualizations
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    
    # Proxy presence pie chart
    presence_data = [proxy_present.sum(), proxy_absent.sum()]
    presence_labels = ['Proxy Present', 'Proxy Absent']
    axes[0, 0].pie(presence_data, labels=presence_labels, autopct='%1.1f%%', startangle=90,
                   colors=['#FF6B6B', '#4ECDC4'])
    axes[0, 0].set_title('Proxy Presence Distribution')
    
    # Proxy by Attack Type bar chart
    if 'Attack Type' in df.columns:
        if 'Proxy_Present' in df.columns:
            crosstab_plot = pd.crosstab(df['Attack Type'], df['Proxy_Present'])
            crosstab_plot.plot(kind='bar', ax=axes[0, 1], color=['#FF6B6B', '#4ECDC4'])
            axes[0, 1].set_title('Proxy Usage by Attack Type')
            axes[0, 1].set_xlabel('Attack Type')
            axes[0, 1].set_ylabel('Count')
            axes[0, 1].legend(['No Proxy', 'Proxy Present'], title='Proxy Status')
            axes[0, 1].tick_params(axis='x', rotation=45)
            axes[0, 1].grid(True, alpha=0.3, axis='y')
    else:
        axes[0, 1].text(0.5, 0.5, 'Attack Type column not available', 
                       ha='center', va='center', transform=axes[0, 1].transAxes)
        axes[0, 1].set_title('Proxy by Attack Type (N/A)')
    
    # Top 10 proxies bar chart
    if len(proxy_data) > 0:
        top_10 = proxy_counts.head(10)
        axes[1, 0].barh(range(len(top_10)), top_10.values, color='steelblue')
        axes[1, 0].set_yticks(range(len(top_10)))
        axes[1, 0].set_yticklabels([str(p)[:30] for p in top_10.index], fontsize=8)
        axes[1, 0].set_xlabel('Count')
        axes[1, 0].set_title('Top 10 Proxy IPs')
        axes[1, 0].grid(True, alpha=0.3, axis='x')
    else:
        axes[1, 0].text(0.5, 0.5, 'No proxy data available', 
                       ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].set_title('Top 10 Proxy IPs (N/A)')
    
    # Proxy usage over time (if timestamp available)
    if 'Timestamp' in df.columns:
        df['Timestamp'] = pd.to_datetime(df['Timestamp'], errors='coerce')
        df['Proxy_Present'] = proxy_present
        time_series = df.groupby([df['Timestamp'].dt.date, 'Proxy_Present']).size().unstack(fill_value=0)
        if len(time_series.columns) > 0:
            time_series.plot(kind='line', ax=axes[1, 1], marker='o')
            axes[1, 1].set_title('Proxy Usage Over Time')
            axes[1, 1].set_xlabel('Date')
            axes[1, 1].set_ylabel('Count')
            axes[1, 1].legend(['No Proxy', 'Proxy Present'], title='Proxy Status')
            axes[1, 1].grid(True, alpha=0.3)
        else:
            axes[1, 1].text(0.5, 0.5, 'Insufficient time series data', 
                            ha='center', va='center', transform=axes[1, 1].transAxes)
            axes[1, 1].set_title('Proxy Usage Over Time (N/A)')
    else:
        axes[1, 1].text(0.5, 0.5, 'Timestamp column not available', 
                       ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].set_title('Proxy Usage Over Time (N/A)')
    
    # Clean up temporary column
    if 'Proxy_Present' in df.columns:
        df.drop('Proxy_Present', axis=1, inplace=True)
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '08_proxy_information_analysis.png'), dpi=300, bbox_inches='tight')
    plt.show()
    
    print("\nFeature Engineering Suggestions:")
    print("-" * 80)
    print("  - Proxy presence flag: Binary flag (1 if proxy present, 0 otherwise)")
    print("  - Proxy IP hash: Create hash for proxy IPs")
    print("  - Proxy count: Count of unique proxies per record")
    print("  - Proxy risk score: Calculate based on attack patterns")


def generate_summary_report(df):
    """Generate a comprehensive summary report."""
    print("\n" + "="*80)
    print("COMPREHENSIVE EDA SUMMARY REPORT")
    print("="*80)
    
    print(f"\nDataset Overview:")
    print(f"  - Total records: {len(df):,}")
    print(f"  - Total features analyzed: 8")
    print(f"  - Date range: {df['Timestamp'].min()} to {df['Timestamp'].max()}" if 'Timestamp' in df.columns else "  - Timestamp: Not available")
    
    print(f"\nFeatures Analyzed:")
    features = [
        'Packet Length',
        'Traffic Type',
        'Anomaly Scores',
        'Attack Signature',
        'User Information',
        'Device Information',
        'Network Segment',
        'Proxy Information'
    ]
    
    for i, feature in enumerate(features, 1):
        if feature in df.columns:
            if df[feature].dtype in ['int64', 'float64']:
                print(f"  {i}. {feature}: Numerical ({df[feature].notna().sum():,} non-null values)")
            else:
                print(f"  {i}. {feature}: Categorical ({df[feature].nunique()} unique values)")
        else:
            print(f"  {i}. {feature}: Not found in dataset")
    
    print(f"\nData Quality:")
    missing_data = df.isnull().sum()
    missing_percent = (missing_data / len(df)) * 100
    columns_with_missing = missing_data[missing_data > 0]
    
    if len(columns_with_missing) > 0:
        print(f"  - Columns with missing values: {len(columns_with_missing)}")
        for col, count in columns_with_missing.items():
            print(f"    * {col}: {count:,} ({missing_percent[col]:.2f}%)")
    else:
        print("  - No missing values found")
    
    print(f"\nKey Insights:")
    print("  - All analysis plots saved to 'output/plots/' directory")
    print("  - Statistical summaries provided for each feature")
    print("  - Feature engineering suggestions included")
    print("  - Cross-feature analysis completed where applicable")
    
    print("\n" + "="*80)
    print("EDA Analysis Complete!")
    print("="*80)


def main():
    """Main function to run all EDA analyses."""
    print("="*80)
    print("COMPREHENSIVE EDA ANALYSIS - CYBERSECURITY ATTACKS DATASET")
    print("Based on EDA_Analysis_Points.md")
    print("="*80)
    
    # Load data
    df = load_data()
    
    # Run all analyses
    analyze_packet_length(df)
    analyze_traffic_type(df)
    analyze_anomaly_scores(df)
    analyze_attack_signature(df)
    analyze_user_information(df)
    analyze_device_information(df)
    analyze_network_segment(df)
    analyze_proxy_information(df)
    
    # Generate summary report
    generate_summary_report(df)
    
    print("\nAll analyses completed successfully!")
    print("Check the 'output/plots/' directory for visualization files.")


if __name__ == "__main__":
    main()


