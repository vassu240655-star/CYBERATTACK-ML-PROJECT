"""
Script to filter the cybersecurity attacks dataset to keep only specified columns.
"""

import pandas as pd
import os

# Define columns to keep
columns_to_keep = [
    'Packet Length',
    'Traffic Type',
    'Anomaly Scores',
    'Attack Signature',
    'User Information',
    'Device Information',
    'Network Segment',
    'Proxy Information'
]

def filter_dataset():
    """Filter the dataset to keep only specified columns."""
    
    # Input and output paths
    input_path = 'data/cybersecurity_attacks.csv/cybersecurity_attacks.csv'
    output_path = 'data/cybersecurity_attacks_filtered.csv'
    
    print("Reading original dataset...")
    df = pd.read_csv(input_path)
    
    print(f"Original dataset shape: {df.shape}")
    print(f"Original columns: {list(df.columns)}")
    
    # Check if all required columns exist
    missing_columns = [col for col in columns_to_keep if col not in df.columns]
    if missing_columns:
        raise ValueError(f"Missing columns in dataset: {missing_columns}")
    
    # Filter to keep only specified columns
    print(f"\nFiltering to keep only: {columns_to_keep}")
    df_filtered = df[columns_to_keep].copy()
    
    print(f"Filtered dataset shape: {df_filtered.shape}")
    print(f"Filtered columns: {list(df_filtered.columns)}")
    
    # Create output directory if it doesn't exist
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    # Save filtered dataset
    print(f"\nSaving filtered dataset to: {output_path}")
    df_filtered.to_csv(output_path, index=False)
    
    print("Dataset filtering completed successfully!")
    
    # Display basic statistics
    print("\n" + "="*50)
    print("FILTERED DATASET SUMMARY")
    print("="*50)
    print(df_filtered.info())
    print("\n" + "="*50)
    print("FIRST FEW ROWS")
    print("="*50)
    print(df_filtered.head())
    
    return df_filtered

if __name__ == "__main__":
    filter_dataset()

