import json
import pandas as pd
import os

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
print(f"Script is running from: {SCRIPT_DIR}")


NVD_JSON_FILES = [
    'nvdcve-2.0-2025.json',
    'nvdcve-2.0-2024.json',
    'nvdcve-2.0-2023.json',
    'nvdcve-2.0-2022.json',
    'nvdcve-2.0-2021.json'
]

OUTPUT_CSV_FILE = 'nvd_dataset_5_years.csv'

def parse_nvd_json(filepath):
    """
    Parses a single NVD JSON data feed and extracts essential fields.
    """
    # Load the entire JSON file into memory
    print(f"Loading {filepath}...")
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    processed_vulnerabilities = []

    for item in data.get('vulnerabilities', []):
        cve_item = item.get('cve', {})
        
        cve_id = cve_item.get('id', 'N/A')
        
        description = "No description available."
        for desc in cve_item.get('descriptions', []):
            if desc.get('lang') == 'en':
                description = desc.get('value', 'N/A')
                break

        severity = 'N/A'
        metrics = cve_item.get('metrics', {})
        if 'cvssMetricV31' in metrics:
            severity = metrics['cvssMetricV31'][0]['cvssData'].get('baseSeverity', 'N/A')
        elif 'cvssMetricV30' in metrics:
            severity = metrics['cvssMetricV30'][0]['cvssData'].get('baseSeverity', 'N/A')
        elif 'cvssMetricV2' in metrics:
            severity = metrics['cvssMetricV2'][0].get('baseSeverity', 'N/A')

        cpe_list = []
        if 'configurations' in cve_item:
            for config in cve_item.get('configurations', []):
                for node in config.get('nodes', []):
                    for cpe_match in node.get('cpeMatch', []):
                        if cpe_match.get('vulnerable', False):
                            cpe_list.append(cpe_match.get('criteria', 'N/A'))
        
        cpes = "|".join(cpe_list)

        processed_vulnerabilities.append({
            'cve_id': cve_id,
            'severity': severity,
            'description': description,
            'cpes': cpes
        })

    print(f"Processed {len(processed_vulnerabilities)} vulnerabilities from {filepath}.")
    return processed_vulnerabilities


# MAIN BLOCK
if __name__ == "__main__":
    all_vulnerabilities = []
    print("Starting dataset merge process...")

    for json_file in NVD_JSON_FILES:
        json_file_path = os.path.join(SCRIPT_DIR, json_file)
        
        if not os.path.exists(json_file_path):
            # This message will now show the full path so you can debug if it fails again
            print(f"Warning: The file '{json_file_path}' was not found. Skipping.")
            continue
        
        vulnerabilities_from_file = parse_nvd_json(json_file_path)
        all_vulnerabilities.extend(vulnerabilities_from_file)

    if all_vulnerabilities:
        print("\nCombining all data into DataFrame...")
        df = pd.DataFrame(all_vulnerabilities)
        
        output_csv_path = os.path.join(SCRIPT_DIR, OUTPUT_CSV_FILE)
        
        print(f"Saving combined data to {output_csv_path}...")
        df.to_csv(output_csv_path, index=False)
        
        print("\nSuccess! Your merged NVD dataset is ready.")
        print(f"Total vulnerabilities processed: {len(df)}")
    else:
        print("No data was processed. Please check your file list and downloads.")