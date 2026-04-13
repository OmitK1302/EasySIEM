from flask import Flask, jsonify, request
from flask_cors import CORS
import time
import sys
import os
import json

# Ensure current directory is in python path so imports work
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# --- Import Custom Modules ---
import Scanner
import VulnerabilityDetection
import PatchRecommendation

app = Flask(__name__)
CORS(app) 

# --- Global Variables ---
nvd_db = None
risk_model = None

# --- Startup: Load Heavy Assets ---
print(" Initializing Easy-SIEM Web Server (Real Scan Mode)...")
try:
    # Load Database and Model
    nvd_db = VulnerabilityDetection.load_nvd_database()
    risk_model = VulnerabilityDetection.load_model()
    
    # Initialize AI Model
    PatchRecommendation.init_model()
    
except Exception as e:
    print(f"[CRITICAL ERROR] Failed to load assets: {e}")

# --- Routes ---

@app.route('/')
def index():
    return "Easy SIEM Backend is Running!"

@app.route('/scan')
def scan():
    """
    Step 1 & 2: Real-time Scan PC -> Create Inventory -> Detect Vulnerabilities
    """
    if nvd_db is None or risk_model is None:
        return jsonify({"error": "Server assets (Database/Model) not loaded."}), 500

    try:
        print(" Starting REAL system scan...")
        
        # 1. SCAN THE PC (Creates the software info list)
        inventory = Scanner.get_installed_software()
        
        # 2. CREATE THE INVENTORY FILE (Saves it to disk)
        # We save it so the remediate route can reload it later if needed
        inventory_path = os.path.join(os.path.dirname(__file__), 'software_inventory.json')
        with open(inventory_path, 'w', encoding='utf-8') as f:
            json.dump(inventory, f, indent=4)
            
        print(f" Real scan complete. Found {len(inventory)} apps.")

        if not inventory:
             # If inventory is empty, return empty list (System Clean/No Apps found)
             return jsonify([])

        # 3. DETECT VULNERABILITIES (Uses the real inventory list)
        findings = VulnerabilityDetection.find_vulnerabilities(inventory, nvd_db, risk_model)
        
        return jsonify(findings)

    except Exception as e:
        print(f"!!ERROR Scan failed: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/remediate', methods=['POST'])
def remediate():
    """
    Step 3: Gen AI Patch Recommendation
    """
    # We reload inventory from the file we just saved in /scan
    inventory = VulnerabilityDetection.load_inventory()
    
    if not inventory:
        return jsonify({"error": "Inventory not found. Please run a scan first."}), 500
    
    # Re-run detection to identify exactly what needs patching based on the file
    scan_results = VulnerabilityDetection.find_vulnerabilities(inventory, nvd_db, risk_model)
    
    final_report = []
    
    # Processing first 5 vulnerabilities to ensure speed. 
    # Remove '[:5]' below to process ALL vulnerabilities found.
    for finding in scan_results[:5]: 
        # 4. GENERATE PATCH RECOMMENDATION (Uses Gen AI)
        ai_res = PatchRecommendation.get_ai_remediation(finding)
        
        final_report.append({
            "Application Name": finding['app_name'],
            "Version": finding['app_version'],
            "Vulnerability description": finding['description'],
            "criticality": finding['severity'],
            "predicted criticality": finding['predicted_severity'],
            "Patch recommendation": ai_res.get('recommendation'),
            "Process": ai_res.get('process')
        })
        # Short sleep to prevent hitting Google API rate limits
        time.sleep(1) 

    return jsonify(final_report)

if __name__ == '__main__':
    print("Server starting at http://127.0.0.1:5000")
    app.run(debug=True, port=5000)