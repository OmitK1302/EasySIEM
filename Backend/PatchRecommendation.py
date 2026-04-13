import json
import google.generativeai as genai
import sys
import time
import os

# --- Configuration ---
# Use your provided key
GEMINI_API_KEY = "AIzaSyAjnuASU52oVXipt1nGaEn-DTQgHqNgtfg" 

model = None

def get_working_model():
    """Finds a model that supports generateContent with retry logic."""
    print("[INFO] Searching for available Gemini models...")
    
    if GEMINI_API_KEY == "YOUR_API_KEY_HERE" or not GEMINI_API_KEY:
        print("[ERROR] Gemini API Key missing.")
        return None

    max_retries = 3
    for attempt in range(max_retries):
        try:
            genai.configure(api_key=GEMINI_API_KEY)
            for m in genai.list_models():
                if 'generateContent' in m.supported_generation_methods:
                    if 'flash' in m.name:
                        print(f"[INFO] Found preferred model: {m.name}")
                        return genai.GenerativeModel(m.name)
            
            # Fallback
            for m in genai.list_models():
                 if 'generateContent' in m.supported_generation_methods:
                    print(f"[INFO] Found supported model: {m.name}")
                    return genai.GenerativeModel(m.name)
            break 

        except Exception as e:
            print(f"[WARNING] API connection failed (Attempt {attempt+1}/{max_retries}): {e}")
            if attempt < max_retries - 1:
                time.sleep(2)
            else:
                print("[ERROR] API Configuration failed after retries.")
                return None
    
    print("[ERROR] No suitable model found.")
    return None

def init_model():
    """Initializes the model globally."""
    global model
    model = get_working_model()
    return model

def get_ai_remediation(finding):
    global model
    if not model:
        # Try to init if not already done
        model = init_model()
        if not model:
            return {
                "recommendation": "Update the software to the latest version immediately.",
                "process": "1. Go to the vendor's official website.\n2. Download the latest installer.\n3. Run the installer to update."
            }

    try:
        cve = finding.get('cve_id', 'Unknown CVE')
        app = finding.get('app_name', 'Unknown App')
        desc = finding.get('description', 'No description')
        static_link = finding.get('static_patch_link', '')

        prompt = (
            f"Context: You are a friendly IT support assistant helping a non-technical user fix a security issue.\n"
            f"Issue: Vulnerability {cve} found in {app}.\n"
            f"Technical Description: {desc}\n"
            f"Official Link (if any): {static_link}\n\n"
            f"Task: Provide a JSON response with exactly two keys:\n"
            f"1. 'recommendation': A single, simple sentence on what to do (e.g., 'Update Google Chrome to the latest version').\n"
            f"2. 'process': A simple, numbered step-by-step guide on how to perform this update or fix manually on Windows. Keep language very simple.\n\n"
            f"Format: Return ONLY the JSON object. Do not use markdown code blocks."
        )
        
        response = model.generate_content(prompt)
        text_response = response.text.strip()
        
        if text_response.startswith("```"):
            text_response = text_response.strip("`").replace("json", "").strip()

        return json.loads(text_response)

    except Exception as e:
        return {
            "recommendation": "Update the software to the latest version immediately.",
            "process": "1. Go to the vendor's official website.\n2. Download the latest installer.\n3. Run the installer to update."
        }

if __name__ == "__main__":
    print("[INFO] Testing Patch Recommendation Module...")
    if init_model():
        print("[SUCCESS] Module is ready.")