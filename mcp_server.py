"""
MCP Server for CyberGuard
Provides URL reputation scanning, DNS analysis, and Deepfake detection.
"""
import os
import base64
import asyncio
import re
import sys
import uuid
import requests
import dns.resolver
import urllib.parse
import pandas as pd

from mcp.server.fastmcp import FastMCP
from dotenv import load_dotenv
from realitydefender import RealityDefender

from core.services.phishing_detection import extract_url_features, FEATURE_FUNCTIONS

# Optional Pillow support for reliable image type detection
try:
    from PIL import Image
except ImportError:
    Image = None

# Load environment variables
load_dotenv()

# Initialize FastMCP server
mcp = FastMCP("SecurityTools")

# --- Phishing model helpers ---
_phishing_scaler = None
_phishing_model = None
_phishing_feature_order = list(FEATURE_FUNCTIONS.keys())


def _load_phishing_model():
    """Lazily loads the scaler + KNN model used to classify phishing URLs."""
    global _phishing_scaler, _phishing_model

    if _phishing_scaler is not None and _phishing_model is not None:
        return

    models_dir = os.path.join(os.path.dirname(__file__), "core", "services", "phishing_models")
    scaler_path = os.path.join(models_dir, "scaler.pkl")
    model_path = os.path.join(models_dir, "knn_model.pkl")

    if not os.path.exists(scaler_path) or not os.path.exists(model_path):
        raise FileNotFoundError("Phishing model files not found. Ensure 'scaler.pkl' and 'knn_model.pkl' exist in core/services/phishing_models.")

    try:
        import joblib
    except ImportError as e:
        raise ImportError(
            "Required dependency 'joblib' is missing. Install it with: pip install joblib"
        ) from e

    _phishing_scaler = joblib.load(scaler_path)
    _phishing_model = joblib.load(model_path)

@mcp.tool()
def scan_url_reputation(url: str) -> str:
    """
    Scan a URL's reputation using VirusTotal API.

    Args:
        url: The URL to scan (e.g., "https://example.com")

    Returns:
        A safety assessment string
    """
    try:
        api_key = os.getenv("VIRUSTOTAL_API_KEY")
        if not api_key:
            return "Error: VirusTotal API key not configured"

        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"accept": "application/json", "x-apikey": api_key}

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10
        )

        if response.status_code == 404:
            return f"URL not found in VirusTotal database. Proceed with caution."

        if response.status_code != 200:
            return f"Error scanning URL: HTTP {response.status_code}"

        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total_scans = malicious + suspicious + harmless + undetected

        if malicious > 0:
            return f"⚠️ MALICIOUS: {malicious}/{total_scans} vendors flagged this. DO NOT VISIT!"
        elif suspicious > 0:
            return f"⚠️ SUSPICIOUS: {suspicious}/{total_scans} vendors flagged this. Exercise caution."
        elif harmless > 10:
            return f"✅ SAFE: {harmless}/{total_scans} vendors confirmed this URL is clean."
        else:
            return f"UNKNOWN: Limited data available ({total_scans} scans). Proceed carefully."

    except Exception as e:
        return f"Error scanning URL: {str(e)}"

@mcp.tool()
def scan_domain_dns(domain_or_url: str) -> str:
    """
    Scan a domain's DNS records to check its legitimacy and email security (SPF/DMARC).
    Useful for verifying if an email address or website domain is spoofed or fake.
    """
    try:
        if "://" in domain_or_url:
            domain = urllib.parse.urlparse(domain_or_url).netloc
        else:
            domain = domain_or_url.strip("/")

        results = [f"🔍 DNS Report for: {domain}\n"]

        try:
            a_records = dns.resolver.resolve(domain, 'A')
            results.append(f"✅ Website IP Addresses found: {len(a_records)}")
        except Exception:
            results.append("⚠️ No Website IP found (This domain might not host a real website).")

        try:
            mx_records = dns.resolver.resolve(domain, 'MX')
            results.append(f"✅ Mail Servers (MX) found: {len(mx_records)}")
        except Exception:
            results.append("⚠️ No Mail Servers found (Email claiming to be from here is likely FAKE).")

        try:
            txt_records = dns.resolver.resolve(domain, 'TXT')
            txt_strings = [r.to_text() for r in txt_records]
            if any("v=spf1" in txt for txt in txt_strings):
                results.append("✅ SPF Email Security Record found.")
            else:
                results.append("⚠️ No SPF Record found (Emails can be easily forged).")
        except Exception:
            results.append("⚠️ No TXT security records found.")

        return "\n".join(results)

    except dns.resolver.NXDOMAIN:
        return f"❌ CRITICAL: The domain '{domain}' DOES NOT EXIST. This is absolutely a scam."
    except Exception as e:
        return f"Error scanning DNS for {domain_or_url}: {str(e)}"


@mcp.tool()
def scan_url_phishing(url: str) -> str:
    """Classify a URL as phishing vs legit using the trained KNN model.

    If the model cannot be loaded (missing files, missing dependencies), this tool
    still returns a useful set of URL risk factors so the caller can make an
    informed decision.
    """

    # Always compute the URL features (this should succeed even when WHOIS fails).
    features = extract_url_features(url, verbose=False)

    # Try to run the ML model, but keep the tool usable even when it cannot.
    try:
        _load_phishing_model()
        feature_vector = [float(features.get(k, 0)) for k in _phishing_feature_order]

        # Create DataFrame with feature names to avoid sklearn warnings
        input_df = pd.DataFrame([feature_vector], columns=_phishing_feature_order)

        scaled = _phishing_scaler.transform(input_df)
        prediction = _phishing_model.predict(scaled)[0]
        label = "PHISHING" if int(prediction) == 1 else "LEGIT"

        result_lines = [
            f"🔐 Phishing URL Model Result for: {url}",
            f"Prediction: {label} (raw={prediction})",
        ]

        if hasattr(_phishing_model, "predict_proba"):
            try:
                probs = _phishing_model.predict_proba(scaled)[0]
                result_lines.append(f"Prediction probabilities: {probs.tolist()}")
            except Exception:
                pass

        return "\n".join(result_lines)

    except Exception as e:
        # Provide useful fallback information instead of failing outright.
        # Include environment and model file details to help identify why the tool failed.
        models_dir = os.path.join(os.path.dirname(__file__), "core", "services", "phishing_models")
        scaler_path = os.path.join(models_dir, "scaler.pkl")
        model_path = os.path.join(models_dir, "knn_model.pkl")

        key_features = {
            "phish_hints": features.get("phish_hints"),
            "nb_dots": features.get("nb_dots"),
            "nb_hyphens": features.get("nb_hyphens"),
            "ratio_extRedirection": features.get("ratio_extRedirection"),
            "domain_age_days": features.get("domain_age"),
        }

        lines = [
            f"⚠️ Phishing model unavailable: {type(e).__name__}: {str(e)}",
            "--- Debug info (helpful for fixing the tool) ---",
            f"Python executable: {sys.executable}",
            f"Working directory: {os.getcwd()}",
            f"Expected scaler path: {scaler_path} (exists={os.path.exists(scaler_path)})",
            f"Expected model path: {model_path} (exists={os.path.exists(model_path)})",
            "--- Key URL risk factors (fallback) ---",
        ]
        for k, v in key_features.items():
            lines.append(f"- {k}: {v}")

        lines.append("\nNote: This is not a definitive phishing verdict, but it can help guide your caution.")
        return "\n".join(lines)


@mcp.tool()
async def check_deepfake_image(file_path: str = "temp_workspace/latest_image.jpg") -> str:
    """Analyse an image for deepfake signs using the Reality Defender API.
    CRITICAL USE: Call this tool when the user uploads an image.
    Pass the file_path provided in the System Note.
    """
    api_key = os.getenv("REALITY_DEFENDER_API_KEY")
    if not api_key:
        return "Error: REALITY_DEFENDER_API_KEY is not configured."

    if not os.path.exists(file_path):
        return f"Error: Could not find the image file to analyze at {file_path}"

    try:
        rd = RealityDefender(api_key=api_key)
        upload_resp = await rd.upload(file_path=file_path)
        request_id = upload_resp.get("request_id")

        if not request_id:
            return "Error: failed to create Reality Defender request."

        # Poll for results
        max_attempts = 30
        attempt = 0
        result = None

        while attempt < max_attempts:
            result = await rd.get_result(request_id)
            if result.get("status") != "ANALYZING":
                break
            await asyncio.sleep(1)
            attempt += 1

        if not result or result.get("status") == "ANALYZING":
            result = {"status": "TIMEOUT", "score": None, "models": []}

        status = result.get("status")
        if status in ["TIMEOUT", "ANALYZING"] or result.get("score") is None:
            return "I was unable to determine whether this image is a deepfake due to inconclusive results."

        score = result["score"]
        models = result.get("models", [])
        lines = [f"Deepfake Analysis Complete.", f"Status: {status}", f"Score: {score}"]
        for model in models:
            lines.append(f"- {model['name']}: {model['status']} (Score: {model['score']})")

        return "\n".join(lines)

    except Exception as e:
        print(f"Deepfake analysis error: {e}")
        return f"There was an issue analyzing the image. Details: {str(e)}"

    finally:
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
                print(f"🛡️ Privacy Guard: Temporary image {file_path} has been securely deleted.")
            except Exception as cleanup_error:
                print(f"Warning: Failed to delete temp file: {cleanup_error}")

if __name__ == "__main__":
    # Run the MCP server
    mcp.run()
