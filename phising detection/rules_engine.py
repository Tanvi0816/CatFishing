import re
import pandas as pd
from urllib.parse import urlparse

# Load dataset once
dataset = pd.read_csv("dataset_phishing.csv")
dataset["url"] = dataset["url"].str.lower().str.strip()

def check_dataset(url):
    """
    Check if the URL exists in dataset and return its label.
    Returns:
        1 -> phishing
        0 -> legitimate
        None -> URL not in dataset
    """
    url = url.lower().strip()
    row = dataset[dataset["url"] == url]

    if row.empty:
        return None

    status_value = str(row.iloc[0]["status"]).lower().strip()

    if status_value in ["phishing", "malicious", "bad", "yes"]:
        return 1   # phishing
    elif status_value in ["legitimate", "benign", "good", "no"]:
        return 0   # legitimate
    else:
        return None

from urllib.parse import urlparse
import re

def calculate_risk(url):
    """
    Returns:
        score -> Risk score in percentage
        status -> Safe / Suspicious / Phishing Detected
    """
    url = url.strip()

    # If URL doesn't start with scheme, add http://
    if not re.match(r"^https?://", url):
        url = "http://" + url

    try:
        parsed = urlparse(url)
    except Exception as e:
        # If urlparse fails, treat as suspicious
        return 50, "Suspicious (Malformed URL)"

    netloc = parsed.netloc.lower()
    path = parsed.path.lower()
    url_lower = url.lower()

    # Use dataset first
    label = check_dataset(url_lower)
    if label is not None:
        if label == 1:
            return 100, "Phishing Detected (Dataset Verified)"
        else:
            return 0, "Legitimate (Dataset Verified)"

    # Rule-based scoring
    score = 0

    if parsed.scheme != "https":
        score += 15
    if len(url) > 75:
        score += 10
    if url.count("@") > 0:
        score += 25
    if url.count("-") > 2:
        score += 10
    if url.count(".") > 3:
        score += 10

    if len(path) > 30:
        score += 15
    if path.count("/") > 3:
        score += 10
    if re.search(r"[a-f0-9]{20,}", path):
        score += 30
    if any(word in path for word in ["validate", "verify", "secure", "update", "confirm"]):
        score += 20

    if url_lower.endswith((".ru", ".tk", ".ml", ".cf", ".ga")):
        score += 20

    # Gibberish / random domain
    if len(netloc) > 20 or re.fullmatch(r"[a-z0-9_-]{10,}", netloc):
        score += 30

    score = min(score, 100)

    # Thresholds for unknown URLs
    if score < 40:
        status = "Safe"
    elif score < 60:
        status = "Suspicious"
    else:
        status = "Phishing Detected"

    return score, status