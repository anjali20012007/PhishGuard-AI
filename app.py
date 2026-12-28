
from flask import Flask, render_template, request, jsonify
import pandas as pd
import joblib
from urllib.parse import urlparse
from trusted_domains import trusted_domains


app = Flask(__name__)


# Load trained ML model
model_data = joblib.load("phishguard_final_model.pkl")

model = model_data["model"]
feature_columns = model_data["feature_columns"]


# ==========================================
# 1. URL FEATURE EXTRACTION
# ==========================================

def extract_url_features(url):

    url = str(url).strip()

    features = {
        'url_length': len(url),
        'count_dots': url.count('.'),
        'count_hyphens': url.count('-'),
        'count_digits': sum(c.isdigit() for c in url),
        'count_slash': url.count('/'),
        'count_question': url.count('?'),
        'count_equal': url.count('='),
        'count_at': url.count('@'),
        'count_and': url.count('&'),
        'count_special_chars': sum(not c.isalnum() for c in url),
        'count_letters': sum(c.isalpha() for c in url)
    }

    keywords = [
        'login', 'verify', 'secure', 'account',
        'password', 'update', 'signin', 'confirm'
    ]

    for word in keywords:
        features[f'has_{word}'] = int(word in url.lower())

    return pd.DataFrame([features], columns=feature_columns)


# ==========================================
# 2. BRAND IMPERSONATION DETECTION
# ==========================================

def detect_brand_impersonation(url):

    hostname = urlparse(url).hostname

    if not hostname:
        return {
            "status": "unknown",
            "detected": False,
            "message": "Unable to identify the domain."
        }

    hostname = hostname.lower().rstrip(".")

    # Check against trusted domain database
    for domain, brand in trusted_domains.items():

        domain = domain.lower()

        is_match = (
            hostname == domain or
            hostname.endswith("." + domain)
        )

        if is_match:

            return {
                "status": "match",
                "detected": False,
                "brand": brand,
                "message": (
                    f"The domain matches the known domain "
                    f"listed for {brand}: {domain}."
                )
            }

    # Check for possible brand impersonation
    hostname_parts = hostname.replace("-", ".").split(".")

    for domain, brand in trusted_domains.items():

        brand_words = [
            word.lower()
            for word in brand.split()
            if len(word) >= 4
        ]

        domain_keyword = domain.split(".")[0].lower()

        possible_keywords = set(brand_words)

        if len(domain_keyword) >= 4:
            possible_keywords.add(domain_keyword)

        if any(
            keyword in part
            for keyword in possible_keywords
            for part in hostname_parts
        ):

            return {
                "status": "mismatch",
                "detected": True,
                "brand": brand,
                "message": (
                    f"The domain contains a name associated "
                    f"with {brand}, but does not match its "
                    f"known domain ({domain})."
                )
            }

    return {
        "status": "unknown",
        "detected": False,
        "message": "No known brand name was detected in this domain."
    }


# ==========================================
# 3. SAFETY EXPLANATION ENGINE
# ==========================================

def generate_safety_advice(url, prediction, brand_result):

    url_lower = url.lower()

    warnings = []
    reasons = []

    # URL length check
    if len(url) > 75:
        warnings.append("The URL is unusually long.")
        reasons.append("Its length is greater than 75 characters.")

    # Digit check
    digit_count = sum(char.isdigit() for char in url)

    if digit_count > 5:
        warnings.append("The URL contains many numerical characters.")
        reasons.append(f"It contains {digit_count} numerical characters.")

    # Special character check
    if '@' in url:
        warnings.append("The URL contains an @ symbol.")
        reasons.append(
            "An @ symbol can make the actual destination harder to notice."
        )

    # Suspicious keyword check
    keywords = [
        'login', 'verify', 'secure', 'account',
        'password', 'update', 'signin', 'confirm'
    ]

    found_keywords = [
        word for word in keywords if word in url_lower
    ]

    if found_keywords:
        warnings.append(
            "The URL contains these keywords: " +
            ", ".join(found_keywords)
        )

        reasons.append(
            "These words can appear on legitimate websites too, "
            "but may also be used in deceptive links."
        )

    # Brand impersonation check
    if brand_result["detected"]:

        warnings.append(brand_result["message"])

        reasons.append(
            "The detected brand name does not match the known domain in our list."
        )

    # Model-based explanation
    if prediction == "bad":

        explanation = (
            "The machine learning model classified this URL as suspicious "
            "based on its URL patterns."
        )

        possible_intention = (
            "A suspicious link could imitate a trusted service or "
            "encourage users to share sensitive information. "
            "Its actual intention cannot be confirmed from URL analysis alone."
        )

        safety_tips = [
            "Avoid opening this suspicious link.",
            "Never enter passwords or OTPs through unexpected links.",
            "Visit the organization's official website directly.",
            "Verify unexpected messages with the organization."
        ]

    else:

        explanation = (
            "The machine learning model did not classify this URL as suspicious. "
            "However, this does not guarantee that the website is safe."
        )

        possible_intention = (
            "No malicious intention can be established from the available "
            "URL patterns. Additional checks would be needed."
        )

        safety_tips = [
            "Check the domain name carefully.",
            "Avoid sharing sensitive information through unexpected links.",
            "Use official websites for important transactions.",
            "Be careful with links received through unknown messages."
        ]

    if not warnings:

        warnings.append(
            "No specific warning signs were identified by the current checks."
        )

    if not reasons:

        reasons.append(
            "The current rule-based checks did not identify specific URL warning signs."
        )

    return {
        "explanation": explanation,
        "possible_intention": possible_intention,
        "warnings": warnings,
        "reasons": reasons,
        "safety_tips": safety_tips
    }


# ==========================================
# 4. HOMEPAGE
# ==========================================

@app.route('/')
def home():

    return render_template('index.html')


# ==========================================
# 5. URL ANALYSIS
# ==========================================

@app.route('/analyze', methods=['POST'])
def analyze():

    url = request.form.get('url', '').strip()

    if not url.lower().startswith(('http://', 'https://')):
        return "Please enter a URL starting with http:// or https://", 400

    # Step 1: Extract URL features
    features = extract_url_features(url)

    # Step 2: Brand detection
    brand_result = detect_brand_impersonation(url)

    # Step 3: ML prediction
    prediction = model.predict(features)[0]

    # Final assessment based on trusted domain match

    # Final assessment based on brand detection and ML prediction

    if brand_result["status"] == "match":
      final_status = "Likely Safe"

    elif brand_result["status"] == "mismatch":
      final_status = "Suspicious"

    elif prediction == "bad":
      final_status = "Suspicious"

    else:
      final_status = "Likely Safe"

    # Step 4: Calculate probabilities
    probabilities = model.predict_proba(features)[0]

    class_probabilities = dict(
        zip(model.classes_, probabilities)
    )

    phishing_probability = round(
        class_probabilities['bad'] * 100, 2
    )

    legitimate_probability = round(
        class_probabilities['good'] * 100, 2
    )

    # Step 5: Generate safety explanation
    safety_advice = generate_safety_advice(
        url,
        prediction,
        brand_result
    )

    # Step 6: Display results
    return render_template(
        'result.html',
        url=url,
        prediction=prediction,
        phishing_probability=phishing_probability,
        legitimate_probability=legitimate_probability,
        brand_result=brand_result,
        final_status=final_status,
        safety_advice=safety_advice
    )


# ==========================================
# 6. AI SAFETY ADVICE API
# ==========================================

@app.route('/get-advice', methods=['POST'])
def get_advice():

    data = request.get_json(silent=True) or {}

    url = data.get('url', '').strip()

    if not url.lower().startswith(('http://', 'https://')):
        return jsonify({"error": "Invalid URL"}), 400

    features = extract_url_features(url)

    prediction = model.predict(features)[0]

    brand_result = detect_brand_impersonation(url)

    safety_advice = generate_safety_advice(
        url,
        prediction,
        brand_result
    )

    return jsonify({
        "prediction": prediction,
        "advice": safety_advice
    })


# 7. RUN FLASK APPLICATION


if __name__ == '__main__':

    app.run(debug=True)
