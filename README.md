# PhishGuard AI

### Machine Learning-Based Phishing URL Detection System

PhishGuard AI is a web-based cybersecurity project that uses Machine Learning to identify potentially suspicious and legitimate URLs.

## Features

- URL validation and analysis
- Extraction of 19 URL-based features
- Random Forest-based URL classification
- Brand impersonation detection
- Final risk assessment
- Rule-based safety recommendations
- Interactive web interface

## Technologies Used

- Python
- Flask
- Scikit-learn
- Pandas and NumPy
- Joblib
- HTML, CSS and JavaScript

## Machine Learning Model

The project uses a trained Random Forest classifier to classify URLs into Good and Bad categories.

**Test Accuracy: 86.20%**

The model analyses 19 lexical and structural URL features.

## Project Structure

```text
Phishing/
├── templates/
│   ├── index.html
│   └── result.html
├── app.py
├── phishguard_final_model.pkl
├── trusted_domains.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation and Setup

1. Clone this repository:

```bash
git clone YOUR_REPOSITORY_URL
```

2. Navigate to the project folder:

```bash
cd Phishing
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the Flask application:

```bash
python app.py
```

5. Open the local URL displayed in the terminal in your web browser.

## Project Information

**Project Name:** PhishGuard AI

**Project Type:** B.Tech Final Year Project

**Domain:** Cybersecurity and Machine Learning