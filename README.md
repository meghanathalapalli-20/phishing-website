# Phishing Website Detection System (Django + ML)

A professional web application that detects phishing URLs using Machine Learning features and site-existence validation.

## 🚀 Key Features
- **3-Way Classification**: Distinguishes between Legitimate, Phishing, and Non-Existent/Fake websites.
- **ML-Based Detection**: Uses a Random Forest classifier trained on technical URL patterns (length, IP, subdomains, special characters, etc.).
- **Live Validation**: Performs DNS and HTTP checks to verify if the website is currently reachable.
- **Premium UI**: Modern, dark-themed interface with glassmorphism and responsive design.

## 🛠️ Tech Stack
- **Framework**: Django (Python)
- **Machine Learning**: Scikit-learn, Joblib, Pandas, NumPy
- **Requests**: For real-time URL validation

## 📋 Execution Steps

### 1. Project Setup
Open the project folder in VS Code.

### 2. Virtual Environment (Optional but Recommended)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Train the Machine Learning Model
This script generates a dataset based on technical heuristics, extracts features, and saves the trained model.
```powershell
python train_model.py
```

### 5. Finalize Django Setup
Apply migrations to initialize the database:
```powershell
python manage.py migrate
```

### 6. Run the Application
```powershell
python manage.py runserver
```
Visit `http://127.0.0.1:8000` in your browser.

## 🎓 Viva / Interview Notes

### How does the detection work?
The system follows a three-step process:
1. **Normalization**: Ensures the URL has a proper scheme (http/https).
2. **Availability Check**: Uses `socket` for DNS resolution and `requests` for HTTP validation. If the site is unreachable, it's immediately flagged as **FAKE**.
3. **ML Prediction**: If reachable, it extracts 7 hidden features:
   - **URL Length**: Longer URLs are often suspicious.
   - **IP Address**: Legitimate sites rarely use raw IPs.
   - **Special Characters**: Detection of `@` (often used to mask actual domains) and `-`.
   - **Subdomain Count**: Excessive subdomains (e.g., `paypal.secure.verify.com`) are red flags.
   - **HTTPS Usage**: Checks for the presence of SSL/TLS.
   - **Keywords**: Looks for suspicious terms like 'login', 'verify', 'bank', etc.

### Why use Random Forest?
Random Forest is used because it handles non-linear relationships between features well and provides high accuracy for classification tasks with tabular data.

### Disclaimer
This system uses a model trained on technical patterns. Professional phishing sites often evolve, so this system is designed to detect hidden technical anomalies that users visually miss.
