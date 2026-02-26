import os
from urllib.parse import urlparse

from django.conf import settings
from django.shortcuts import render, redirect
from django.views.decorators.csrf import csrf_exempt

import joblib

from .utils import extract_features_from_url, check_site_exists


def index(request):
    """Renders the main search page."""
    return render(request, 'index.html')


@csrf_exempt
def result(request):
    """
    Main logic for URL classification.
    Outputs: Fake (Doesn't exist), Phishing, or Legitimate.
    """
    if request.method != 'POST':
        return redirect('index')

    url_input = request.POST.get('url', '').strip()
    if not url_input:
        return render(request, 'index.html', {'error': 'Please enter a URL.'})

    # Normalize URL for processing
    url = url_input if '://' in url_input else 'http://' + url_input
    
    # 1. Existence Check (DNS + HTTP)
    exists, reason = check_site_exists(url)
    if not exists:
        return render(request, 'result.html', {
            'url': url,
            'classification': 'FAKE WEBSITE (Does Not Exist)',
            'explain': reason,
        })

    # 2. Extract Technical Features
    features = extract_features_from_url(url)

    # 3. Load ML Model and Predict
    model_path = os.path.join(settings.BASE_DIR, 'detector', 'model.joblib')
    if not os.path.exists(model_path):
        return render(request, 'result.html', {
            'url': url,
            'classification': 'System Error',
            'explain': 'The Machine Learning model is not found. Please train it first.',
        })

    try:
        model = joblib.load(model_path)
        # Ensure input features are in the correct order for the model
        feature_vector = [
            features['url_length'],
            features['has_ip'],
            features['count_at'],
            features['count_dash'],
            features['subdomain_count'],
            features['is_https'],
            features['has_suspicious_keyword']
        ]
        
        prediction = model.predict([feature_vector])[0]
        classification = 'Phishing Website' if prediction == 1 else 'Legitimate Website'

        return render(request, 'result.html', {
            'url': url,
            'classification': classification,
            'features': features,
        })
    except Exception as e:
        return render(request, 'result.html', {
            'url': url,
            'classification': 'Prediction Error',
            'explain': str(e),
        })
