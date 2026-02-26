"""
Train a phishing detection model using generated examples.

Usage:
    python train_model.py

This script generates a synthetic dataset of URLs (phishing and legitimate)
using heuristics, extracts features using `detector.utils.extract_features_from_url`,
trains a RandomForestClassifier and saves `detector/model.joblib`.

In a production setup, replace the synthetic generator with a real labeled dataset.
"""
import os
import random
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

from detector.utils import extract_features_from_url


BASE_DIR = Path(__file__).resolve().parent


def generate_phishing_url():
    # Use IP, suspicious keywords, many subdomains, long paths
    ip = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
    keyword = random.choice(['login', 'verify', 'secure', 'update', 'confirm', 'signin'])
    subd = '.'.join(random.choice(['auth', 'account', 'service', 'ns']) for _ in range(random.randint(1,3)))
    path = '/'+''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=random.randint(10,50)))
    url = f"http://{ip}.{subd}.com/{keyword}{path}"
    return url


def generate_legit_url():
    domain = random.choice(['example', 'microsoft', 'github', 'wikipedia', 'python'])
    tld = random.choice(['com', 'org', 'net'])
    sub = '' if random.random() < 0.7 else 'www.'
    path = '' if random.random() < 0.6 else '/' + ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=random.randint(3,12)))
    url = f"https://{sub}{domain}.{tld}{path}"
    return url


def build_dataset(n_samples=2000, pos_ratio=0.5):
    urls = []
    labels = []
    for i in range(n_samples):
        if random.random() < pos_ratio:
            urls.append(generate_phishing_url())
            labels.append(1)
        else:
            urls.append(generate_legit_url())
            labels.append(0)

    rows = []
    for u, y in zip(urls, labels):
        feats = extract_features_from_url(u)
        feats['label'] = y
        rows.append(feats)

    df = pd.DataFrame(rows)
    return df


def main():
    print('Generating dataset...')
    df = build_dataset(3000, pos_ratio=0.5)

    X = df.drop(columns=['label'])
    y = df['label']

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    print('Training RandomForest...')
    clf = RandomForestClassifier(n_estimators=200, random_state=42)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print('Evaluation:')
    print(classification_report(y_test, y_pred))

    model_path = BASE_DIR / 'detector' / 'model.joblib'
    os.makedirs(model_path.parent, exist_ok=True)
    joblib.dump(clf, model_path)
    print(f'Model saved to {model_path}')


if __name__ == '__main__':
    main()
