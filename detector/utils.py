import re
import socket
from urllib.parse import urlparse

import requests

def is_ip_in_hostname(hostname: str) -> bool:
    """Detects if identifying an IP address instead of a domain name."""
    # Match IPv4
    ip_pattern = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
    return bool(ip_pattern.match(hostname))

def count_special_chars(s: str, chars: str) -> int:
    """Counts occurrences of specific special characters."""
    return sum(1 for c in s if c in chars)

def count_subdomains(hostname: str) -> int:
    """Counts the number of subdomains in the host."""
    parts = hostname.split('.')
    if len(parts) <= 2:
        return 0
    # Subtract 2 for domain + TLD (e.g., google.com has 0 subdomains)
    return max(0, len(parts) - 2)

def has_suspicious_keyword(url: str) -> int:
    """Checks for phishing keywords like login, verify, secure, etc."""
    keywords = ['login', 'verify', 'secure', 'update', 'bank', 'confirm', 'signin', 'account', 'banking', 'webscr']
    u = url.lower()
    return int(any(k in u for k in keywords))

def check_site_exists(url: str, timeout: int = 5):
    """
    Checks DNS resolution and attempts an HTTP GET request to verify existence.
    Returns (exists: bool, reason: str)
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if not hostname:
            return False, 'Invalid hostname'

        # DNS Check
        try:
            socket.gethostbyname(hostname)
        except Exception as e:
            return False, f'DNS resolution failed: {e}'

        # HTTP Check
        try:
            # We use a user-agent to avoid being blocked by basic bot protection
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'}
            resp = requests.get(url, timeout=timeout, allow_redirects=True, headers=headers)
            
            # If the status code is 404 (Not Found) or 410 (Gone), the specific page/site is effectively "not there".
            if resp.status_code == 404:
                return False, 'Website returns 404 Not Found'
            if resp.status_code == 410:
                return False, 'Website is Gone (410)'
            if resp.status_code >= 500:
                return False, f'Server is down or unreachable (Status {resp.status_code})'

            # If we get a response like 200, 403, etc., the server and domain definitely exist.
            return True, 'OK'
        except requests.RequestException as e:
            return False, f'HTTP request failed: {e}'

    except Exception as exc:
        return False, str(exc)

def extract_features_from_url(url: str) -> dict:
    """
    Extracts hidden technical features from the URL (not visual design).
    Requirements: URL length, IP presence, @, -, subdomains, HTTPS, suspicious keywords.
    """
    if '://' not in url:
        url = 'http://' + url
    
    parsed = urlparse(url)
    hostname = parsed.hostname or ''
    scheme = parsed.scheme or ''

    features = {}
    features['url_length'] = len(url)
    features['has_ip'] = int(is_ip_in_hostname(hostname))
    features['count_at'] = count_special_chars(url, '@')
    features['count_dash'] = count_special_chars(url, '-')
    features['subdomain_count'] = count_subdomains(hostname)
    features['is_https'] = int(scheme.lower() == 'https')
    features['has_suspicious_keyword'] = has_suspicious_keyword(url)

    return features
