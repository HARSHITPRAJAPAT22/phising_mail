"""
Unit tests for phishing detection API.
"""
import pytest
from fastapi.testclient import TestClient
import pandas as pd
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from main import app
from feature_extractor import EmailFeatureExtractor
import os

# Set test API key
os.environ['API_KEY'] = 'test_api_key_12345'

client = TestClient(app)

class TestFeatureExtractor:
    """Test feature extraction functions."""
    
    def test_extract_urls(self):
        text = "Visit http://example.com and https://test.com for more"
        urls = EmailFeatureExtractor.extract_urls(text)
        assert len(urls) == 2
        assert 'http://example.com' in urls
        assert 'https://test.com' in urls
    
    def test_extract_domain(self):
        email = "user@example.com"
        domain = EmailFeatureExtractor.extract_domain(email)
        assert domain == "example.com"
        
        email_with_display = "User Name <user@test.org>"
        domain = EmailFeatureExtractor.extract_domain(email_with_display)
        assert domain == "test.org"
    
    def test_display_domain_mismatch(self):
        # Mismatch case
        email1 = "PayPal <scammer@evil.com>"
        assert EmailFeatureExtractor.check_display_domain_mismatch(email1) == True
        
        # No mismatch
        email2 = "Support <support@company.com>"
        assert EmailFeatureExtractor.check_display_domain_mismatch(email2) == False
    
    def test_html_detection(self):
        html_body = "<html><body>Test</body></html>"
        plain_body = "Plain text email"
        
        assert EmailFeatureExtractor.is_html(html_body) == True
        assert EmailFeatureExtractor.is_html(plain_body) == False
    
    def test_suspicious_keywords(self):
        text1 = "Please verify your password immediately"
        text2 = "Meeting scheduled for tomorrow"
        
        count1 = EmailFeatureExtractor.count_suspicious_keywords(text1)
        count2 = EmailFeatureExtractor.count_suspicious_keywords(text2)
        
        assert count1 >= 2  # verify, password
        assert count2 == 0
    
    def test_extract_features(self):
        email_data = {
            'subject': 'Verify Your Account',
            'from': 'support@phish.com',
            'to': 'user@example.com',
            'date': '2025-11-18',
            'body': '<html>Click http://phish.com/verify to verify!!!</html>',
            'snippet': 'Click to verify'
        }
        
        features = EmailFeatureExtractor.extract_features(email_data)
        
        assert 'url_count' in features
        assert features['url_count'] >= 1
        assert 'suspicious_keywords_count' in features
        assert features['suspicious_keywords_count'] >= 1
        assert features['has_html'] == True

class TestAPI:
    """Test API endpoints."""
    
    def test_health_check(self):
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'
    
    def test_predict_without_auth(self):
        email_data = {
            'subject': 'Test',
            'from': 'test@example.com',
            'to': 'user@example.com',
            'date': '2025-11-18',
            'body': 'Test body',
            'snippet': 'Test'
        }
        response = client.post("/predict", json=email_data)
        assert response.status_code == 403  # No auth token
    
    def test_predict_with_invalid_auth(self):
        email_data = {
            'subject': 'Test',
            'from': 'test@example.com',
            'to': 'user@example.com',
            'date': '2025-11-18',
            'body': 'Test body',
            'snippet': 'Test'
        }
        headers = {'Authorization': 'Bearer wrong_key'}
        response = client.post("/predict", json=email_data, headers=headers)
        assert response.status_code == 401
    
    def test_model_info_endpoint(self):
        response = client.get("/model")
        # May return 404 if model not trained yet, which is fine for testing
        assert response.status_code in [200, 404]

@pytest.mark.asyncio
async def test_feature_extraction_performance():
    """Test that feature extraction is fast enough."""
    import time
    
    email_data = {
        'subject': 'Test Subject',
        'from': 'test@example.com',
        'to': 'user@example.com',
        'date': '2025-11-18',
        'body': '<html>' + 'Test body content. ' * 100 + '</html>',
        'snippet': 'Test snippet'
    }
    
    start = time.time()
    features = EmailFeatureExtractor.extract_features(email_data)
    elapsed = time.time() - start
    
    assert elapsed < 0.1  # Should be under 100ms
    assert len(features) > 10  # Should extract multiple features

if __name__ == '__main__':
    pytest.main([__file__, '-v'])
