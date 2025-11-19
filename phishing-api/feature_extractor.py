"""
Feature extraction module for phishing email detection.
Extracts numeric and text features from email messages.
"""
import re
from typing import Dict, List
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import logging

logger = logging.getLogger(__name__)

# Suspicious keywords for phishing detection
SUSPICIOUS_KEYWORDS = [
    'verify', 'password', 'urgent', 'bank', 'account', 'click', 
    'confirm', 'login', 'suspended', 'security', 'update', 
    'expire', 'immediate', 'action required', 'validate', 
    'billing', 'payment', 'prize', 'winner', 'congratulations'
]

class EmailFeatureExtractor:
    """Extract features from email data for phishing detection."""
    
    @staticmethod
    def extract_urls(text: str) -> List[str]:
        """Extract all URLs from text."""
        url_pattern = r'https?://[^\s<>"\']+'
        return re.findall(url_pattern, text)
    
    @staticmethod
    def extract_domain(email_address: str) -> str:
        """Extract domain from email address."""
        try:
            match = re.search(r'@([\w\.-]+)', email_address)
            return match.group(1).lower() if match else ''
        except:
            return ''
    
    @staticmethod
    def extract_display_name(email_address: str) -> str:
        """Extract display name from email address."""
        match = re.match(r'^([^<]+)<', email_address)
        return match.group(1).strip() if match else ''
    
    @staticmethod
    def check_display_domain_mismatch(from_field: str) -> bool:
        """
        Check if display name contains a domain that doesn't match sender domain.
        E.g., "PayPal <scam@evil.com>" - display name suggests paypal.com
        """
        try:
            display_name = EmailFeatureExtractor.extract_display_name(from_field)
            sender_domain = EmailFeatureExtractor.extract_domain(from_field)
            
            if not display_name or not sender_domain:
                return False
            
            # Look for domain-like patterns in display name
            domain_pattern = r'[\w-]+\.[\w-]+\.[a-z]+'
            display_domains = re.findall(domain_pattern, display_name.lower())
            
            for d_domain in display_domains:
                if d_domain not in sender_domain:
                    return True
            
            return False
        except:
            return False
    
    @staticmethod
    def is_html(body: str) -> bool:
        """Check if body contains HTML."""
        return bool(re.search(r'<[^>]+>', body))
    
    @staticmethod
    def calculate_html_ratio(body: str) -> float:
        """Calculate ratio of HTML tags to total content."""
        if not body:
            return 0.0
        
        try:
            soup = BeautifulSoup(body, 'html.parser')
            text_content = soup.get_text()
            html_length = len(body)
            text_length = len(text_content)
            
            if html_length == 0:
                return 0.0
            
            return (html_length - text_length) / html_length
        except:
            return 0.0
    
    @staticmethod
    def count_uppercase_words(text: str) -> int:
        """Count words that are entirely uppercase (2+ chars)."""
        words = re.findall(r'\b[A-Z]{2,}\b', text)
        return len(words)
    
    @staticmethod
    def count_exclamations(text: str) -> int:
        """Count exclamation marks."""
        return text.count('!')
    
    @staticmethod
    def count_suspicious_keywords(text: str) -> int:
        """Count suspicious phishing-related keywords."""
        text_lower = text.lower()
        return sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in text_lower)
    
    @classmethod
    def extract_features(cls, email_data: Dict) -> Dict:
        """
        Extract all features from email data.
        
        Args:
            email_data: Dict with keys: subject, from, to, date, body, snippet
            
        Returns:
            Dict with all extracted features
        """
        subject = email_data.get('subject', '')
        from_field = email_data.get('from', '')
        to_field = email_data.get('to', '')
        body = email_data.get('body', '')
        snippet = email_data.get('snippet', '')
        
        # Combine text for analysis
        full_text = f"{subject} {body} {snippet}"
        
        # Extract URLs
        urls = cls.extract_urls(full_text)
        unique_domains = set()
        for url in urls:
            try:
                domain = urlparse(url).netloc
                if domain:
                    unique_domains.add(domain)
            except:
                pass
        
        # Extract sender domain
        sender_domain = cls.extract_domain(from_field)
        
        # Check for display name mismatch
        display_mismatch = cls.check_display_domain_mismatch(from_field)
        
        # HTML analysis
        has_html = cls.is_html(body)
        html_ratio = cls.calculate_html_ratio(body) if has_html else 0.0
        
        # Text features
        num_uppercase = cls.count_uppercase_words(full_text)
        exclamation_count = cls.count_exclamations(full_text)
        suspicious_keywords = cls.count_suspicious_keywords(full_text)
        
        features = {
            'url_count': len(urls),
            'unique_domains_in_urls': len(unique_domains),
            'sender_domain': sender_domain,
            'display_domain_mismatch': display_mismatch,
            'has_html': has_html,
            'html_ratio': round(html_ratio, 3),
            'num_uppercase_words': num_uppercase,
            'exclamation_count': exclamation_count,
            'attachment_flag': email_data.get('has_attachment', False),
            'spf_dkim_header': email_data.get('spf_dkim', ''),
            'subject_length': len(subject),
            'body_length': len(body),
            'suspicious_keywords_count': suspicious_keywords,
            'combined_text': full_text  # For TF-IDF
        }
        
        return features
    
    @classmethod
    def get_top_reasons(cls, features: Dict, prediction: str, confidence: float) -> List[str]:
        """
        Generate human-readable reasons for the prediction.
        
        Args:
            features: Extracted features dict
            prediction: Model prediction (phish/suspicious/safe)
            confidence: Model confidence score
            
        Returns:
            List of reason strings
        """
        reasons = []
        
        # High confidence prediction
        if confidence > 0.85:
            reasons.append(f"Model strongly predicts {prediction} (confidence: {confidence:.2f})")
        elif confidence > 0.7:
            reasons.append(f"Model predicts {prediction} with moderate confidence ({confidence:.2f})")
        
        # Rule-based reasons
        if features['url_count'] > 3:
            reasons.append(f"Contains {features['url_count']} URLs (multiple links)")
        
        if features['display_domain_mismatch']:
            reasons.append("Sender display name domain doesn't match email domain")
        
        if features['suspicious_keywords_count'] >= 2:
            reasons.append(f"Contains {features['suspicious_keywords_count']} suspicious keywords")
        
        if features['has_html'] and features['html_ratio'] > 0.5 and features['url_count'] >= 1:
            reasons.append("Heavy HTML content with embedded links")
        
        if features['num_uppercase_words'] > 5:
            reasons.append(f"Excessive uppercase words ({features['num_uppercase_words']})")
        
        if features['exclamation_count'] > 3:
            reasons.append(f"Multiple exclamation marks ({features['exclamation_count']})")
        
        if features['unique_domains_in_urls'] > 2:
            reasons.append(f"Links to multiple domains ({features['unique_domains_in_urls']})")
        
        # Safe indicators
        if prediction == 'safe' and not reasons:
            reasons.append("No suspicious patterns detected")
        
        return reasons[:5]  # Return top 5 reasons
