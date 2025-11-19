# Phishing Email Detection API

A secure, production-ready REST API for detecting phishing emails using machine learning.

## ⚠️ Legal & Ethical Notice

**IMPORTANT**: This system must **ONLY** be used on emails you own or have explicit written authorization to analyze.

- ✅ **Permitted**: Analyzing your own emails, training on publicly available datasets, authorized security testing
- ❌ **Prohibited**: Unauthorized email analysis, creating/sending phishing emails, using for malicious purposes
- ⚖️ **Legal**: Ensure compliance with GDPR, CCPA, and local privacy laws
- 📋 **Corporate Use**: Require legal/HR signoff for any simulation workflows

**The system does NOT send or craft emails** — it only analyzes email content for threat detection.

## Features

- 🎯 **ML-Powered Detection**: Classifies emails as `phish`, `suspicious`, or `safe`
- 🚀 **Fast Predictions**: <200ms response time for single predictions
- 🔐 **Secure**: API key authentication, input validation, rate limiting ready
- 📊 **Explainable**: Returns confidence scores and human-readable reasons
- 🧪 **Tested**: Comprehensive unit tests included
- 🐳 **Production Ready**: Docker support, logging, health checks

## Quick Start

### 1. Installation

```bash
cd phishing-api

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configuration

```bash
# Copy environment template
cp .env.example .env

# Edit .env and set your API key
# API_KEY=your_secret_api_key_here_change_in_production
```

### 3. Train the Model

```bash
# Train on example data
python train.py example_training_data.csv

# Or train on your own CSV
python train.py /path/to/your/training_data.csv
```

**CSV Format Requirements:**
- Columns: `subject`, `from`, `to`, `date`, `body`, `snippet` (optional), `label`
- Labels: `phish`, `suspicious`, or `safe`

### 4. Start the API

```bash
# Development
uvicorn main:app --reload

# Production
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 4
```

### 5. Test the API

```bash
# Health check
curl http://localhost:8000/health

# Predict (replace YOUR_API_KEY with your actual key from .env)
curl -X POST http://localhost:8000/predict \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "message_id": "test123",
    "subject": "Verify your account now",
    "from": "support@paypa1-secure.com",
    "to": "user@example.com",
    "date": "2025-11-18T12:00:00Z",
    "body": "<html>Click http://paypa1-secure.com/verify to verify</html>",
    "snippet": "Click to verify"
  }'
```

## API Endpoints

### `POST /predict`

Analyze a single email for phishing.

**Request:**
```json
{
  "message_id": "abc123",
  "subject": "Verify your account",
  "from": "Support <support@example.com>",
  "to": "user@company.com",
  "date": "2025-11-18T12:34:56Z",
  "body": "<html>Email body content</html>",
  "snippet": "Email preview text"
}
```

**Response:**
```json
{
  "message_id": "abc123",
  "prediction": "phish",
  "confidence": 0.92,
  "top_reasons": [
    "Model strongly predicts phish (confidence: 0.92)",
    "Sender display name domain doesn't match email domain",
    "Contains 2 suspicious keywords"
  ],
  "features": {
    "url_count": 2,
    "suspicious_keywords_count": 2,
    ...
  }
}
```

### `POST /batch_predict`

Analyze multiple emails in one request.

**Request:**
```json
{
  "emails": [
    { "subject": "...", "from": "...", ... },
    { "subject": "...", "from": "...", ... }
  ]
}
```

### `POST /train`

Train model from uploaded CSV file.

```bash
curl -X POST http://localhost:8000/train \
  -F "file=@training_data.csv"
```

### `GET /model`

Get model metadata and training metrics.

### `GET /health`

Health check endpoint.

## Features Extracted

The API extracts 13+ features from each email:

1. **url_count** - Number of URLs in email
2. **unique_domains_in_urls** - Number of unique domains linked
3. **sender_domain** - Domain of sender email address
4. **display_domain_mismatch** - Display name domain != sender domain
5. **has_html** - Email contains HTML
6. **html_ratio** - Ratio of HTML tags to content
7. **num_uppercase_words** - Count of ALL-CAPS words
8. **exclamation_count** - Number of exclamation marks
9. **attachment_flag** - Has attachments (if available)
10. **spf_dkim_header** - SPF/DKIM validation status
11. **subject_length** - Length of subject line
12. **body_length** - Length of email body
13. **suspicious_keywords_count** - Count of phishing keywords

**Suspicious Keywords:**
`verify`, `password`, `urgent`, `bank`, `account`, `click`, `confirm`, `login`, `suspended`, `security`, `update`, `expire`, `immediate`, `action required`, `validate`, `billing`, `payment`, `prize`, `winner`, `congratulations`

## Docker Deployment

```bash
# Build image
docker build -t phishing-api .

# Run container
docker run -d -p 8000:8000 \
  -e API_KEY=your_secret_key \
  -v $(pwd)/models:/app/models \
  phishing-api
```

## Testing

```bash
# Run all tests
pytest test_api.py -v

# Run with coverage
pytest test_api.py --cov=. --cov-report=html
```

## Project Structure

```
phishing-api/
├── main.py                     # FastAPI application
├── train.py                    # Training script
├── feature_extractor.py        # Feature extraction module
├── test_api.py                 # Unit tests
├── requirements.txt            # Python dependencies
├── Dockerfile                  # Docker configuration
├── .env.example                # Environment template
├── example_training_data.csv   # Sample training data
├── models/                     # Trained model artifacts
│   ├── model.joblib
│   └── metadata.joblib
└── README.md                   # This file
```

## Performance

- **Prediction Time**: <200ms for single email
- **Batch Processing**: ~10-50ms per email in batch mode
- **Training Time**: ~10-60 seconds for 1000-10000 samples
- **Model Size**: ~5-20 MB (depends on vocabulary)

## Security Best Practices

1. **Never log full email bodies** - Contains sensitive data
2. **Sanitize HTML** before any rendering
3. **Use strong API keys** - Generate with `openssl rand -hex 32`
4. **Enable HTTPS** in production
5. **Implement rate limiting** - Use nginx or FastAPI middleware
6. **Monitor for abuse** - Log prediction requests
7. **Regular model updates** - Retrain with new phishing samples

## Troubleshooting

**Model not found error:**
```bash
# Train the model first
python train.py example_training_data.csv
```

**401 Unauthorized:**
```bash
# Check your API key in .env matches the request header
Authorization: Bearer YOUR_API_KEY
```

**Slow predictions:**
- Check model is loaded (cached after first use)
- Use batch endpoint for multiple emails
- Consider model optimization (reduce max_features)

## Contributing

Contributions welcome! Please:
1. Add tests for new features
2. Follow PEP 8 style guide
3. Update documentation
4. Ensure security best practices

## License

This project is provided for educational and legitimate security purposes only.

## Support

For issues or questions, please open a GitHub issue.

---

**Remember**: Use responsibly and ethically. Never use this system to harm others or violate privacy laws.
