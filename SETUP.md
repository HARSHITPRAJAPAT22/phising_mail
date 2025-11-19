# Phishing Detection System - Complete Setup Guide

## Step 1: Setup Python API

```powershell
# Navigate to API directory
cd "C:\Users\Lenovo\OneDrive\Desktop\New folder (4)\phishing-api"

# Create virtual environment
python -m venv venv

# Activate virtual environment
.\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment file
copy .env.example .env

# Edit .env and set a strong API key (or use default for testing)
# API_KEY=your_secret_api_key_here_change_in_production

# Train the model with example data
python train.py example_training_data.csv

# Start the API server
uvicorn main:app --reload
```

The API will be running at `http://localhost:8000`

## Step 2: Setup React Frontend

```powershell
# Open a NEW terminal window
cd "C:\Users\Lenovo\OneDrive\Desktop\New folder (4)\frontend"

# Install dependencies (if not already done)
npm install

# The .env file is already configured with:
# VITE_EMAIL_ANALYSIS_API=http://localhost:8000/predict
# VITE_PHISHING_API_KEY=your_secret_api_key_here_change_in_production

# Make sure the API key in frontend/.env matches the one in phishing-api/.env

# Start the development server
npm run dev
```

The frontend will be running at `http://localhost:5173`

## Step 3: Test the System

1. Open `http://localhost:5173` in your browser
2. Click "Sign in with Google"
3. Complete OAuth (click "Advanced" → "Go to localhost (unsafe)")
4. Click "Fetch All Gmail Messages"
5. Click on any email to analyze it
6. The email will be sent to the API and you'll see:
   - Prediction: phish/suspicious/safe
   - Confidence score
   - Top reasons for the prediction
   - Extracted features

## API Endpoints Available

- `GET http://localhost:8000/health` - Health check
- `GET http://localhost:8000/model` - Model metadata
- `POST http://localhost:8000/predict` - Analyze single email
- `POST http://localhost:8000/batch_predict` - Analyze multiple emails
- `POST http://localhost:8000/train` - Retrain model with new data

## Test API Directly

```powershell
# Test health endpoint
curl http://localhost:8000/health

# Test prediction (replace YOUR_API_KEY with the key from .env)
curl -X POST http://localhost:8000/predict `
  -H "Authorization: Bearer YOUR_API_KEY" `
  -H "Content-Type: application/json" `
  -d '{\"subject\":\"Verify your account\",\"from\":\"support@phish.com\",\"to\":\"user@example.com\",\"date\":\"2025-11-19\",\"body\":\"Click here to verify\",\"snippet\":\"Click to verify\"}'
```

## Troubleshooting

**API not starting:**
- Make sure Python 3.10+ is installed
- Check virtual environment is activated
- Verify all dependencies installed: `pip list`

**Model not found:**
- Run training first: `python train.py example_training_data.csv`

**Frontend can't connect to API:**
- Verify API is running on port 8000
- Check API key matches in both `.env` files
- Look for CORS errors in browser console

**401 Unauthorized:**
- API key mismatch between frontend and backend
- Make sure both `.env` files have the same `API_KEY`

## Production Deployment

See `phishing-api/README.md` for Docker deployment and production best practices.

## Security Notes

- Change the default API key before production use
- Never commit `.env` files to version control
- Use HTTPS in production
- Implement rate limiting
- Monitor for abuse

## Next Steps

- Train with your own phishing dataset
- Customize suspicious keywords list
- Add more features to the detector
- Implement feedback loop for model improvement
- Set up monitoring and alerting
