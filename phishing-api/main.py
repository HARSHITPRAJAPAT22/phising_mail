"""
FastAPI application for phishing email detection.
Provides endpoints for training and prediction.
"""
from fastapi import FastAPI, HTTPException, Depends, File, UploadFile, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
import joblib
from pathlib import Path
import pandas as pd
import numpy as np
from scipy.sparse import hstack
import logging
from datetime import datetime
import os
from dotenv import load_dotenv
from feature_extractor import EmailFeatureExtractor
from train import train_model

# Load environment variables
load_dotenv()

# Configuration
API_KEY = os.getenv('API_KEY', 'default_secret_key_change_me')
MODEL_PATH = Path(os.getenv('MODEL_PATH', './models'))
LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')

# Setup logging
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize FastAPI
app = FastAPI(
    title="Phishing Email Detection API",
    description="Secure REST API for detecting phishing emails using ML",
    version="1.0.0"
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer()

# Models
class EmailData(BaseModel):
    message_id: Optional[str] = None
    subject: str
    from_: str = Field(..., alias='from')
    to: str
    date: str
    body: str
    snippet: Optional[str] = ''
    has_attachment: Optional[bool] = False
    spf_dkim: Optional[str] = ''
    
    class Config:
        populate_by_name = True

class PredictionResponse(BaseModel):
    message_id: Optional[str]
    prediction: str
    confidence: float
    top_reasons: List[str]
    features: Dict[str, Any]

class BatchPredictionRequest(BaseModel):
    emails: List[EmailData]

class TrainingResponse(BaseModel):
    status: str
    message: str
    metrics: Dict[str, float]
    model_metadata: Dict[str, Any]

class ModelBundle:
    """Container for classifier pipeline and text vectorizer."""
    def __init__(self, pipeline, tfidf):
        self.pipeline = pipeline
        self.tfidf = tfidf


# Global model storage
model_cache = {}

def load_model():
    """Load trained model and metadata from disk."""
    model_file = MODEL_PATH / 'model.joblib'
    metadata_file = MODEL_PATH / 'metadata.joblib'
    
    if not model_file.exists():
        raise FileNotFoundError(f"Model not found at {model_file}. Please train the model first.")
    
    if 'model' not in model_cache:
        logger.info(f"Loading model from {model_file}")
        obj = joblib.load(model_file)
        # Backwards compatibility: support old direct-pipeline models
        if isinstance(obj, dict) and 'pipeline' in obj and 'tfidf' in obj:
            model_cache['model'] = ModelBundle(obj['pipeline'], obj['tfidf'])
        else:
            # Old format: only pipeline. Store as bundle with no tfidf.
            model_cache['model'] = ModelBundle(obj, None)
        
    if 'metadata' not in model_cache and metadata_file.exists():
        model_cache['metadata'] = joblib.load(metadata_file)
    
    return model_cache['model']

def verify_api_key(credentials: HTTPAuthorizationCredentials = Security(security)):
    """Verify API key from Authorization header."""
    if credentials.credentials != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return credentials.credentials

# Endpoints

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    try:
        model_exists = (MODEL_PATH / 'model.joblib').exists()
        return {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "model_loaded": model_exists
        }
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"status": "unhealthy", "error": str(e)}
        )

@app.get("/model")
async def get_model_info():
    """Get model metadata and training information."""
    try:
        metadata_file = MODEL_PATH / 'metadata.joblib'
        if not metadata_file.exists():
            raise HTTPException(status_code=404, detail="Model metadata not found")
        
        metadata = joblib.load(metadata_file)
        return metadata
    except Exception as e:
        logger.error(f"Error loading model metadata: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/train", response_model=TrainingResponse)
async def train_endpoint(file: UploadFile = File(...)):
    """
    Train model from uploaded CSV file.
    
    CSV should have columns: subject, from, to, date, body, snippet (optional), label
    Labels should be: phish, suspicious, or safe
    """
    try:
        # Save uploaded file temporarily
        temp_path = Path(f"/tmp/{file.filename}")
        with open(temp_path, "wb") as f:
            content = await file.read()
            f.write(content)
        
        logger.info(f"Training model from {file.filename}")
        
        # Train model
        metadata = train_model(str(temp_path), str(MODEL_PATH))
        
        # Clear cache to reload new model
        model_cache.clear()
        
        # Clean up temp file
        temp_path.unlink()
        
        return TrainingResponse(
            status="success",
            message="Model trained successfully",
            metrics=metadata['metrics'],
            model_metadata={
                'training_date': metadata['training_date'],
                'model_version': metadata['model_version'],
                'training_samples': metadata['training_samples'],
                'test_samples': metadata['test_samples']
            }
        )
    except Exception as e:
        logger.error(f"Training error: {e}")
        raise HTTPException(status_code=500, detail=f"Training failed: {str(e)}")

@app.post("/predict", response_model=PredictionResponse)
async def predict(
    email: EmailData,
    api_key: str = Depends(verify_api_key)
):
    """
    Predict if email is phishing, suspicious, or safe.
    
    Requires Authorization: Bearer <API_KEY> header.
    """
    try:
        # Load model
        model = load_model()
        
        # Prepare email data
        email_dict = {
            'subject': email.subject,
            'from': email.from_,
            'to': email.to,
            'date': email.date,
            'body': email.body,
            'snippet': email.snippet or '',
            'has_attachment': email.has_attachment,
            'spf_dkim': email.spf_dkim
        }
        
        # Extract features
        features = EmailFeatureExtractor.extract_features(email_dict)
        features_df = pd.DataFrame([features])

        # Build text and numeric matrices compatible with trained model
        combined_text = features_df['combined_text'].astype(str).values

        numeric_feature_names = [
            'url_count', 'unique_domains_in_urls', 'display_domain_mismatch',
            'has_html', 'html_ratio', 'num_uppercase_words', 'exclamation_count',
            'subject_length', 'body_length', 'suspicious_keywords_count'
        ]
        numeric_df = features_df[numeric_feature_names].copy()
        for col in numeric_feature_names:
            if numeric_df[col].dtype == 'bool':
                numeric_df[col] = numeric_df[col].astype(int)
            elif numeric_df[col].dtype == 'object':
                numeric_df[col] = pd.to_numeric(numeric_df[col], errors='coerce').fillna(0)
        numeric_matrix = numeric_df.values.astype(np.float64)

        # Text vectorization (if model has tfidf; otherwise assume legacy pipeline handles features internally)
        if model.tfidf is not None:
            text_vec = model.tfidf.transform(combined_text)
            X_combined = hstack([text_vec, numeric_matrix])
            prediction = model.pipeline.predict(X_combined)[0]
            probabilities = model.pipeline.predict_proba(X_combined)[0]
        else:
            # Legacy compatibility path
            prediction = model.pipeline.predict(features_df)[0]
            probabilities = model.pipeline.predict_proba(features_df)[0]
        
        # Get confidence (max probability)
        confidence = float(max(probabilities))
        
        # Get top reasons
        top_reasons = EmailFeatureExtractor.get_top_reasons(
            features, prediction, confidence
        )
        
        # Remove combined_text from features for response (too large)
        response_features = {k: v for k, v in features.items() if k != 'combined_text'}
        
        logger.info(f"Prediction: {prediction} (confidence: {confidence:.2f})")
        
        return PredictionResponse(
            message_id=email.message_id,
            prediction=prediction,
            confidence=round(confidence, 4),
            top_reasons=top_reasons,
            features=response_features
        )
        
    except FileNotFoundError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        logger.error(f"Prediction error: {e}")
        raise HTTPException(status_code=500, detail=f"Prediction failed: {str(e)}")

@app.post("/batch_predict", response_model=List[PredictionResponse])
async def batch_predict(
    request: BatchPredictionRequest,
    api_key: str = Depends(verify_api_key)
):
    """
    Predict multiple emails in batch.
    
    Requires Authorization: Bearer <API_KEY> header.
    """
    try:
        model = load_model()
        results = []
        
        for email in request.emails:
            try:
                # Use the same prediction logic
                email_dict = {
                    'subject': email.subject,
                    'from': email.from_,
                    'to': email.to,
                    'date': email.date,
                    'body': email.body,
                    'snippet': email.snippet or '',
                    'has_attachment': email.has_attachment,
                    'spf_dkim': email.spf_dkim
                }
                
                features = EmailFeatureExtractor.extract_features(email_dict)
                features_df = pd.DataFrame([features])

                combined_text = features_df['combined_text'].astype(str).values

                numeric_feature_names = [
                    'url_count', 'unique_domains_in_urls', 'display_domain_mismatch',
                    'has_html', 'html_ratio', 'num_uppercase_words', 'exclamation_count',
                    'subject_length', 'body_length', 'suspicious_keywords_count'
                ]
                numeric_df = features_df[numeric_feature_names].copy()
                for col in numeric_feature_names:
                    if numeric_df[col].dtype == 'bool':
                        numeric_df[col] = numeric_df[col].astype(int)
                    elif numeric_df[col].dtype == 'object':
                        numeric_df[col] = pd.to_numeric(numeric_df[col], errors='coerce').fillna(0)
                numeric_matrix = numeric_df.values.astype(np.float64)

                if model.tfidf is not None:
                    text_vec = model.tfidf.transform(combined_text)
                    X_combined = hstack([text_vec, numeric_matrix])
                    prediction = model.pipeline.predict(X_combined)[0]
                    probabilities = model.pipeline.predict_proba(X_combined)[0]
                else:
                    prediction = model.pipeline.predict(features_df)[0]
                    probabilities = model.pipeline.predict_proba(features_df)[0]
                confidence = float(max(probabilities))
                
                top_reasons = EmailFeatureExtractor.get_top_reasons(
                    features, prediction, confidence
                )
                
                response_features = {k: v for k, v in features.items() if k != 'combined_text'}
                
                results.append(PredictionResponse(
                    message_id=email.message_id,
                    prediction=prediction,
                    confidence=round(confidence, 4),
                    top_reasons=top_reasons,
                    features=response_features
                ))
            except Exception as e:
                logger.error(f"Error processing email {email.message_id}: {e}")
                # Continue with other emails
                
        return results
        
    except FileNotFoundError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        logger.error(f"Batch prediction error: {e}")
        raise HTTPException(status_code=500, detail=f"Batch prediction failed: {str(e)}")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
