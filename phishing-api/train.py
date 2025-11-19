"""
Training script for phishing detection model.
Trains a scikit-learn pipeline and saves artifacts.
"""
import pandas as pd
import numpy as np
import joblib
from pathlib import Path
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score, precision_recall_fscore_support
import logging
from datetime import datetime
from feature_extractor import EmailFeatureExtractor

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def train_model(csv_path: str, output_dir: str = './models'):
    """
    Train phishing detection model from CSV.
    
    Args:
        csv_path: Path to labeled training CSV
        output_dir: Directory to save model artifacts
        
    Returns:
        Dict with training metrics and model metadata
    """
    logger.info(f"Loading training data from {csv_path}")
    
    # Load CSV
    df = pd.read_csv(csv_path)
    
    # Normalize column names
    column_mapping = {
        'Subject': 'subject',
        'From': 'from',
        'To': 'to',
        'Date': 'date',
        'Body': 'body',
        'Snippet': 'snippet',
        'Label': 'label',
        'Class': 'label',
        'Category': 'label',
        'text_combined': 'body',
        'text': 'body'
    }
    df = df.rename(columns=column_mapping)
    
    # Check if this is a simplified format (only body/text and label)
    if 'body' in df.columns and 'label' in df.columns and 'subject' not in df.columns:
        logger.info("Detected simplified CSV format with only text and label")
        df['subject'] = ''
        df['from'] = 'unknown@example.com'
        df['to'] = 'user@example.com'
        df['date'] = ''
        df['snippet'] = ''
    else:
        # Validate required columns for full format
        required_cols = ['subject', 'from', 'body', 'label']
        for col in required_cols:
            if col not in df.columns:
                raise ValueError(f"Missing required column: {col}")
        
        # Fill missing values
        df['to'] = df.get('to', '').fillna('')
        df['date'] = df.get('date', '').fillna('')
        df['snippet'] = df.get('snippet', '').fillna('')
        df['subject'] = df['subject'].fillna('')
        df['body'] = df['body'].fillna('')
    
    # Extract features
    logger.info("Extracting features...")
    features_list = []
    for _, row in df.iterrows():
        email_data = row.to_dict()
        features = EmailFeatureExtractor.extract_features(email_data)
        features_list.append(features)
    
    features_df = pd.DataFrame(features_list)

    # Split into text and numeric feature sets
    text_corpus = features_df['combined_text'].astype(str).values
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
    
    # Convert label to string if numeric (0/1 -> safe/phish)
    labels = df['label'].values
    if pd.api.types.is_numeric_dtype(df['label']):
        logger.info("Converting numeric labels to string labels")
        labels = ['phish' if x == 1 else 'safe' for x in labels]
    else:
        labels = labels.astype(str)
    
    logger.info(f"Dataset size: {len(features_df)} samples")
    logger.info(f"Label distribution:\n{pd.Series(labels).value_counts()}")
    
    # Split data (keep indexes to slice text/numeric arrays)
    X_train_idx, X_test_idx, y_train, y_test = train_test_split(
        np.arange(len(features_df)), labels, test_size=0.2, random_state=42, stratify=labels
    )

    X_train_text = text_corpus[X_train_idx]
    X_test_text = text_corpus[X_test_idx]
    X_train_num = numeric_matrix[X_train_idx]
    X_test_num = numeric_matrix[X_test_idx]
    
    # Create text vectorizer separately (no custom callables inside pipeline)
    logger.info("Vectorizing text features with TF-IDF...")
    tfidf = TfidfVectorizer(max_features=1000, ngram_range=(1, 2), min_df=2)
    X_train_text_vec = tfidf.fit_transform(X_train_text)
    X_test_text_vec = tfidf.transform(X_test_text)

    # Concatenate text and numeric features
    from scipy.sparse import hstack
    X_train_combined = hstack([X_train_text_vec, numeric_matrix[X_train_idx]])
    X_test_combined = hstack([X_test_text_vec, numeric_matrix[X_test_idx]])

    # Classifier
    logger.info("Building classifier...")
    classifier = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        class_weight='balanced'
    )

    # Full pipeline: only uses built-in components (safe to pickle)
    pipeline = Pipeline([
        ('classifier', classifier)
    ])

    # Train model
    logger.info("Training model...")
    pipeline.fit(X_train_combined, y_train)

    # Cross-validation on combined features
    logger.info("Performing cross-validation...")
    cv_scores = cross_val_score(pipeline, X_train_combined, y_train, cv=5, scoring='f1_weighted')

    # Evaluate on test set
    logger.info("Evaluating on test set...")
    y_pred = pipeline.predict(X_test_combined)
    y_pred_proba = pipeline.predict_proba(X_test_combined)
    
    # Calculate metrics
    accuracy = accuracy_score(y_test, y_pred)
    precision, recall, f1, _ = precision_recall_fscore_support(y_test, y_pred, average='weighted')
    
    logger.info(f"\nTest Set Metrics:")
    logger.info(f"Accuracy: {accuracy:.4f}")
    logger.info(f"Precision: {precision:.4f}")
    logger.info(f"Recall: {recall:.4f}")
    logger.info(f"F1-Score: {f1:.4f}")
    logger.info(f"\nCross-validation F1 (mean): {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
    logger.info(f"\n{classification_report(y_test, y_pred)}")
    
    # Save model artifacts
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    model_path = output_path / 'model.joblib'
    metadata_path = output_path / 'metadata.joblib'
    
    logger.info(f"Saving model and vectorizer to {model_path}")
    joblib.dump({'pipeline': pipeline, 'tfidf': tfidf}, model_path)
    
    # Save metadata
    metadata = {
        'training_date': datetime.now().isoformat(),
        'model_version': '1.0.0',
        'training_samples': int(len(X_train_idx)),
        'test_samples': int(len(X_test_idx)),
        'metrics': {
            'accuracy': float(accuracy),
            'precision': float(precision),
            'recall': float(recall),
            'f1_score': float(f1),
            'cv_scores_mean': float(cv_scores.mean()),
            'cv_scores_std': float(cv_scores.std())
        },
        'label_distribution': pd.Series(labels).value_counts().to_dict(),
        'feature_names': list(features_df.columns)
    }
    
    joblib.dump(metadata, metadata_path)
    logger.info(f"Saved metadata to {metadata_path}")
    
    return metadata

if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python train.py <csv_path> [output_dir]")
        sys.exit(1)
    
    csv_path = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else './models'
    
    metadata = train_model(csv_path, output_dir)
    print("\n✅ Training complete!")
    print(f"Model saved to {output_dir}")
    print(f"Accuracy: {metadata['metrics']['accuracy']:.4f}")
    print(f"F1-Score: {metadata['metrics']['f1_score']:.4f}")
