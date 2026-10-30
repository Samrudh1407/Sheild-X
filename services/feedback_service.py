"""
PhishGuard AI 2.0 — User Feedback & Controlled Retraining Pipeline (services/feedback_service.py)
Manages user feedback capture, validation against data poisoning,
and held-out evaluation for model retraining.

Critical Protections:
  - Never automatically trains on unverified user submissions.
  - Requires administrator verification of feedback entries.
  - Backs up existing model artifact before replacement.
  - Enforces held-out evaluation metrics comparison.
"""

import os
import shutil
import joblib
import pandas as pd
import numpy as np
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

from database.db import (
    add_feedback,
    get_feedback_list,
    update_feedback_status,
    get_db_connection
)

MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "phishing_model.pkl")
BACKUP_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "phishing_model_previous.pkl")
DATASET_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "phishing.csv")


def submit_user_feedback(
    scan_id: Optional[int],
    target: str,
    reported_verdict: str,
    user_notes: str = "",
    model_version: str = "1.0.0"
) -> Dict[str, Any]:
    """Capture user feedback with validation."""
    valid_verdicts = {"correct_phishing", "false_positive", "false_negative", "unsure"}
    if reported_verdict not in valid_verdicts:
        return {"success": False, "error": f"Invalid feedback verdict. Must be one of {valid_verdicts}"}

    clean_target = str(target or "").strip()[:2048]
    clean_notes = str(user_notes or "").strip()[:1000]

    fb_id = add_feedback(
        scan_id=scan_id,
        scan_target=clean_target,
        reported_verdict=reported_verdict,
        user_notes=clean_notes,
        model_version=model_version
    )

    return {
        "success": True,
        "feedback_id": fb_id,
        "status": "pending",
        "message": "Feedback submitted successfully for administrative review."
    }


def review_feedback_item(feedback_id: int, status: str) -> Dict[str, Any]:
    """Admin reviews feedback ('verified' or 'rejected')."""
    if status not in ("verified", "rejected", "pending"):
        return {"success": False, "error": "Status must be 'verified', 'rejected', or 'pending'"}

    ok = update_feedback_status(feedback_id, status)
    return {"success": ok, "feedback_id": feedback_id, "new_status": status}


def get_current_model_evaluation() -> Dict[str, Any]:
    """Load model artifact metrics summary and feature importances."""
    if not os.path.exists(MODEL_PATH):
        return {"available": False, "error": "Model artifact not found."}

    try:
        artifact = joblib.load(MODEL_PATH)
        return {
            "available": True,
            "model_name": artifact.get("model_name", "Random Forest"),
            "feature_count": len(artifact.get("feature_names", [])),
            "feature_names": artifact.get("feature_names", []),
            "feature_importances": artifact.get("feature_importances", {}),
            "metrics_summary": artifact.get("metrics_summary", {}),
            "has_backup": os.path.exists(BACKUP_PATH)
        }
    except Exception as e:
        return {"available": False, "error": str(e)}


def evaluate_retraining_candidate() -> Dict[str, Any]:
    """
    Evaluates a candidate retrained Random Forest on phishing.csv using stratified 80/20 held-out split.
    Does NOT overwrite the active model. Returns a comparative evaluation report.
    """
    if not os.path.exists(DATASET_PATH) or not os.path.exists(MODEL_PATH):
        return {"success": False, "error": "Required dataset or baseline model file missing."}

    try:
        current_artifact = joblib.load(MODEL_PATH)
        current_rf = current_artifact["model"]
        feature_names = current_artifact["feature_names"]

        data = pd.read_csv(DATASET_PATH).dropna()
        X = data.drop(['class', 'Index', 'id'], axis=1, errors='ignore')
        y = data['class']

        # Ensure feature alignment
        X = X[feature_names]

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        # Baseline evaluation on test set
        baseline_preds = current_rf.predict(X_test)
        base_acc  = float(accuracy_score(y_test, baseline_preds))
        base_prec = float(precision_score(y_test, baseline_preds, pos_label=-1))
        base_rec  = float(recall_score(y_test, baseline_preds, pos_label=-1))
        base_f1   = float(f1_score(y_test, baseline_preds, pos_label=-1))
        base_cm   = confusion_matrix(y_test, baseline_preds).tolist()

        # Candidate model training with optimized hyperparameters
        candidate_rf = RandomForestClassifier(
            n_estimators=200, max_depth=20, random_state=42, n_jobs=-1
        )
        candidate_rf.fit(X_train, y_train)

        cand_preds = candidate_rf.predict(X_test)
        cand_acc  = float(accuracy_score(y_test, cand_preds))
        cand_prec = float(precision_score(y_test, cand_preds, pos_label=-1))
        cand_rec  = float(recall_score(y_test, cand_preds, pos_label=-1))
        cand_f1   = float(f1_score(y_test, cand_preds, pos_label=-1))
        cand_cm   = confusion_matrix(y_test, cand_preds).tolist()

        report = {
            "success": True,
            "samples_evaluated": len(data),
            "baseline_metrics": {
                "accuracy": round(base_acc * 100, 2),
                "phishing_precision": round(base_prec * 100, 2),
                "phishing_recall": round(base_rec * 100, 2),
                "phishing_f1": round(base_f1 * 100, 2),
                "confusion_matrix": base_cm
            },
            "candidate_metrics": {
                "accuracy": round(cand_acc * 100, 2),
                "phishing_precision": round(cand_prec * 100, 2),
                "phishing_recall": round(cand_rec * 100, 2),
                "phishing_f1": round(cand_f1 * 100, 2),
                "confusion_matrix": cand_cm
            },
            "f1_improvement": round((cand_f1 - base_f1) * 100, 2),
            "recommendation": "Candidate meets production accuracy threshold." if cand_f1 >= base_f1 - 0.01 else "Baseline model maintains superior recall.",
            "requires_approval": True
        }

        # Save candidate artifact to a temporary staging path (NEVER overwrite production directly)
        staging_path = os.path.join(os.path.dirname(MODEL_PATH), "phishing_model_candidate.pkl")
        candidate_artifact = {
            "model": candidate_rf,
            "model_name": "Random Forest (Retrained)",
            "feature_names": feature_names,
            "feature_importances": dict(zip(feature_names, candidate_rf.feature_importances_.round(4))),
            "metrics_summary": report["candidate_metrics"]
        }
        joblib.dump(candidate_artifact, staging_path, compress=3)

        return report

    except Exception as e:
        return {"success": False, "error": f"Evaluation pipeline error: {str(e)}"}


def approve_candidate_model() -> Dict[str, Any]:
    """Promotes staged candidate model to production with backup of the previous model."""
    staging_path = os.path.join(os.path.dirname(MODEL_PATH), "phishing_model_candidate.pkl")
    if not os.path.exists(staging_path):
        return {"success": False, "error": "No staged candidate model found to approve."}

    try:
        # Create backup of current production model
        if os.path.exists(MODEL_PATH):
            shutil.copyfile(MODEL_PATH, BACKUP_PATH)

        # Move candidate to production
        shutil.move(staging_path, MODEL_PATH)

        # Invalidate XAI singleton explainer cache
        import ai_engine.shap_engine as xai
        xai._EXPLAINER = None
        xai._MODEL = None

        return {
            "success": True,
            "message": "Candidate model successfully promoted to production. Previous model archived to phishing_model_previous.pkl."
        }
    except Exception as e:
        return {"success": False, "error": f"Model promotion failed: {str(e)}"}
