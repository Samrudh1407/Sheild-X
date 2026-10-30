import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.svm import SVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import accuracy_score, f1_score, recall_score, classification_report

def main():
    data = pd.read_csv("phishing.csv").dropna()
    X = data.drop(['class', 'Index', 'id'], axis=1, errors='ignore')
    y = data['class']

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    lr_pipe = Pipeline([
        ('scaler', StandardScaler()),
        ('clf', LogisticRegression(max_iter=1000, random_state=42))
    ])
    rf_clf = RandomForestClassifier(
        n_estimators=200, max_depth=20, random_state=42, n_jobs=-1
    )
    # Uses CalibratedClassifierCV to avoid the Scikit-Learn 1.9+ FutureWarning
    svm_pipe = Pipeline([
        ('scaler', StandardScaler()),
        ('clf', CalibratedClassifierCV(SVC(kernel='rbf', C=2.0, random_state=42)))
    ])

    ensemble_clf = VotingClassifier(
        estimators=[('lr', lr_pipe), ('rf', rf_clf), ('svm', svm_pipe)],
        voting='soft',
        n_jobs=-1
    )

    models = {
        "Logistic Regression": lr_pipe,
        "Random Forest": rf_clf,
        "SVM": svm_pipe,
        "Hybrid Ensemble (RF + SVM + LR)": ensemble_clf
    }

    best_model = None
    best_f1 = 0.0
    best_name = ""
    metrics_summary = {}

    for name, model in models.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        
        acc = accuracy_score(y_test, preds)
        f1_weighted = f1_score(y_test, preds, average='weighted')
        # Specifically track Recall and F1 on the Phishing class (-1)
        phish_recall = recall_score(y_test, preds, pos_label=-1)
        phish_f1 = f1_score(y_test, preds, pos_label=-1)

        metrics_summary[name] = {
            "accuracy": round(acc * 100, 2),
            "f1_score": round(f1_weighted * 100, 2),
            "phishing_recall": round(phish_recall * 100, 2),
            "phishing_f1": round(phish_f1 * 100, 2)
        }
        print(
            f"[{name}] Acc: {acc*100:.2f}% | Weighted F1: {f1_weighted*100:.2f}% "
            f"| Phishing Recall: {phish_recall*100:.2f}%"
        )

        if f1_weighted > best_f1:
            best_f1 = f1_weighted
            best_model = model
            best_name = name

    print(f"\nBest Model Selected: {best_name}")
    print(classification_report(y_test, best_model.predict(X_test)))

    # rf_clf is already fitted from the loop above — no redundant second .fit()
    importances = dict(zip(X.columns.tolist(), rf_clf.feature_importances_.round(4)))

    artifact = {
        "model": best_model,
        "model_name": best_name,
        "feature_names": X.columns.tolist(),
        "feature_importances": importances,
        "metrics_summary": metrics_summary
    }

    # compress=3 keeps the .pkl file compact and fast to load
    joblib.dump(artifact, "phishing_model.pkl", compress=3)
    print("Saved optimized production artifact to 'phishing_model.pkl'")

if __name__ == "__main__":
    main()