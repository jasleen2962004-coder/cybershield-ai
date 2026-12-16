"""
CyberShield AI - Model Training Script
----------------------------------------
Trains two lightweight, explainable models on the sample dataset:

1. Binary classifier  -> scam (1) vs legitimate (0)
2. Category classifier -> scam category (banking_kyc, lottery, job,
                           investment, tech_support) - trained only on
                           scam rows.

Both use TF-IDF features + a simple linear model (Logistic Regression),
which keeps the pipeline easy to explain in a viva while still being a
genuine, trainable ML pipeline (not a hardcoded if/else).

Run:
    python train_model.py
Produces:
    backend/ml/artifacts/vectorizer.joblib
    backend/ml/artifacts/binary_model.joblib
    backend/ml/artifacts/category_model.joblib
"""
import os
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib
import json
import datetime
import sklearn
from sklearn.pipeline import FeatureUnion
from sklearn.model_selection import StratifiedKFold, cross_validate

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "..", "..", "dataset", "scam_dataset.csv")
ARTIFACT_DIR = os.environ.get("CYBERSHIELD_ARTIFACT_DIR") or os.path.join(BASE_DIR, "artifacts")
os.makedirs(ARTIFACT_DIR, exist_ok=True)


def clean_text(text: str) -> str:
    return str(text).lower().strip()


def main():
    df = pd.read_csv(DATASET_PATH)
    df["text_clean"] = df["text"].apply(clean_text)

    # ---- 1. TF-IDF vectorizer (shared) ----
    # Word n-grams capture phrases ("click here"); character n-grams make the model
    # robust to obfuscation/typos common in scams ("verifiy", "b1ock", "KYC-update").
    vectorizer = FeatureUnion([
        ("word", TfidfVectorizer(max_features=2000, ngram_range=(1, 2), stop_words="english")),
        ("char", TfidfVectorizer(max_features=3000, analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)),
    ])
    X_all = vectorizer.fit_transform(df["text_clean"])

    # ---- 2. Binary scam / not-scam model ----
    y_bin = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X_all, y_bin, test_size=0.25, random_state=42, stratify=y_bin
    )
    binary_model = LogisticRegression(max_iter=1000, class_weight="balanced")
    binary_model.fit(X_train, y_train)

    print("=== Binary Scam Classifier (hold-out split) ===")
    print(classification_report(y_test, binary_model.predict(X_test)))

    # Cross-validation is a more honest estimate than one tiny split.
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_validate(
        LogisticRegression(max_iter=1000, class_weight="balanced"), X_all, y_bin, cv=cv,
        scoring=["accuracy", "precision", "recall", "f1"],
    )
    cv_summary = {k.replace("test_", ""): round(float(v.mean()), 3) for k, v in cv_scores.items() if k.startswith("test_")}
    print("5-fold cross-validation (mean):", cv_summary)

    # ---- 3. Category classifier (scam rows only) ----
    scam_df = df[df["label"] == 1]
    X_scam = vectorizer.transform(scam_df["text_clean"])
    y_cat = scam_df["category"]

    category_model = LogisticRegression(max_iter=1000, class_weight="balanced")
    category_model.fit(X_scam, y_cat)
    print("=== Category Classifier (trained on scam samples) ===")
    print("Categories:", sorted(y_cat.unique()))

    # ---- 4. Persist artifacts ----
    joblib.dump(vectorizer, os.path.join(ARTIFACT_DIR, "vectorizer.joblib"))
    joblib.dump(binary_model, os.path.join(ARTIFACT_DIR, "binary_model.joblib"))
    joblib.dump(category_model, os.path.join(ARTIFACT_DIR, "category_model.joblib"))
    meta = {
        "trained_at": datetime.datetime.utcnow().isoformat() + "Z",
        "trained_rows": int(len(df)),
        "scam_rows": int((df["label"] == 1).sum()),
        "categories": sorted(y_cat.unique().tolist()),
        "cv_5fold_mean": cv_summary,
        "sklearn_version": sklearn.__version__,
        "caveat": "Trained on a very small, hand-written sample dataset. Metrics are indicative only; "
                  "retrain on a larger, properly licensed real-world corpus for production use.",
    }
    with open(os.path.join(ARTIFACT_DIR, "model_meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
    print(f"\nSaved model artifacts to: {ARTIFACT_DIR}")


if __name__ == "__main__":
    main()
