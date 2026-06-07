import pickle
import re
from pathlib import Path
from threading import Lock

from flask import Flask, jsonify, request
from sklearn.metrics.pairwise import cosine_similarity


BASE_DIR = Path(__file__).resolve().parent
ARTIFACT_DIR = BASE_DIR / "artifacts"
MODEL_PATH = ARTIFACT_DIR / "spam_nb_model.pkl"
VECTORIZER_PATH = ARTIFACT_DIR / "tfidf_vectorizer.pkl"

FREQ_NORMALIZER = 10.0
W1 = 0.5
W2 = 0.5
THROTTLE_THRESHOLD = 0.5
BLOCK_THRESHOLD = 0.8
MAX_HISTORY_PER_USER = 50


if not MODEL_PATH.exists() or not VECTORIZER_PATH.exists():
    raise FileNotFoundError("Model or vectorizer not found. Run train_spam_model.py first.")

with open(MODEL_PATH, "rb") as model_file:
    model = pickle.load(model_file)

with open(VECTORIZER_PATH, "rb") as vectorizer_file:
    vectorizer = pickle.load(vectorizer_file)


app = Flask(__name__)

# In-memory user activity store.
user_activity = {}
user_activity_lock = Lock()


def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"[^a-z\s]", "", text)
    return " ".join(text.split())


def calculate_similarity_score(current_vector, previous_vectors):
    if not previous_vectors:
        return 0.0

    similarities = [
        float(cosine_similarity(current_vector, prev_vector)[0][0])
        for prev_vector in previous_vectors
    ]
    return min(max(max(similarities), 0.0), 1.0)


def compute_frequency_score(frequency_count):
    return min(float(frequency_count) / FREQ_NORMALIZER, 1.0)


def compute_risk_score(frequency_score, similarity_score):
    return (frequency_score * W1) + (similarity_score * W2)


def decide_action(risk_score):
    if risk_score > BLOCK_THRESHOLD:
        return "block"
    if risk_score > THROTTLE_THRESHOLD:
        return "throttle"
    return "allow"


def extract_behavior_features(ip, current_vector):
    with user_activity_lock:
        state = user_activity.setdefault(ip, {"count": 0, "vectors": []})
        state["count"] += 1
        frequency_count = state["count"]

        previous_vectors = state["vectors"]
        similarity_score = calculate_similarity_score(current_vector, previous_vectors)

        previous_vectors.append(current_vector)
        if len(previous_vectors) > MAX_HISTORY_PER_USER:
            previous_vectors.pop(0)

    return frequency_count, similarity_score


@app.route("/", methods=["GET"])
def home():
    return jsonify(
        {
            "message": "Spam Detection API with ModelShield++ is running.",
            "endpoints": {
                "health": "GET /health",
                "predict": "POST /predict",
            },
            "sample_request": {"message": "Win free cash now"},
        }
    )


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.get_json(silent=True)
        if data is None:
            return jsonify({"error": "Invalid JSON body."}), 400

        message = data.get("message")
        if not isinstance(message, str):
            return jsonify({"error": "'message' must be a string."}), 400

        message = message.strip()
        if not message:
            return jsonify({"error": "'message' cannot be empty."}), 400

        clean_msg = clean_text(message)
        query_vector = vectorizer.transform([clean_msg])

        ip = request.remote_addr or "unknown"
        frequency_count, similarity_score = extract_behavior_features(ip, query_vector)

        frequency_score = compute_frequency_score(frequency_count)
        risk_score = compute_risk_score(frequency_score, similarity_score)
        action = decide_action(risk_score)

        response_payload = {
            "message": message,
            "risk_score": round(risk_score, 4),
            "action": action,
            "similarity_score": round(similarity_score, 4),
            "frequency_count": frequency_count,
        }

        if action == "block":
            return jsonify(response_payload), 403

        prediction = model.predict(query_vector)[0]
        response_payload["prediction"] = "Spam" if prediction == 1 else "Ham"

        return jsonify(response_payload), 200

    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)