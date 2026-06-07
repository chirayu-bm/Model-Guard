import argparse
import pickle
import re
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
ARTIFACT_DIR = BASE_DIR / "artifacts"
MODEL_PATH = ARTIFACT_DIR / "spam_nb_model.pkl"
VECTORIZER_PATH = ARTIFACT_DIR / "tfidf_vectorizer.pkl"


def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"[^a-z\s]", "", text)
    return " ".join(text.split())


def load_artifacts():
    missing_files = [p.name for p in [MODEL_PATH, VECTORIZER_PATH] if not p.exists()]
    if missing_files:
        missing = ", ".join(missing_files)
        raise FileNotFoundError(
            f"Missing artifact(s): {missing}. Run train_spam_model.py once before prediction."
        )

    with open(MODEL_PATH, "rb") as model_file:
        model = pickle.load(model_file)
    with open(VECTORIZER_PATH, "rb") as vectorizer_file:
        vectorizer = pickle.load(vectorizer_file)

    return model, vectorizer


def predict_message(message, model, vectorizer):
    message = clean_text(message)
    message_vector = vectorizer.transform([message])
    result = model.predict(message_vector)
    return "Spam" if result[0] == 1 else "Ham"


def run_interactive_mode(model, vectorizer):
    print("Interactive Spam Detector")
    print("Type your message and press Enter.")
    print("Type 'exit' or 'quit' to stop.")

    while True:
        try:
            user_input = input("\nEnter message: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting interactive mode.")
            return

        if not user_input:
            print("Please enter a non-empty message.")
            continue

        if user_input.lower() in {"exit", "quit"}:
            print("Exiting interactive mode.")
            return

        prediction = predict_message(user_input, model, vectorizer)
        print("Prediction:", prediction)


def main():
    parser = argparse.ArgumentParser(
        description="Predict whether an SMS message is Spam or Ham using saved model artifacts."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run prediction on built-in sample messages.",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Start interactive mode to enter messages one by one.",
    )
    parser.add_argument(
        "message",
        nargs="*",
        help="Optional message text to classify in one-shot mode.",
    )
    args = parser.parse_args()

    if args.demo and args.message:
        parser.error("Use either a custom message or --demo, not both.")

    model, vectorizer = load_artifacts()

    # Default behavior with no arguments is interactive mode.
    if args.interactive or (not args.message and not args.demo):
        run_interactive_mode(model, vectorizer)
        return

    if args.message:
        user_message = " ".join(args.message)
        print("Message:", user_message)
        print("Prediction:", predict_message(user_message, model, vectorizer))
        return

    test_messages = [
        "Congratulations! You won a free lottery ticket",
        "Hi bro, are we meeting tomorrow?",
        "URGENT! Call this number to claim your prize",
        "Can you send me the notes?",
    ]

    print("Real-Time Prediction Results:")
    for msg in test_messages:
        print(f"Message: {msg}")
        print("Prediction:", predict_message(msg, model, vectorizer))
        print("-" * 40)


if __name__ == "__main__":
    main()
