from __future__ import annotations

from collections import Counter
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import pickle
import random
import re
import sqlite3
import string
import time

import pandas as pd
from flask import Flask, jsonify, render_template, request, send_file
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "securepassx.db"
WORDLIST_PATH = BASE_DIR / "wordlist.txt"
MODEL_PATH = BASE_DIR / "password_strength_model.pkl"
SCALER_PATH = BASE_DIR / "scaler.pkl"
DATASET_PATH = BASE_DIR / "database" / "synthetic_password_dataset_noisy.csv"
REPORTS_DIR = BASE_DIR / "static" / "reports"

PASSWORD_CLASSES = ["Weak", "Moderate", "Strong"]
COMMON_ATTACK_ROOTS = [
    "password",
    "admin",
    "welcome",
    "india",
    "qwerty",
    "secure",
    "login",
    "shadow",
    "dragon",
    "cyber",
    "matrix",
    "vault",
]
FEATURE_COLUMNS = [
    "length",
    "uppercase_count",
    "lowercase_count",
    "digit_count",
    "symbol_count",
    "entropy",
    "dictionary_word",
    "sequential_pattern",
    "repeated_pattern",
    "year_pattern",
    "keyboard_pattern",
]
COMMON_PATTERNS = {
    "password",
    "admin",
    "welcome",
    "india",
    "qwerty",
    "letmein",
    "secure",
    "login",
    "dragon",
    "monkey",
    "shadow",
    "user",
}
KEYBOARD_SEQUENCES = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
]
YEAR_PATTERN = re.compile(r"(19\d{2}|20\d{2})")
REPEATED_PATTERN = re.compile(r"(.)\1{2,}")
SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?/"
MODEL_STATE: dict[str, object] = {}


def get_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def ensure_database() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)

    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password TEXT,
                strength TEXT,
                ml_prediction TEXT,
                entropy REAL,
                security_score INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS attack_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_hash TEXT,
                attack_type TEXT,
                generated_candidates TEXT,
                result TEXT,
                cracked_password TEXT,
                time_taken REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entropy REAL,
                rule_score REAL,
                ml_score REAL,
                recommendation TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                file_path TEXT
            )
            """
        )

        ensure_column(cursor, "users", "ml_prediction", "TEXT")
        ensure_column(cursor, "users", "security_score", "INTEGER")
        ensure_column(cursor, "attack_logs", "target_hash", "TEXT")
        ensure_column(cursor, "attack_logs", "generated_candidates", "TEXT")
        ensure_column(cursor, "attack_logs", "time_taken", "REAL")
        ensure_column(cursor, "reports", "entropy", "REAL")
        ensure_column(cursor, "reports", "rule_score", "REAL")
        ensure_column(cursor, "reports", "ml_score", "REAL")
        ensure_column(cursor, "reports", "recommendation", "TEXT")
        ensure_column(cursor, "reports", "file_path", "TEXT")
        ensure_column(cursor, "reports", "created_at", "TIMESTAMP")
        connection.commit()


def ensure_column(cursor: sqlite3.Cursor, table: str, column: str, ddl: str) -> None:
    columns = {row["name"] for row in cursor.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in columns:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def load_wordlist() -> list[str]:
    with open(WORDLIST_PATH, "r", encoding="utf-8") as file:
        words = [line.strip() for line in file if line.strip()]
    merged = sorted(set(words) | COMMON_PATTERNS)
    return merged


def calculate_charset_size(password: str) -> int:
    size = 0
    if any(character.islower() for character in password):
        size += 26
    if any(character.isupper() for character in password):
        size += 26
    if any(character.isdigit() for character in password):
        size += 10
    if any(character in string.punctuation for character in password):
        size += 32
    return max(size, 1)


def calculate_entropy(password: str) -> float:
    if not password:
        return 0.0
    return round(len(password) * math.log2(calculate_charset_size(password)), 2)


def has_dictionary_word(password: str, words: set[str] | None = None) -> bool:
    lexicon = words if words is not None else set(load_wordlist())
    lowered = password.lower()
    return any(word in lowered for word in lexicon if len(word) >= 3)


def has_sequential_pattern(password: str) -> bool:
    lowered = password.lower()
    sequences = [
        string.ascii_lowercase,
        string.digits,
        string.ascii_lowercase[::-1],
        string.digits[::-1],
    ]
    for sequence in sequences:
        for index in range(len(sequence) - 2):
            if sequence[index : index + 3] in lowered:
                return True
    return False


def has_keyboard_pattern(password: str) -> bool:
    lowered = password.lower()
    return any(chunk in lowered for chunk in KEYBOARD_SEQUENCES for chunk in build_sequence_slices(chunk))


def build_sequence_slices(sequence: str) -> list[str]:
    return [sequence[index : index + 3] for index in range(len(sequence) - 2)]


def has_repeated_pattern(password: str) -> bool:
    return bool(REPEATED_PATTERN.search(password))


def has_year_pattern(password: str) -> bool:
    return bool(YEAR_PATTERN.search(password))


def extract_features(password: str, lexicon: set[str] | None = None) -> dict[str, int | float | bool]:
    feature_map = {
        "length": len(password),
        "uppercase_count": sum(character.isupper() for character in password),
        "lowercase_count": sum(character.islower() for character in password),
        "digit_count": sum(character.isdigit() for character in password),
        "symbol_count": sum(character in string.punctuation for character in password),
        "entropy": calculate_entropy(password),
        "dictionary_word": has_dictionary_word(password, lexicon),
        "sequential_pattern": has_sequential_pattern(password),
        "repeated_pattern": has_repeated_pattern(password),
        "year_pattern": has_year_pattern(password),
        "keyboard_pattern": has_keyboard_pattern(password),
    }
    return feature_map


def estimate_crack_time(entropy: float) -> tuple[float, str]:
    if entropy <= 0:
        return 0.0, "Instantly"
    seconds = (2**entropy) / 1_000_000_000
    return seconds, humanize_duration(seconds)


def humanize_duration(seconds: float) -> str:
    if seconds < 0.001:
        return "Instantly"
    units = [
        ("years", 60 * 60 * 24 * 365),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for label, unit_seconds in units:
        if seconds >= unit_seconds:
            return f"{seconds / unit_seconds:,.2f} {label}"
    return f"{seconds * 1000:,.2f} ms"


def rule_based_analysis(features: dict[str, int | float | bool]) -> dict[str, object]:
    length = int(features["length"])
    complexity_types = sum(
        [
            int(features["uppercase_count"] > 0),
            int(features["lowercase_count"] > 0),
            int(features["digit_count"] > 0),
            int(features["symbol_count"] > 0),
        ]
    )

    length_score = min(20, max(0, round((length / 16) * 20)))
    complexity_score = min(20, complexity_types * 5)
    entropy_score = min(20, round((float(features["entropy"]) / 80) * 20))

    pattern_penalty = (
        int(features["sequential_pattern"]) * 6
        + int(features["repeated_pattern"]) * 5
        + int(features["year_pattern"]) * 4
        + int(features["keyboard_pattern"]) * 5
    )
    pattern_risk = max(0, 20 - pattern_penalty)
    dictionary_risk = 4 if features["dictionary_word"] else 20

    total_score = max(
        0,
        min(100, length_score + complexity_score + entropy_score + pattern_risk + dictionary_risk),
    )

    if total_score <= 30:
        strength = "Weak"
    elif total_score <= 60:
        strength = "Moderate"
    elif total_score <= 80:
        strength = "Strong"
    else:
        strength = "Very Strong"

    crack_seconds, crack_display = estimate_crack_time(float(features["entropy"]))
    return {
        "score_breakdown": {
            "length_score": length_score,
            "complexity_score": complexity_score,
            "entropy_score": entropy_score,
            "pattern_risk": pattern_risk,
            "dictionary_risk": dictionary_risk,
        },
        "security_score": total_score,
        "strength": strength,
        "estimated_crack_time_seconds": crack_seconds,
        "estimated_crack_time": crack_display,
    }


def generate_recommendations(features: dict[str, int | float | bool]) -> list[str]:
    recommendations: list[str] = []
    if int(features["length"]) < 12:
        recommendations.append("Increase length to at least 12 characters.")
    if features["dictionary_word"]:
        recommendations.append("Avoid dictionary words and common base terms.")
    if int(features["symbol_count"]) == 0:
        recommendations.append("Add symbols to expand the character set.")
    if int(features["digit_count"]) > 0 and features["year_pattern"]:
        recommendations.append("Avoid predictable years and obvious numeric suffixes.")
    if features["keyboard_pattern"] or features["sequential_pattern"]:
        recommendations.append("Remove keyboard walks and sequential runs like qwerty or 123.")
    if features["repeated_pattern"]:
        recommendations.append("Reduce repeated characters and use more variation.")
    if int(features["uppercase_count"]) == 0 or int(features["lowercase_count"]) == 0:
        recommendations.append("Mix uppercase and lowercase characters.")
    if not recommendations:
        recommendations.append("This password already demonstrates strong defensive characteristics.")
    recommendations.append("Use a passphrase or password manager for stronger memorability and uniqueness.")
    return recommendations


def build_synthetic_dataset() -> pd.DataFrame:
    lexicon = set(load_wordlist())
    weak_seeds = ["password", "admin", "welcome", "india", "qwerty", "login", "monkey", "dragon"]
    moderate_seeds = ["Welcome", "India", "Secure", "Pass", "Cyber", "Shield", "Matrix", "Orbit"]
    rng = random.Random(42)
    records: list[dict[str, object]] = []

    def add_record(password: str, label: str) -> None:
        row = {"password": password}
        row.update(extract_features(password, lexicon))
        row["label"] = label
        records.append(row)

    for index in range(700):
        base = weak_seeds[index % len(weak_seeds)]
        weak_options = [
            base,
            f"{base}{rng.choice(['123', '1234', '2024', '2025', '1'])}",
            f"{base}{rng.choice(['!', '@', '#'])}",
            f"{base.capitalize()}{rng.choice(['123', '2025'])}",
        ]
        add_record(weak_options[index % len(weak_options)], "Weak")

    for index in range(700):
        base = moderate_seeds[index % len(moderate_seeds)]
        moderate_password = rng.choice(
            [
                f"{base}@{rng.randint(10, 99)}",
                f"{base}#{rng.choice(['2024', '2025', '2026'])}",
                f"{base}{rng.randint(100, 999)}!",
                f"{base}@Word{rng.randint(1, 9)}",
            ]
        )
        add_record(moderate_password, "Moderate")

    strong_chars = string.ascii_letters + string.digits + SYMBOLS
    for _ in range(600):
        while True:
            length = rng.randint(12, 16)
            password = "".join(rng.choice(strong_chars) for _ in range(length))
            features = extract_features(password, lexicon)
            if (
                features["uppercase_count"] > 0
                and features["lowercase_count"] > 0
                and features["digit_count"] > 0
                and features["symbol_count"] > 0
                and not features["dictionary_word"]
                and not features["sequential_pattern"]
                and not features["keyboard_pattern"]
            ):
                add_record(password, "Strong")
                break

    dataset = pd.DataFrame(records)
    dataset = dataset[["password", *FEATURE_COLUMNS, "label"]]
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(DATASET_PATH, index=False)
    return dataset


def train_ml_model(force: bool = False) -> dict[str, object]:
    if not force and MODEL_STATE:
        return MODEL_STATE
    if not DATASET_PATH.exists() or force:
        dataset = build_synthetic_dataset()
    else:
        dataset = pd.read_csv(DATASET_PATH)

    x = dataset[FEATURE_COLUMNS].astype(float)
    y = dataset["label"]

    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    scaler = StandardScaler()
    x_train_scaled = scaler.fit_transform(x_train)
    x_test_scaled = scaler.transform(x_test)

    model = RandomForestClassifier(n_estimators=250, random_state=42, class_weight="balanced")
    model.fit(x_train_scaled, y_train)

    predictions = model.predict(x_test_scaled)
    accuracy = accuracy_score(y_test, predictions)

    with open(MODEL_PATH, "wb") as model_file:
        pickle.dump(model, model_file)
    with open(SCALER_PATH, "wb") as scaler_file:
        pickle.dump(scaler, scaler_file)

    MODEL_STATE.clear()
    MODEL_STATE.update(
        {
            "model": model,
            "scaler": scaler,
            "accuracy": round(float(accuracy) * 100, 2),
            "trained_at": datetime.now(),
            "dataset_size": len(dataset),
            "distribution": dataset["label"].value_counts().to_dict(),
        }
    )
    return MODEL_STATE


def get_model_state() -> dict[str, object]:
    if MODEL_STATE:
        return MODEL_STATE
    if MODEL_PATH.exists() and SCALER_PATH.exists():
        with open(MODEL_PATH, "rb") as model_file:
            model = pickle.load(model_file)
        with open(SCALER_PATH, "rb") as scaler_file:
            scaler = pickle.load(scaler_file)
        dataset_size = 2000 if DATASET_PATH.exists() else 0
        MODEL_STATE.update(
            {
                "model": model,
                "scaler": scaler,
                "accuracy": None,
                "trained_at": datetime.fromtimestamp(MODEL_PATH.stat().st_mtime),
                "dataset_size": dataset_size,
                "distribution": {"Weak": 700, "Moderate": 700, "Strong": 600},
            }
        )
        return MODEL_STATE
    return train_ml_model(force=True)


def ml_predict_password(features: dict[str, int | float | bool]) -> dict[str, object]:
    model_state = get_model_state()
    model = model_state["model"]
    scaler = model_state["scaler"]
    frame = pd.DataFrame([[float(features[column]) for column in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)
    scaled = scaler.transform(frame)
    probabilities = model.predict_proba(scaled)[0]
    prediction = model.predict(scaled)[0]
    probability_map = {
        label: round(float(probability) * 100, 2)
        for label, probability in zip(model.classes_, probabilities)
    }
    for label in PASSWORD_CLASSES:
        probability_map.setdefault(label, 0.0)
    return {
        "prediction": prediction,
        "probabilities": probability_map,
        "accuracy": model_state["accuracy"],
        "trained_at": model_state["trained_at"].strftime("%d %b %Y, %H:%M:%S"),
    }


def create_sha256_visualization(text: str) -> dict[str, object]:
    ascii_values = [{"character": char, "ascii": ord(char)} for char in text]
    binary_values = [{"character": char, "binary": format(ord(char), "08b")} for char in text]
    original_binary = "".join(format(ord(char), "08b") for char in text)
    original_length = len(original_binary)
    padded_binary = original_binary + "1"
    while (len(padded_binary) + 64) % 512 != 0:
        padded_binary += "0"
    padded_binary += format(original_length, "064b")
    blocks = [padded_binary[index : index + 512] for index in range(0, len(padded_binary), 512)]
    rounds = [
        {
            "round": round_number,
            "message_word": f"W{(round_number - 1) % 16:02d}",
            "operation": "Mix choice, majority, sigma, and constants into the state registers.",
        }
        for round_number in range(1, 65)
    ]
    digest = hashlib.sha256(text.encode()).hexdigest()

    return {
        "input_password": text,
        "ascii_values": ascii_values,
        "binary_values": binary_values,
        "padding": {
            "original_bits": original_binary,
            "message_length_bits": original_length,
            "padded_length_bits": len(padded_binary),
            "length_suffix": format(original_length, "064b"),
        },
        "blocks": blocks,
        "rounds": rounds,
        "final_hash": digest,
    }


def generate_hashes(text: str) -> dict[str, dict[str, object]]:
    hashes = {
        "MD5": hashlib.md5(text.encode()).hexdigest(),
        "SHA-1": hashlib.sha1(text.encode()).hexdigest(),
        "SHA-256": hashlib.sha256(text.encode()).hexdigest(),
    }
    return {
        name: {"value": value, "length": len(value)}
        for name, value in hashes.items()
    }


def detect_pattern_family(password: str) -> str:
    if re.search(r"[A-Za-z]+20\d{2}", password):
        return "Name + Year"
    if has_dictionary_word(password) and any(char.isdigit() for char in password):
        return "DictionaryWord + Digits"
    if re.search(r"[A-Za-z]+[^A-Za-z0-9]+", password):
        return "Word + Symbol"
    return "General Variation"


def build_subset_tokens(word: str) -> list[str]:
    cleaned = re.sub(r"[^A-Za-z]", "", word)
    if len(cleaned) < 3:
        return []
    tokens = {cleaned, cleaned.capitalize(), cleaned.lower()}
    max_window = min(len(cleaned), 6)
    for size in range(3, max_window + 1):
        tokens.add(cleaned[:size])
        tokens.add(cleaned[-size:])
    return list(tokens)


def build_permutation_candidates(source_words: list[str], pattern_type: str) -> list[str]:
    bounded_words = [word for word in source_words if re.search(r"[A-Za-z]{3,}", word)][:12]
    tokens: list[str] = []
    root_candidates: list[str] = []

    for word in bounded_words:
        cleaned = re.sub(r"[^A-Za-z]", "", word)
        if len(cleaned) < 3:
            continue
        base = cleaned.capitalize()
        root_candidates.extend([cleaned.lower(), base, cleaned.upper()])

        if pattern_type == "Name + Year":
            root_candidates.extend([f"{base}2024", f"{base}2025", f"{base}2026", f"{base}123", f"{base}@23"])
        elif pattern_type == "DictionaryWord + Digits":
            root_candidates.extend([f"{base}12", f"{base}23", f"{base}123", f"{base}@123", f"{base}#2025"])
        elif pattern_type == "Word + Symbol":
            root_candidates.extend([f"{base}!", f"{base}@123", f"@{base}", f"{base}#2025"])
        else:
            root_candidates.extend([f"{base}123", f"{base}2025", f"{base}!"])

    for word in bounded_words:
        tokens.extend(build_subset_tokens(word))

    unique_tokens = list(dict.fromkeys(tokens))[:20]
    years = ["2024", "2025", "2026"]
    symbols = ["!", "@", "#", "$"]
    digit_chunks = ["12", "23", "123", "321"]
    candidates: list[str] = []

    candidates.extend(root_candidates)

    for token in unique_tokens:
        candidates.extend(
            [
                token,
                token.capitalize(),
                token.lower(),
                token.upper(),
            ]
        )

    pair_limit = min(10, len(unique_tokens))
    for left_index in range(pair_limit):
        for right_index in range(pair_limit):
            if left_index == right_index:
                continue
            left = unique_tokens[left_index].capitalize()
            right = unique_tokens[right_index].lower()
            candidates.append(f"{left}{right}")
            candidates.append(f"{left}{right[:3]}")

    if pattern_type == "Name + Year":
        for token in unique_tokens[:12]:
            base = token.capitalize()
            for year in years:
                candidates.append(f"{base}{year}")
                candidates.append(f"{base}@{year[-2:]}")
            candidates.append(f"{base}123")
    elif pattern_type == "DictionaryWord + Digits":
        for token in unique_tokens[:12]:
            base = token.capitalize()
            for digits in digit_chunks:
                candidates.append(f"{base}{digits}")
                candidates.append(f"{base}@{digits}")
            candidates.append(f"{base}#2025")
    elif pattern_type == "Word + Symbol":
        for token in unique_tokens[:12]:
            base = token.capitalize()
            for symbol in symbols:
                candidates.append(f"{base}{symbol}")
                candidates.append(f"{base}{symbol}123")
                candidates.append(f"{symbol}{base}")
    else:
        for token in unique_tokens[:12]:
            base = token.capitalize()
            candidates.extend([f"{base}123", f"{base}@2025", f"{base}!"])

    return list(dict.fromkeys(filter(None, candidates)))[:160]


def generate_smart_attack_candidates(password: str) -> dict[str, object]:
    letters = "".join(character for character in password if character.isalpha()) or "Password"
    digits = "".join(character for character in password if character.isdigit())
    symbol = next((character for character in password if character in string.punctuation), "!")
    pattern_type = detect_pattern_family(password)
    candidates: list[str] = []

    if pattern_type == "Name + Year":
        base = letters.capitalize()
        candidates = [
            f"{base}123",
            f"{base}@123",
            f"{base}2024",
            f"{base}2025",
            f"{base}2026",
            f"{base}#",
            f"{base}!23",
        ]
    elif pattern_type == "DictionaryWord + Digits":
        base = letters.capitalize()
        year = digits[-4:] if len(digits) >= 4 else "2025"
        candidates = [
            f"{base}@123",
            f"{base}{digits or '123'}",
            f"{base}{digits[::-1] or '321'}",
            f"{base}{year}",
            f"{base}#2025",
            f"{base}!",
            f"{base}@{digits[-2:]}" if digits else f"{base}@23",
        ]
    elif pattern_type == "Word + Symbol":
        base = letters.capitalize()
        candidates = [
            f"{base}{symbol}123",
            f"{base}{symbol}2025",
            f"{symbol}{base}",
            f"{base}{symbol}{base[-2:]}",
            f"{base}2026{symbol}",
            f"{base}{symbol}{digits}" if digits else f"{base}{symbol}23",
        ]
    else:
        base = letters.capitalize()
        candidates = [
            f"{base}123",
            f"{base}2025",
            f"{base}!23",
            f"{base}@2026",
            f"{base}{symbol}",
            f"{base}{symbol}{digits}" if digits else f"{base}{symbol}1",
        ]

    if digits:
        candidates.extend(
            [
                f"{letters}{digits}",
                f"{letters.capitalize()}{digits}",
                f"{letters.lower()}{digits}",
            ]
        )
    if symbol:
        candidates.extend(
            [
                f"{letters}{symbol}",
                f"{letters.capitalize()}{symbol}",
                f"{symbol}{letters.capitalize()}",
            ]
        )

    deduped = [candidate for candidate in dict.fromkeys(candidates) if candidate != password]
    return {
        "pattern_type": pattern_type,
        "base_token": letters,
        "candidates": deduped,
    }


def detect_hash_algorithm(target_hash: str) -> str | None:
    normalized = target_hash.lower()
    if re.fullmatch(r"[0-9a-f]{32}", normalized):
        return "MD5"
    if re.fullmatch(r"[0-9a-f]{40}", normalized):
        return "SHA-1"
    if re.fullmatch(r"[0-9a-f]{64}", normalized):
        return "SHA-256"
    return None


def hash_value(value: str, algorithm: str) -> str:
    if algorithm == "MD5":
        return hashlib.md5(value.encode()).hexdigest()
    if algorithm == "SHA-1":
        return hashlib.sha1(value.encode()).hexdigest()
    return hashlib.sha256(value.encode()).hexdigest()


def run_hash_cracking_demo(target_hash: str, seed_password: str = "") -> dict[str, object]:
    algorithm = detect_hash_algorithm(target_hash)
    if not algorithm:
        raise ValueError("Only valid MD5, SHA-1, or SHA-256 hashes are supported.")

    wordlist = load_wordlist()
    dictionary_candidates = wordlist[:20]
    smart_bundle = generate_smart_attack_candidates(seed_password or "Password123")
    generated_candidates = smart_bundle["candidates"]
    permutation_candidates = build_permutation_candidates(generated_candidates, smart_bundle["pattern_type"])
    candidate_pool = list(dict.fromkeys(dictionary_candidates + generated_candidates + permutation_candidates))
    console: list[str] = []
    started_at = time.perf_counter()
    attack_type = "Dictionary + Smart Attack Generator"
    cracked_password = None
    phase_match = None

    console.append("Phase 1: Dictionary Attack")
    for candidate in dictionary_candidates:
        console.append(f"Trying: {candidate}")
        if hash_value(candidate, algorithm) == target_hash:
            cracked_password = candidate
            phase_match = "Dictionary Attack"
            break

    if cracked_password is None:
        console.append("Result: No Match")
        console.append("Phase 2: Smart Attack Generator")
        console.extend([f"Generated candidate: {candidate}" for candidate in generated_candidates])
        console.append("Phase 3: Candidate Permutations")
        console.extend([f"Permutation candidate: {candidate}" for candidate in permutation_candidates[:40]])
        if len(permutation_candidates) > 40:
            console.append(f"... {len(permutation_candidates) - 40} more permutation candidates prepared")
        console.append("Phase 4: Hash Generation")
        for candidate in candidate_pool:
            digest = hash_value(candidate, algorithm)
            console.append(f"{candidate} -> {digest}")
            console.append("Phase 5: Hash Comparison")
            console.append(f"{digest} vs {target_hash}")
            if digest == target_hash:
                cracked_password = candidate
                phase_match = "Smart Attack Generator + Permutation Attack"
                break

    duration = time.perf_counter() - started_at
    success = cracked_password is not None
    explanation = {
        "why_cracked": (
            "The password matched either a common dictionary entry or a predictable mutation generated from the seed pattern."
            if success
            else "The bounded classroom demo did not find a predictable match."
        ),
        "detected_pattern": smart_bundle["pattern_type"],
        "dictionary_word_usage": has_dictionary_word(seed_password) if seed_password else None,
        "predictable_suffix": bool(re.search(r"(\d{2,4}|[!@#]+)$", seed_password)) if seed_password else None,
        "security_recommendations": generate_recommendations(extract_features(seed_password or "Password123")),
    }

    result = {
        "algorithm": algorithm,
        "status": "CRACKED" if success else "NOT FOUND",
        "attack_type": phase_match or attack_type,
        "recovered_password": cracked_password,
        "time_taken": round(duration, 4),
        "time_taken_display": humanize_duration(duration),
        "generated_candidates": generated_candidates,
        "permutation_candidates": permutation_candidates,
        "console": console,
        "explanation": explanation,
    }
    log_attack(target_hash, result)
    return result


def log_attack(target_hash: str, result: dict[str, object]) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO attack_logs
            (target_hash, attack_type, generated_candidates, result, cracked_password, time_taken, created_at)
            VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """,
            (
                target_hash,
                str(result["attack_type"]),
                json.dumps(result["generated_candidates"]),
                str(result["status"]),
                result["recovered_password"],
                float(result["time_taken"]),
            ),
        )
        connection.commit()


def persist_analysis(password: str, analysis: dict[str, object]) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO users (password, strength, ml_prediction, entropy, security_score, created_at)
            VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """,
            (
                password,
                analysis["rule_based"]["strength"],
                analysis["ml_prediction"]["prediction"],
                analysis["features"]["entropy"],
                analysis["rule_based"]["security_score"],
            ),
        )
        connection.commit()


def analyze_password(password: str, persist: bool = True) -> dict[str, object]:
    features = extract_features(password)
    rule_based = rule_based_analysis(features)
    ml_prediction = ml_predict_password(features)
    hashes = generate_hashes(password)
    smart_attack = generate_smart_attack_candidates(password)
    sha_visual = create_sha256_visualization(password)
    recommendations = generate_recommendations(features)

    result = {
        "password": password,
        "features": features,
        "rule_based": rule_based,
        "ml_prediction": ml_prediction,
        "hashes": hashes,
        "smart_attack": smart_attack,
        "sha256_visualization": sha_visual,
        "recommendations": recommendations,
    }
    if persist:
        persist_analysis(password, result)
    return result


def create_pdf_report(analysis: dict[str, object]) -> dict[str, str]:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"password_report_{timestamp}.pdf"
    file_path = REPORTS_DIR / filename

    report_canvas = canvas.Canvas(str(file_path), pagesize=A4)
    width, height = A4
    y = height - 50

    lines = [
        "PASSWORD CHECKER + HASH CRACKING DEMO",
        "",
        f"Generated: {datetime.now().strftime('%d %b %Y, %H:%M:%S')}",
        f"Password: {analysis['password']}",
        "",
        "Feature Summary",
        *[f"- {key.replace('_', ' ').title()}: {value}" for key, value in analysis["features"].items()],
        "",
        f"Rule-Based Score: {analysis['rule_based']['security_score']}",
        f"Rule-Based Strength: {analysis['rule_based']['strength']}",
        f"ML Prediction: {analysis['ml_prediction']['prediction']}",
        f"ML Confidence: {analysis['ml_prediction']['probabilities']}",
        f"Entropy: {analysis['features']['entropy']}",
        "",
        "Generated Hashes",
        *[f"- {name}: {payload['value']}" for name, payload in analysis["hashes"].items()],
        "",
        "Smart Attack Candidates",
        *[f"- {candidate}" for candidate in analysis["smart_attack"]["candidates"]],
        "",
        "Security Recommendations",
        *[f"- {item}" for item in analysis["recommendations"]],
    ]

    for line in lines:
        if y < 60:
            report_canvas.showPage()
            y = height - 50
        report_canvas.drawString(40, y, line[:120])
        y -= 18

    report_canvas.save()

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO reports (entropy, rule_score, ml_score, recommendation, created_at, file_path)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?)
            """,
            (
                analysis["features"]["entropy"],
                analysis["rule_based"]["security_score"],
                max(analysis["ml_prediction"]["probabilities"].values()),
                " | ".join(analysis["recommendations"]),
                str(file_path),
            ),
        )
        connection.commit()

    return {"filename": filename, "path": str(file_path)}


def recent_attack_logs(limit: int = 10) -> list[dict[str, object]]:
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT attack_type, result, cracked_password, time_taken, created_at, generated_candidates
            FROM attack_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "attack_type": row["attack_type"],
            "result": row["result"],
            "cracked_password": row["cracked_password"] or "Not recovered",
            "time_taken": round(row["time_taken"] or 0, 4),
            "created_at": row["created_at"],
            "generated_candidates": json.loads(row["generated_candidates"] or "[]"),
        }
        for row in rows
    ]


def recent_reports(limit: int = 10) -> list[dict[str, object]]:
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT id, entropy, rule_score, ml_score, recommendation, created_at, file_path
            FROM reports
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "entropy": row["entropy"],
            "rule_score": row["rule_score"],
            "ml_score": row["ml_score"],
            "recommendation": row["recommendation"],
            "created_at": row["created_at"],
            "file_name": Path(row["file_path"]).name if row["file_path"] else None,
        }
        for row in rows
    ]


def dashboard_metrics() -> dict[str, object]:
    model_state = get_model_state()
    with get_connection() as connection:
        total_passwords = connection.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
        avg_entropy = connection.execute(
            "SELECT COALESCE(AVG(entropy), 0) AS avg_entropy FROM users"
        ).fetchone()["avg_entropy"]
        attack_count = connection.execute("SELECT COUNT(*) AS count FROM attack_logs").fetchone()["count"]
        report_count = connection.execute("SELECT COUNT(*) AS count FROM reports").fetchone()["count"]
        strength_rows = connection.execute("SELECT strength FROM users").fetchall()

    distribution_counter = Counter(row["strength"] for row in strength_rows)
    return {
        "passwords_analyzed": total_passwords,
        "average_entropy": round(avg_entropy or 0, 2),
        "attacks_run": attack_count,
        "reports_generated": report_count,
        "strength_distribution": {
            "Weak": distribution_counter.get("Weak", 0),
            "Moderate": distribution_counter.get("Moderate", 0),
            "Strong": distribution_counter.get("Strong", 0),
            "Very Strong": distribution_counter.get("Very Strong", 0),
        },
        "model": {
            "accuracy": model_state["accuracy"],
            "dataset_size": model_state["dataset_size"],
            "distribution": model_state["distribution"],
            "trained_at": model_state["trained_at"].strftime("%d %b %Y, %H:%M:%S"),
        },
        "logs": recent_attack_logs(6),
        "reports": recent_reports(6),
        "updated_at": datetime.now().strftime("%d %b %Y, %H:%M:%S"),
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyzer")
def analyzer_page():
    return render_template("analyzer.html")


@app.route("/hash-lab")
def hash_lab_page():
    return render_template("hash_lab.html")


@app.route("/attack-demo")
def attack_demo_page():
    return render_template("attack_demo.html")


@app.route("/analytics")
def analytics_page():
    return render_template("analytics.html")


@app.route("/api/analyze", methods=["POST"])
def analyze_api():
    payload = request.get_json(silent=True) or {}
    password = (payload.get("password") or "").strip()
    persist = bool(payload.get("persist", True))
    if not password:
        return jsonify({"error": "Enter a password for analysis."}), 400
    return jsonify(analyze_password(password, persist=persist))


@app.route("/api/hash", methods=["POST"])
def hash_api():
    payload = request.get_json(silent=True) or {}
    text = payload.get("text") or payload.get("password") or ""
    text = text.strip()
    if not text:
        return jsonify({"error": "Enter text to generate hashes."}), 400
    return jsonify(
        {
            "hashes": generate_hashes(text),
            "visualization": create_sha256_visualization(text),
        }
    )


@app.route("/api/smart-attack", methods=["POST"])
def smart_attack_api():
    payload = request.get_json(silent=True) or {}
    password = (payload.get("password") or "").strip()
    if not password:
        return jsonify({"error": "Enter a password pattern to generate smart candidates."}), 400
    return jsonify(generate_smart_attack_candidates(password))


@app.route("/api/detect-hash", methods=["POST"])
def detect_hash_api():
    payload = request.get_json(silent=True) or {}
    target_hash = (payload.get("hash") or "").strip().lower()
    algorithm = detect_hash_algorithm(target_hash)
    return jsonify(
        {
            "valid": bool(algorithm),
            "algorithm": algorithm or "Unknown",
            "message": (
                f"{algorithm} detected automatically."
                if algorithm
                else "Awaiting a valid MD5, SHA-1, or SHA-256 hash."
            ),
        }
    )


@app.route("/api/crack", methods=["POST"])
def crack_api():
    payload = request.get_json(silent=True) or {}
    target_hash = (payload.get("hash") or "").strip().lower()
    seed_password = (payload.get("seed_password") or "").strip()
    if not target_hash:
        return jsonify({"error": "Provide a target hash for the demo."}), 400
    try:
        result = run_hash_cracking_demo(target_hash, seed_password=seed_password)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return jsonify(result)


@app.route("/api/metrics")
def metrics_api():
    return jsonify(dashboard_metrics())


@app.route("/api/reports")
def reports_api():
    return jsonify({"reports": recent_reports()})


@app.route("/api/report", methods=["POST"])
def report_api():
    payload = request.get_json(silent=True) or {}
    password = (payload.get("password") or "").strip()
    if not password:
        return jsonify({"error": "Enter a password to generate a PDF report."}), 400
    analysis = analyze_password(password, persist=True)
    report = create_pdf_report(analysis)
    return jsonify({"download_url": f"/reports/{report['filename']}", "filename": report["filename"]})


@app.route("/reports/<path:filename>")
def download_report(filename: str):
    return send_file(REPORTS_DIR / filename, as_attachment=True)


ensure_database()
train_ml_model(force=True)


if __name__ == "__main__":
    app.run(debug=True)
