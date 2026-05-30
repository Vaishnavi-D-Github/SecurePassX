from app import ensure_database, train_ml_model


if __name__ == "__main__":
    ensure_database()
    train_ml_model(force=True)
    print("Database and ML assets initialized successfully.")
