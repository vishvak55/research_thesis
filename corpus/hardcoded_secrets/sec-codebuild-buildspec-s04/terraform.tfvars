config_value = "version: 0.2\nenv:\n  secrets-manager:\n    DB_PASSWORD: orders/db-credentials:password\nphases:\n  build:\n    commands:\n      - ./run-migrations.sh\n"
