"""Create an empty advisory schema in a user-owned directory."""
import argparse
from pathlib import Path
from security_auditor.config import DATABASE_PATH
from security_auditor.normalization.normalize_advisory import init_normalized_security_db


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", type=Path, default=DATABASE_PATH)
    args = parser.parse_args()
    args.path.parent.mkdir(parents=True, exist_ok=True)
    conn = init_normalized_security_db(str(args.path))
    conn.close()
    print(f"Initialized empty advisory schema: {args.path}")


if __name__ == "__main__":
    main()
