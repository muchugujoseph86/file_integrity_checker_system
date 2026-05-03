#!/usr/bin/env python3
"""
setup.py — FICS Installation Helper
=====================================
Run this once to verify the environment and initialize the database.
Works on Linux (Kali, Ubuntu, Debian) and Windows.
"""

import sys
import os
import subprocess
import platform

REQUIRED_PYTHON = (3, 9)


def check_python():
    v = sys.version_info
    if v < REQUIRED_PYTHON:
        print(f"❌ Python {REQUIRED_PYTHON[0]}.{REQUIRED_PYTHON[1]}+ required. Got {v.major}.{v.minor}")
        sys.exit(1)
    print(f"✅ Python {v.major}.{v.minor}.{v.micro}")


def install_requirements():
    print("📦 Installing Python packages...")
    cmd = [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"]
    if platform.system() != "Windows":
        cmd.append("--break-system-packages")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        # Try without the flag
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
            capture_output=True, text=True
        )
    if result.returncode == 0:
        print("✅ Packages installed")
    else:
        print("❌ pip install failed:")
        print(result.stderr)
        sys.exit(1)


def init_database():
    print("🗄️  Initializing database...")
    from app import create_app
    app = create_app()
    with app.app_context():
        from models import db
        db.create_all()
    print("✅ Database ready at instance/fics.db")
    print("✅ Default admin: username=admin  password=Admin@1234!")
    print("   ⚠  Change the admin password immediately after first login!")


def create_directories():
    dirs = ["uploads", "instance"]
    for d in dirs:
        os.makedirs(d, exist_ok=True)
    print("✅ Directories created")


def main():
    print("=" * 55)
    print("  FICS — File Integrity Checking System — Setup")
    print("=" * 55)
    print(f"  Platform: {platform.system()} {platform.release()}")
    print()

    check_python()
    create_directories()
    install_requirements()
    init_database()

    print()
    print("=" * 55)
    print("  ✅ Setup complete! Run the app with:")
    print()
    print("     python run.py")
    print()
    print("  Then open: http://localhost:5000")
    print("=" * 55)


if __name__ == "__main__":
    main()
