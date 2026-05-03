"""
run.py — Development / Production Runner
==========================================
Usage:
  python run.py              # development mode (localhost:5000)
  python run.py --prod       # production mode (Waitress/Gunicorn)
  python run.py --host 0.0.0.0 --port 8080
"""

import sys
import argparse


def main():
    parser = argparse.ArgumentParser(description="Run FICS Flask application")
    parser.add_argument("--host",  default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port",  type=int, default=5000, help="Bind port (default: 5000)")
    parser.add_argument("--prod",  action="store_true", help="Use production WSGI server")
    args = parser.parse_args()

    from app import create_app
    app = create_app()

    if args.prod:
        # Try Waitress (cross-platform), fallback to Gunicorn (Unix)
        try:
            from waitress import serve
            print(f"[FICS] Starting Waitress WSGI server on http://{args.host}:{args.port}")
            serve(app, host=args.host, port=args.port, threads=8)
        except ImportError:
            try:
                import gunicorn.app.wsgiapp as wsgi_app
                sys.argv = ["gunicorn", "-w", "4", "-b", f"{args.host}:{args.port}", "run:wsgi_app"]
                wsgi_app.run()
            except ImportError:
                print("[FICS] Warning: neither waitress nor gunicorn found. Using Flask dev server.")
                print("[FICS] Install waitress for production: pip install waitress")
                app.run(host=args.host, port=args.port, debug=False)
    else:
        print(f"[FICS] Development server on http://{args.host}:{args.port}")
        print("[FICS] DO NOT use Flask dev server in production!")
        app.run(host=args.host, port=args.port, debug=True)


if __name__ == "__main__":
    main()
