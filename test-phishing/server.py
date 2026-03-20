#!/usr/bin/env python3
"""Simple HTTP server to serve phishing test pages on localhost:8888.
Run from the test-phishing/ directory:
    python3 server.py
Then open http://localhost:8888 in Chrome.
"""
import http.server
import os

PORT = 8888
os.chdir(os.path.dirname(os.path.abspath(__file__)))

handler = http.server.SimpleHTTPRequestHandler
with http.server.HTTPServer(("", PORT), handler) as httpd:
    print(f"\n🛡️  ShieldGuard Test Server running at:")
    print(f"   http://localhost:{PORT}")
    print(f"   http://127.0.0.1:{PORT}")
    print(f"\n   Press Ctrl+C to stop.\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
