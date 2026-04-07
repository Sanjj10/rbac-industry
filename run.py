import os
from app import create_app

app = create_app(os.environ.get('FLASK_ENV', 'development'))

if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════╗
║         RBAC SYSTEM v2.0 — Industry Edition          ║
║  http://localhost:8080                               ║
║                                                      ║
║  Accounts:                                           ║
║  sanjay   / admin123   → Admin                       ║
║  priya    / manager123 → Manager                     ║
║  rahul    / user123    → User                        ║
║  divya    / user123    → User                        ║
╚══════════════════════════════════════════════════════╝
""")
    app.run(host='0.0.0.0', port=8080, debug=True)
