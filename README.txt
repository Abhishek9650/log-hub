LogHub MongoDB Atlas backend starter

1. Copy .env.example to .env in your project root (same level as loghub/ and backend/).
2. Fill in MONGODB_URI and JWT_SECRET_KEY locally.
3. Install dependencies:
   pip install -r backend/requirements-auth.txt
4. Replace your current backend/app.py with backend/app.py from this package.
5. Start:
   python backend/app.py

New authenticated endpoints:
POST /api/auth/signup       {name,email,password}
POST /api/auth/login        {email,password}
GET  /api/auth/me           Authorization: Bearer <token>
POST /api/logs/upload       Authorization: Bearer <token>
POST /api/logs/analyze      Authorization: Bearer <token>
GET  /api/reports           Authorization: Bearer <token>
GET  /api/reports/<id>      Authorization: Bearer <token>
GET  /api/reports/<id>/download Authorization: Bearer <token>

Important:
- This backend requires JWT authentication for upload and analysis. The current
  frontend must be updated to send the Authorization header before those calls work.
- Reports and uploads are scoped to the authenticated MongoDB user.
- Download currently provides JSON. PDF export and the redesigned React frontend
  are the next implementation stage.
- Do not commit .env or share your Atlas URI/password.
