# Hospital Authorization System

Demo app implementing JWT, Google OAuth2, RBAC, and ABAC.

A simple Node.js + Express web application implementing:
- JWT authentication
- Google OAuth 2.0 login
- Role-Based Access Control (RBAC)
- Attribute-Based Access Control (ABAC)
- Combined authorization rules

## Run locally
1. Install dependencies: `npm install`
2. Create `.env`
3. Start: `npm start` or `npm run dev`
4. Open: `http://localhost:3000/index.html`

## Test credentials
- admin / admin123
- dr.smith / user123
- nurse.mary / user123
- patient.john / user123

**Do not commit `.env` or secrets.**
