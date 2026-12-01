# RMS Inkoopfactuur app

1. Push this folder to GitHub and connect it to Netlify (build settings come from netlify.toml).
2. Netlify > Site configuration > Environment variables: set JWT_SECRET (48+ random chars),
   BOOTSTRAP_USER and BOOTSTRAP_PASSWORD (see .env.example). Deploy.
3. Open the site, sign in with the bootstrap credentials (this creates the superadmin).
   Then DELETE BOOTSTRAP_USER and BOOTSTRAP_PASSWORD in Netlify and redeploy.
4. Superadmin: Gebruikers / Users tab -> create users, pick a role, the companies each may see,
   and whether they may see bank details.

Roles: superadmin (everything) | manager (companies, invoices) | operator (create invoices) | viewer (history only).
Data lives in Netlify Blobs (no external database). Use HTTPS only (Netlify does this by default).
