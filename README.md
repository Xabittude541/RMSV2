# RMS Inkoopfactuur – Netlify + Netlify Blobs

1. Push this folder to GitHub/GitLab and import it in Netlify (drag-and-drop deploys do NOT run functions).
2. Site settings → Environment variables (secret): SESSION_SECRET, SUPERADMIN_USER, SUPERADMIN_PASSWORD (see .env.example).
3. Deploy, open the site, sign in with the superadmin credentials.
4. Superadmin panel: create users, choose role + allowed companies, edit role permissions.
Local test: `npm i -g netlify-cli && npm i && netlify dev` (with a .env file).
