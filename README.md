# NEXA TOPUP

Responsive Free Fire top-up website starter with an Express + SQLite backend.

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env`.
3. Set a strong `SESSION_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in `.env`.
4. Run:
   ```bash
   npm install
   npm start
   ```
5. Open `http://localhost:3000`.

The first start creates the Admin account from `ADMIN_EMAIL` and `ADMIN_PASSWORD`. The Admin password is not stored in the frontend. Never commit `.env` or the `data/` folder to GitHub.

## Included
- Customer registration and login (no Gmail OTP)
- UID Top-up and combined Weekly + Monthly packages
- Order Submit and manual order status workflow
- Wallet add-money requests with Admin approval
- Payment number management (bKash/Nagad/Rocket or other methods)
- Customer order and deposit history
- Review submission after a completed order; Admin approval before public display
- Social link settings for Telegram Support, Telegram Channel, WhatsApp and TikTok
- Admin-only API routes, protected by server-side role checks

## Important deployment notes
- This project requires a Node.js hosting service with persistent storage. GitHub Pages is static hosting and cannot run this backend or SQLite database.
- For production, use HTTPS, a persistent disk/database, a strong session secret, regular backups, and a production session store (the default Express MemoryStore is for development only).
- Set `NODE_ENV=production` behind HTTPS.
- Add rate limiting and CSRF protection before public launch.
- Configure payment numbers in Admin after logging in.
- Prices in the starter package list are sample values; update them in Admin before accepting orders.
- Diamond delivery is manual: Admin checks payment, sends diamonds in-game, then marks the order Completed.
- Reviews are real customer-submitted reviews and are hidden until approved. No fake/random testimonials are generated.
- Social URLs can be configured in the Admin panel API; a visual admin screen is a planned extension of this starter.
- The private Admin PIN/password must remain secret. This starter uses environment credentials and bcrypt password hashing; do not paste secrets into source code.
