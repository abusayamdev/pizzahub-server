# PizzaHub Server

PizzaHub is a pizza ordering & delivery platform with role-based
access for **customers, vendors (restaurants) and admins**. Customers browse
approved menus and place orders; vendors manage their menu and orders and can
upgrade to Premium via Stripe; admins review menu items, manage users and
monitor transactions.

- **Live client:** https://pizzahub-sage.vercel.app
- **Client repository:** https://github.com/abusayamdev/pizzahub-user
- **Server repository:** https://github.com/abusayamdev/pizzahub-server

## Important Features

- Better Auth authentication (email/password + optional Google OAuth)
- Secure session management with fresh database lookups on every request
- Role-based authorization (`customer` / `vendor` / `admin`) on the server
- Blocked-user protection (blocked accounts lose access, sessions revoked)
- Vendor menu management with admin approval workflow
- Free plan limit: max 3 active items (Premium: unlimited), enforced
  server-side at approval time with a per-vendor lock against races
- Full order lifecycle: pending → accepted / rejected / cancelled
- Stripe Checkout for vendor Premium upgrades — activation **only** via
  signature-verified webhook events (idempotent transaction recording)
- Reviews & ratings, customer favorites, dashboard statistics
- Bearer session-token verification fallback (see Challenge Notes)

## Technology Stack (npm packages)

| Package | Purpose |
|---|---|
| `express` | HTTP server / routing |
| `mongodb` | MongoDB native driver |
| `better-auth` + `@better-auth/mongo-adapter` | Authentication & sessions |
| `stripe` | Checkout sessions & webhook verification |
| `cors` | CORS (single trusted client origin, credentials enabled) |
| `helmet` | Security headers |
| `morgan` | HTTP request logging |
| `dotenv` | Environment configuration |
| `nodemon` (dev) | Auto-restart during development |

## Installation & Running Locally

Prerequisites: Node.js 18+, a MongoDB database (e.g. MongoDB Atlas).

```bash
git clone https://github.com/abusayamdev/pizzahub-server.git
cd pizzahub-server
npm install
cp .env.example .env   # then fill in real values (see below)
npm run dev            # http://localhost:5000
```

Useful commands:

```bash
npm run make-admin -- admin@example.com   # promote a user to admin
node scripts/seed.mjs                     # create demo accounts + menu (server must be running)
```

### Demo accounts (created by the seed script)

| Role | Email | Password |
|---|---|---|
| Admin | admin@pizzahub.local | Admin123! |
| Vendor (Premium) | vendor@pizzahub.local | Vendor123! |
| Customer | customer@pizzahub.local | Customer123! |

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `PORT` | No (5000) | HTTP port |
| `NODE_ENV` | No | `development` / `production` |
| `CLIENT_URL` | Yes | Trusted client origin (CORS + auth trusted origin) |
| `MONGODB_URI` | Yes | MongoDB connection string |
| `DB_NAME` | No (`pizzahub`) | Database name |
| `BETTER_AUTH_SECRET` | Yes | Min. 32 chars |
| `BETTER_AUTH_URL` | Yes | Public base URL of this server |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Optional | Enables Google OAuth when both are set |
| `STRIPE_SECRET_KEY` | For payments | Stripe secret key (server-only) |
| `STRIPE_WEBHOOK_SECRET` | For payments | Webhook signing secret |
| `STRIPE_PRICE_ID` | Optional | Existing Stripe Price ID for Premium |
| `STRIPE_PREMIUM_AMOUNT_CENTS` | Optional (2900) | Inline price amount when no Price ID is set |

Never commit real `.env` values — only `.env.example` belongs in git.

## API Overview

- Auth: `/api/auth/*` (Better Auth handler)
- Profile: `GET/PATCH /api/profile`
- Vendor menu: `POST/GET /api/vendor/menu`, `GET/PATCH/DELETE /api/vendor/menu/:itemId`
- Admin menu: `GET /api/admin/menu`, `PATCH /api/admin/menu/:itemId/approve|reject`, `DELETE /api/admin/menu/:itemId`
- Public menu: `GET /api/menu` (`search`, `category`, `location`, `sort=price_asc|price_desc|newest|oldest`, `page`, `limit`), `GET /api/menu/:itemId`
- Orders: `POST /api/orders`, `GET /api/customer/orders(+/:orderId)`, `PATCH /api/customer/orders/:orderId/cancel`, `GET /api/vendor/orders(+/:orderId)`, `PATCH /api/vendor/orders/:orderId/status`
- Reviews: `POST/GET /api/menu/:itemId/reviews`, `DELETE /api/menu/:itemId/reviews/:reviewId`
- Favorites: `GET/POST /api/customer/favorites`, `DELETE /api/customer/favorites/:itemId`
- Stats: `GET /api/vendor/stats`, `GET /api/customer/stats`, `GET /api/admin/stats`
- Subscription: `GET /api/vendor/subscription`, `POST /api/vendor/subscription/checkout`
- Admin: `GET /api/admin/users`, `GET /api/admin/users/:userId`, `PATCH /api/admin/users/:userId/status`, `PATCH /api/admin/users/:userId/role`, `GET /api/admin/transactions`
- Webhook: `POST /api/stripe/webhook` (raw-body signature verification)

## Challenge Implementation Notes

**Token verification middleware flow** — every protected route runs
`verifySession → verifyNotBlocked → verifyRole(...)`:
1. Cookie session is resolved with Better Auth (`auth.api.getSession`).
2. If there is no cookie session, an `Authorization: Bearer <token>` header
   is verified against the Better Auth `session` collection (token lookup +
   expiry check) — the same token the client SDK returns at sign-in.
3. The user is then re-loaded fresh from MongoDB (ObjectId/string-safe via
   `buildUserIdFilter`), so role/block/subscription changes apply
   immediately. Invalid/expired tokens → `401`; wrong role → `403`.

**Advanced search & sorting** — `GET /api/menu` accepts `search`
(case-insensitive regex over name/description/category), `category`,
`location`, `sort` (`price_asc`, `price_desc`, `newest`, `oldest`) and
`page`/`limit` pagination.

**Stripe webhook** — deployed endpoint: `POST <server-url>/api/stripe/webhook`
with event `checkout.session.completed`. The handler verifies the Stripe
signature with the raw request body, checks `payment_status=paid`, records
the transaction idempotently by checkout session ID, and only then sets the
vendor's plan to Premium (+30 days, extensions stack). The browser success
redirect alone never activates Premium.

Test card: `4242 4242 4242 4242` (any future expiry, any CVC).
