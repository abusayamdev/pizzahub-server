// PizzaHub demo seed script.
//
// Usage (server must be running):
//   npm run dev            (in one terminal)
//   node scripts/seed.mjs  (in another)
//
// Creates demo accounts and sample data:
//   admin@pizzahub.local    / Admin123!
//   vendor@pizzahub.local   / Vendor123!
//   customer@pizzahub.local / Customer123!
// Re-running is safe: existing accounts/items are reused.

import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";

const BASE = process.env.SEED_BASE_URL || "http://localhost:5000";

const DEMO = {
  admin: { email: "admin@pizzahub.local", password: "Admin123!", name: "Demo Admin" },
  vendor: { email: "vendor@pizzahub.local", password: "Vendor123!", name: "Demo Vendor" },
  customer: { email: "customer@pizzahub.local", password: "Customer123!", name: "Demo Customer" },
};

const ITEMS = [
  {
    name: "Margherita Classic Blast",
    description: "San Marzano tomatoes, fresh mozzarella and basil on a wood-fired crust.",
    price: 450,
    category: "Classic Pizzas",
    location: "Dhanmondi, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1574071318508-1cdbab80d002?auto=format&fit=crop&w=1000&q=80",
  },
  {
    name: "Pepperoni Firehouse",
    description: "Double pepperoni, mozzarella pull and a whisper of chilli honey.",
    price: 650,
    category: "Meat Lovers",
    location: "Gulshan, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1513104890138-7c749659a591?auto=format&fit=crop&w=1000&q=80",
  },
  {
    name: "Garden Veggie Supreme",
    description: "Bell peppers, mushrooms, red onion, sweet corn and garden herbs.",
    price: 520,
    category: "Vegetarian Pizzas",
    location: "Uttara, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1565299624946-b28f40a0ae38?auto=format&fit=crop&w=1000&q=80",
  },
  {
    name: "BBQ Meat Feast",
    description: "Smoky BBQ base loaded with chicken, beef pepperoni and caramelised onions.",
    price: 720,
    category: "Meat Lovers",
    location: "Banani, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1513104890138-7c749659a591?auto=format&fit=crop&w=1000&q=80",
  },
  {
    name: "Truffle Mushroom Gourmet",
    description: "Wild mushrooms, truffle oil and parmesan on a cream base — chef's special.",
    price: 890,
    category: "Specialty / Gourmet Pizzas",
    location: "Gulshan, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1574071318508-1cdbab80d002?auto=format&fit=crop&w=1000&q=80",
  },
  {
    name: "Garlic Knots & Wings",
    description: "Buttery garlic knots with a side of crispy baked wings and dip.",
    price: 320,
    category: "Sides & Appetizers",
    location: "Dhanmondi, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1565299624946-b28f40a0ae38?auto=format&fit=crop&w=1000&q=80",
  },
  {
    name: "Choco Lava Dessert",
    description: "Warm chocolate lava cake with a molten centre — the perfect finish.",
    price: 250,
    category: "Beverages & Desserts",
    location: "Uttara, Dhaka",
    imageUrl: "https://images.unsplash.com/photo-1551024506-0bccd828d307?auto=format&fit=crop&w=1000&q=80",
  },
];

async function req(path, { method = "GET", cookie = "", body } = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      Origin: process.env.CLIENT_URL || "http://localhost:3000",
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json = null;
  try {
    json = await res.json();
  } catch {}
  const sc =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [];
  return {
    status: res.status,
    json,
    cookie: sc.map((c) => c.split(";")[0]).join("; "),
  };
}

async function ensureAccount({ email, password, name, role }) {
  const su = await req("/api/auth/sign-up/email", {
    method: "POST",
    body: { name, email, password, role },
  });
  if (su.status === 200) {
    return { id: su.json?.user?.id, cookie: su.cookie, created: true };
  }
  const si = await req("/api/auth/sign-in/email", {
    method: "POST",
    body: { email, password },
  });
  if (si.status !== 200) {
    throw new Error(`Cannot access demo account ${email} (status ${si.status})`);
  }
  return { id: si.json?.user?.id, cookie: si.cookie, created: false };
}

const client = new MongoClient(process.env.MONGODB_URI);

try {
  console.log(`Seeding PizzaHub demo data via ${BASE} ...`);
  await client.connect();
  const db = client.db(process.env.DB_NAME || "pizzahub");
  const users = db.collection("user");

  const admin = await ensureAccount({ ...DEMO.admin, role: "customer" });
  const vendor = await ensureAccount({ ...DEMO.vendor, role: "vendor" });
  const customer = await ensureAccount({ ...DEMO.customer, role: "customer" });

  // Promote demo admin directly in DB (no public admin registration)
  await users.updateOne(
    { _id: new ObjectId(admin.id) },
    { $set: { role: "admin", updatedAt: new Date() } },
  );

  // Demo vendor is Premium (simulates a verified Stripe webhook activation)
  await users.updateOne(
    { _id: new ObjectId(vendor.id) },
    {
      $set: {
        businessName: "Slice House Dhanmondi",
        subscriptionPlan: "premium",
        subscriptionExpiresAt: new Date(Date.now() + 30 * 86400000),
        updatedAt: new Date(),
      },
    },
  );

  const adminLogin = await req("/api/auth/sign-in/email", {
    method: "POST",
    body: { email: DEMO.admin.email, password: DEMO.admin.password },
  });
  const adminCookie = adminLogin.cookie;

  const existing = await req("/api/vendor/menu?limit=50", { cookie: vendor.cookie });
  const existingNames = new Set(
    (existing.json?.data?.items ?? []).map((item) => item.name),
  );

  let created = 0;
  let approved = 0;
  let firstItemId = null;

  for (const item of ITEMS) {
    let itemId = null;

    if (existingNames.has(item.name)) {
      const found = (existing.json?.data?.items ?? []).find(
        (entry) => entry.name === item.name,
      );
      itemId = found?.id;
    } else {
      const res = await req("/api/vendor/menu", {
        method: "POST",
        cookie: vendor.cookie,
        body: item,
      });
      if (res.status !== 201) {
        console.log(`  ! could not create "${item.name}" (${res.status})`);
        continue;
      }
      itemId = res.json?.data?.item?.id;
      created += 1;
    }

    if (!itemId) continue;
    if (!firstItemId) firstItemId = itemId;

    const approve = await req(`/api/admin/menu/${itemId}/approve`, {
      method: "PATCH",
      cookie: adminCookie,
      body: {},
    });
    if (approve.status === 200) approved += 1;
  }

  // Verify the single-item vendor endpoint works
  if (firstItemId) {
    const single = await req(`/api/vendor/menu/${firstItemId}`, {
      cookie: vendor.cookie,
    });
    console.log(`  GET /api/vendor/menu/:itemId -> ${single.status}`);
  }

  // Demo customer activity: order + favorite + review on the first item
  if (firstItemId) {
    const tomorrow = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
    const order = await req("/api/orders", {
      method: "POST",
      cookie: customer.cookie,
      body: {
        itemId: firstItemId,
        deliveryDate: tomorrow,
        deliveryAddress: "House 12, Road 5, Dhanmondi, Dhaka",
        message: "Extra cheese please!",
      },
    });
    console.log(`  demo order -> ${order.status} ${order.json?.message ?? ""}`);

    await req("/api/customer/favorites", {
      method: "POST",
      cookie: customer.cookie,
      body: { itemId: firstItemId },
    });

    await req(`/api/menu/${firstItemId}/reviews`, {
      method: "POST",
      cookie: customer.cookie,
      body: { rating: 5, comment: "Best Margherita in Dhaka — crust was perfect!" },
    });
  }

  console.log("Seed complete:");
  console.log(`  Admin:    ${DEMO.admin.email} / ${DEMO.admin.password}`);
  console.log(`  Vendor:   ${DEMO.vendor.email} / ${DEMO.vendor.password} (Premium)`);
  console.log(`  Customer: ${DEMO.customer.email} / ${DEMO.customer.password}`);
  console.log(`  Menu items created: ${created}, approved: ${approved}`);
} catch (error) {
  console.error(`Seed failed: ${error.message}`);
  process.exitCode = 1;
} finally {
  await client.close().catch(() => {});
}
