import "dotenv/config";

import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";

import { MongoClient, ObjectId } from "mongodb";
import Stripe from "stripe";

import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";

import { toNodeHandler, fromNodeHeaders } from "better-auth/node";

import { createAuthMiddleware, APIError } from "better-auth/api";

// ========================================
// 1. ENVIRONMENT CONFIGURATION
// ========================================

const PORT = Number(process.env.PORT) || 5000;

const NODE_ENV = process.env.NODE_ENV || "development";

const CLIENT_URL = process.env.CLIENT_URL || "http://localhost:3000";

const MONGODB_URI = process.env.MONGODB_URI;

const DB_NAME = process.env.DB_NAME || "pizzahub";

const BETTER_AUTH_URL = process.env.BETTER_AUTH_URL || "http://localhost:5000";

const BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET;

// ========================================
// 2. EXPRESS APPLICATION
// ========================================

const app = express();

app.disable("x-powered-by");

// ========================================
// 3. MONGODB CONFIGURATION
// ========================================

const client = new MongoClient(MONGODB_URI || "");

let db;

// ========================================
// 4. BETTER AUTH CONFIGURATION
// ========================================

let auth;

function initializeAuth() {
  auth = betterAuth({
    appName: "PizzaHub",

    baseURL: BETTER_AUTH_URL,

    secret: BETTER_AUTH_SECRET,

    trustedOrigins: [CLIENT_URL],

    // Google OAuth only when credentials are configured
    socialProviders:
      process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
        ? {
            google: {
              clientId: process.env.GOOGLE_CLIENT_ID,
              clientSecret: process.env.GOOGLE_CLIENT_SECRET,
            },
          }
        : undefined,

    database: mongodbAdapter(db, {
      client,
    }),

    // Email and Password Authentication
    emailAndPassword: {
      enabled: true,
      minPasswordLength: 6,
      maxPasswordLength: 128,
    },

    // Custom User Fields
    user: {
      additionalFields: {
        role: {
          type: ["customer", "vendor", "admin"],
          required: false,
          defaultValue: "customer",
          input: true,
        },

        // Server-controlled field
        isBlocked: {
          type: "boolean",
          required: false,
          defaultValue: false,
          input: false,
        },

        // Vendor-only business profile field (updated via profile API)
        businessName: {
          type: "string",
          required: false,
          input: false,
        },

        // Server-controlled subscription fields
        subscriptionPlan: {
          type: ["free", "premium"],
          required: false,
          defaultValue: "free",
          input: false,
        },

        subscriptionExpiresAt: {
          type: "date",
          required: false,
          input: false,
        },
      },
    },

    // ========================================
    // BetterAuth Hooks
    // ========================================

    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        // Public Registration Validation
        if (ctx.path === "/sign-up/email") {
          const { password, role } = ctx.body ?? {};

          // Password must contain uppercase and lowercase
          if (
            typeof password !== "string" ||
            !/[A-Z]/.test(password) ||
            !/[a-z]/.test(password)
          ) {
            throw new APIError("BAD_REQUEST", {
              message:
                "Password must contain at least one uppercase and one lowercase letter.",
            });
          }

          // Public registration allows Customer and Vendor only
          if (role !== undefined && role !== "customer" && role !== "vendor") {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid account role.",
            });
          }
        }

        // Prevent users from changing their own role
        if (ctx.path === "/update-user" && ctx.body?.role !== undefined) {
          throw new APIError("FORBIDDEN", {
            message: "You cannot change your own account role.",
          });
        }
      }),
    },
  });

  console.log("BetterAuth initialized successfully.");
}

// ========================================
// 5. SECURITY AND CORS
// ========================================

app.use(helmet());

app.use(
  cors({
    origin: CLIENT_URL,
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  }),
);

app.use(morgan(NODE_ENV === "production" ? "combined" : "dev"));

// ========================================
// 6. BETTERAUTH EXPRESS HANDLER
// Must be before express.json()
// ========================================

app.all("/api/auth/*splat", (req, res, next) => {
  return toNodeHandler(auth)(req, res, next);
});

// Stripe webhook MUST use the raw body for signature verification,
// so it is registered before express.json().
app.post(
  "/api/stripe/webhook",
  express.raw({ type: "application/json" }),
  handleStripeWebhook,
);

// ========================================
// 7. BODY PARSERS
// ========================================

app.use(express.json({ limit: "1mb" }));

app.use(
  express.urlencoded({
    extended: true,
    limit: "1mb",
  }),
);

// ========================================
// 8. COMMON HELPERS
// ========================================

const userProjection = {
  name: 1,
  email: 1,
  image: 1,
  emailVerified: 1,
  role: 1,
  isBlocked: 1,
  businessName: 1,
  subscriptionPlan: 1,
  subscriptionExpiresAt: 1,
  createdAt: 1,
  updatedAt: 1,
};

// ========================================
// MongoDB User ID Helper
// Supports String ID and ObjectId
// ========================================

function buildUserIdFilter(userId, field = "_id") {
  const ids = [userId];

  if (
    typeof userId === "string" &&
    /^[0-9a-fA-F]{24}$/.test(userId)
  ) {
    ids.push(new ObjectId(userId));
  }

  return {
    [field]: { $in: ids },
  };
}

// Validate a user id supplied in the request path
function isValidUserId(userId) {
  return (
    typeof userId === "string" &&
    userId.trim().length > 0 &&
    userId.length <= 128 &&
    !/\s/.test(userId)
  );
}

// Format User Response
function formatUser(user) {
  return {
    id: String(user._id),
    name: user.name,
    email: user.email,
    image: user.image ?? null,
    emailVerified: user.emailVerified === true,
    role: user.role || "customer",
    isBlocked: user.isBlocked === true,
    businessName: user.businessName ?? null,
    subscriptionPlan: user.subscriptionPlan === "premium" ? "premium" : "free",
    subscriptionExpiresAt: user.subscriptionExpiresAt ?? null,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

// Format Menu Item Response
function formatMenuItem(item, vendorInfo = null) {
  return {
    id: String(item._id),
    vendorId: String(item.vendorId),
    name: item.name,
    description: item.description,
    price: item.price,
    category: item.category,
    location: item.location ?? null,
    imageUrl: item.imageUrl,
    status: item.status,
    isActive: item.isActive === true,
    rejectionReason: item.rejectionReason ?? null,
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
    ...(vendorInfo ? { vendor: vendorInfo } : {}),
  };
}

// Attach a public vendor summary (name / business / premium flag)
async function withVendorInfo(items) {
  if (!items.length) {
    return items.map((item) => formatMenuItem(item));
  }

  const vendorIds = [...new Set(items.map((item) => String(item.vendorId)))];
  const or = [];

  for (const id of vendorIds) {
    or.push(id);
    if (/^[0-9a-fA-F]{24}$/.test(id)) {
      or.push(new ObjectId(id));
    }
  }

  const vendors = await db
    .collection("user")
    .find(
      { _id: { $in: or } },
      {
        projection: {
          name: 1,
          businessName: 1,
          subscriptionPlan: 1,
          subscriptionExpiresAt: 1,
        },
      },
    )
    .toArray();

  const byId = new Map(
    vendors.map((vendor) => [
      String(vendor._id),
      {
        id: String(vendor._id),
        name: vendor.name,
        businessName: vendor.businessName ?? null,
        isPremium: hasActivePremiumPlan(vendor),
      },
    ]),
  );

  return items.map((item) =>
    formatMenuItem(item, byId.get(String(item.vendorId)) ?? null),
  );
}

// Premium only when plan is premium and not expired (null expiry = no expiry)
function hasActivePremiumPlan(user) {
  if (!user || user.subscriptionPlan !== "premium") {
    return false;
  }

  if (!user.subscriptionExpiresAt) {
    return true;
  }

  return new Date(user.subscriptionExpiresAt).getTime() > Date.now();
}

// Serialize approval operations per vendor within this process so that
// concurrent approvals cannot both pass the free-plan limit check.
const vendorApprovalLocks = new Map();

async function withVendorApprovalLock(vendorId, fn) {
  const key = String(vendorId);
  const previous = vendorApprovalLocks.get(key) ?? Promise.resolve();
  let release;
  const current = new Promise((resolve) => {
    release = resolve;
  });
  const chained = previous.then(() => current);
  vendorApprovalLocks.set(key, chained);

  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (vendorApprovalLocks.get(key) === chained) {
      vendorApprovalLocks.delete(key);
    }
  }
}

const MENU_ITEM_FIELDS = [
  "name",
  "description",
  "price",
  "category",
  "location",
  "imageUrl",
];

const MENU_ITEM_PROTECTED_FIELDS = [
  "vendorId",
  "status",
  "isActive",
  "rejectionReason",
  "createdAt",
  "updatedAt",
  "_id",
  "id",
];

// Validate and normalize a single menu field value
function normalizeMenuField(field, value) {
  if (field === "price") {
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      return { error: "Price must be a positive number." };
    }
    if (value > 1000000) {
      return { error: "Price is too large." };
    }
    return { value };
  }

  const label = field.charAt(0).toUpperCase() + field.slice(1);

  if (typeof value !== "string") {
    return { error: `${label} must be a string.` };
  }

  const trimmed = value.trim();

  if (field === "name") {
    if (trimmed.length < 2) {
      return { error: "Name must contain at least 2 characters." };
    }
    if (trimmed.length > 120) {
      return { error: "Name must not exceed 120 characters." };
    }
  } else if (field === "description") {
    if (trimmed.length < 1) {
      return { error: "Description is required." };
    }
    if (trimmed.length > 1000) {
      return { error: "Description must not exceed 1000 characters." };
    }
  } else if (field === "category") {
    if (trimmed.length < 1) {
      return { error: "Category is required." };
    }
    if (trimmed.length > 60) {
      return { error: "Category must not exceed 60 characters." };
    }
  } else if (field === "location") {
    if (trimmed.length < 1) {
      return { error: "Location is required." };
    }
    if (trimmed.length > 80) {
      return { error: "Location must not exceed 80 characters." };
    }
  } else if (field === "imageUrl") {
    let url = null;
    try {
      url = new URL(trimmed);
    } catch {
      url = null;
    }
    if (
      trimmed.length < 1 ||
      trimmed.length > 2048 ||
      !url ||
      (url.protocol !== "http:" && url.protocol !== "https:")
    ) {
      return { error: "imageUrl must be a valid http(s) URL." };
    }
  }

  return { value: trimmed };
}

// Validate a create/update menu item body against the allowlist
function validateMenuItemBody(body, { partial = false } = {}) {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return { error: "Request body must be a JSON object." };
  }

  for (const field of Object.keys(body)) {
    if (MENU_ITEM_PROTECTED_FIELDS.includes(field)) {
      return { error: `Field "${field}" is not allowed.` };
    }
    if (!MENU_ITEM_FIELDS.includes(field)) {
      return { error: `Unknown field "${field}".` };
    }
  }

  const values = {};

  for (const field of MENU_ITEM_FIELDS) {
    if (!(field in body)) {
      if (!partial) {
        return { error: `Field "${field}" is required.` };
      }
      continue;
    }

    const result = normalizeMenuField(field, body[field]);
    if (result.error) {
      return { error: result.error };
    }
    values[field] = result.value;
  }

  return { values };
}

// Shared page/limit validation for menu listing endpoints
function parseMenuPagination(query) {
  const page = Number(query.page ?? 1);
  const limit = Number(query.limit ?? 10);

  if (!Number.isInteger(page) || page < 1) {
    return { error: "Page must be a positive integer." };
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
    return { error: "Limit must be between 1 and 50." };
  }

  return { page, limit };
}

// Escape Search Regex
function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ========================================
// 9. AUTHENTICATION MIDDLEWARE
// ========================================

// Verify BetterAuth Session

const verifySession = async (req, res, next) => {
  try {
    const session = await auth.api.getSession({
      headers: fromNodeHeaders(req.headers),
    });

    let sessionUserId = session?.user?.id;
    let sessionData = session?.session;

    // Bearer-token fallback: "Authorization: Bearer <session token>"
    // resolved against the BetterAuth session collection (token verify).
    if (!sessionUserId) {
      const authHeader = req.headers.authorization;

      if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
        const token = authHeader.slice(7).trim();

        if (token) {
          const tokenSession = await db.collection("session").findOne({ token });

          if (
            tokenSession &&
            (!tokenSession.expiresAt ||
              new Date(tokenSession.expiresAt).getTime() > Date.now())
          ) {
            sessionUserId = String(tokenSession.userId);
            sessionData = tokenSession;
          }
        }
      }
    }

    if (!sessionUserId) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized. Please login first.",
      });
    }

    // Get latest User information from MongoDB
    const currentUser = await db.collection("user").findOne(
      buildUserIdFilter(sessionUserId),
      {
        projection: userProjection,
      },
    );

    if (!currentUser) {
      return res.status(401).json({
        success: false,
        message: "User account not found.",
      });
    }

    // Attach User and Session to Request
    req.user = formatUser(currentUser);

    req.session = sessionData;

    next();
  } catch (error) {
    next(error);
  }
};

// ========================================
// 10. BLOCKED ACCOUNT MIDDLEWARE
// ========================================

const verifyNotBlocked = (req, res, next) => {
  if (!req.user) {
    return res.status(401).json({
      success: false,
      message: "Authentication required.",
    });
  }

  if (req.user.isBlocked === true) {
    return res.status(403).json({
      success: false,
      message: "Your account has been blocked.",
    });
  }

  next();
};

// ========================================
// 11. ROLE-BASED AUTHORIZATION
// ========================================

const verifyRole = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: "Authentication required.",
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        message: "You do not have permission to access this resource.",
      });
    }

    next();
  };
};

// ========================================
// 12. ROOT API
// ========================================

app.get("/", (req, res) => {
  res.status(200).json({
    success: true,
    message: "Welcome to PizzaHub API.",
    version: "1.0.0",
  });
});

// ========================================
// 13. HEALTH CHECK API
// ========================================

app.get("/api/health", async (req, res, next) => {
  try {
    await db.command({ ping: 1 });

    res.status(200).json({
      success: true,
      message: "PizzaHub Server is running successfully.",
      data: {
        service: "PizzaHub API",
        status: "healthy",
        database: "connected",
        authentication: "configured",
        databaseName: DB_NAME,
        environment: NODE_ENV,
        timestamp: new Date().toISOString(),
      },
    });
  } catch (error) {
    next(error);
  }
});

// ========================================
// 14. DATABASE TEST API
// ========================================

app.get("/api/db-test", async (req, res, next) => {
  try {
    await db.command({ ping: 1 });

    res.status(200).json({
      success: true,
      message: "MongoDB connection verified successfully.",
      database: DB_NAME,
    });
  } catch (error) {
    next(error);
  }
});

// ========================================
// 15. GENERAL PROTECTED API
// ========================================

app.get("/api/protected", verifySession, verifyNotBlocked, (req, res) => {
  res.status(200).json({
    success: true,
    message: "Authentication verified successfully.",
    data: {
      user: req.user,
    },
  });
});

// ========================================
// 15A. USER PROFILE API
// GET    /api/profile  - current user's safe profile
// PATCH  /api/profile  - update name / businessName (vendor only)
// ========================================

const PROFILE_PROTECTED_FIELDS = [
  "role",
  "isBlocked",
  "subscriptionPlan",
  "subscriptionExpiresAt",
];

const PROFILE_ALLOWED_FIELDS = ["name", "businessName"];

app.get("/api/profile", verifySession, verifyNotBlocked, (req, res) => {
  res.status(200).json({
    success: true,
    data: {
      user: req.user,
    },
  });
});

app.patch(
  "/api/profile",
  verifySession,
  verifyNotBlocked,
  async (req, res, next) => {
    try {
      const body = req.body ?? {};

      if (typeof body !== "object" || Array.isArray(body)) {
        return res.status(400).json({
          success: false,
          message: "Request body must be a JSON object.",
        });
      }

      // Reject protected and unknown fields (never silently ignore them)
      for (const field of Object.keys(body)) {
        if (PROFILE_PROTECTED_FIELDS.includes(field)) {
          return res.status(400).json({
            success: false,
            message: `Field "${field}" cannot be updated.`,
          });
        }

        if (!PROFILE_ALLOWED_FIELDS.includes(field)) {
          return res.status(400).json({
            success: false,
            message: `Unknown field "${field}".`,
          });
        }
      }

      const updates = {};

      if ("name" in body) {
        if (typeof body.name !== "string") {
          return res.status(400).json({
            success: false,
            message: "Name must be a string.",
          });
        }

        const name = body.name.trim();

        if (name.length < 2) {
          return res.status(400).json({
            success: false,
            message: "Name must contain at least 2 characters.",
          });
        }

        if (name.length > 80) {
          return res.status(400).json({
            success: false,
            message: "Name must not exceed 80 characters.",
          });
        }

        updates.name = name;
      }

      if ("businessName" in body) {
        // Business information is vendor-only
        if (req.user.role !== "vendor") {
          return res.status(400).json({
            success: false,
            message: "Only vendor accounts can update businessName.",
          });
        }

        if (body.businessName === null) {
          updates.businessName = null;
        } else if (typeof body.businessName !== "string") {
          return res.status(400).json({
            success: false,
            message: "businessName must be a string.",
          });
        } else {
          const businessName = body.businessName.trim();

          if (businessName.length > 120) {
            return res.status(400).json({
              success: false,
              message: "businessName must not exceed 120 characters.",
            });
          }

          // Empty string clears the business name
          updates.businessName = businessName === "" ? null : businessName;
        }
      }

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({
          success: false,
          message: "No updatable fields provided.",
        });
      }

      // Identity comes from the session, never from the client.
      // Only name/businessName are written - subscription data is untouched.
      const updateResult = await db.collection("user").updateOne(
        buildUserIdFilter(req.user.id),
        {
          $set: {
            ...updates,
            updatedAt: new Date(),
          },
        },
      );

      if (updateResult.matchedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "User not found.",
        });
      }

      const updatedUser = await db.collection("user").findOne(
        buildUserIdFilter(req.user.id),
        {
          projection: userProjection,
        },
      );

      res.status(200).json({
        success: true,
        message: "Profile updated successfully.",
        data: {
          user: formatUser(updatedUser),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 16. CUSTOMER PROTECTED API
// ========================================

app.get(
  "/api/customer/test",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  (req, res) => {
    res.status(200).json({
      success: true,
      message: "Customer access granted.",
      role: req.user.role,
    });
  },
);

// ========================================
// 17. VENDOR PROTECTED API
// ========================================

app.get(
  "/api/vendor/test",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  (req, res) => {
    res.status(200).json({
      success: true,
      message: "Vendor access granted.",
      role: req.user.role,
    });
  },
);

// ========================================
// 18. ADMIN PROTECTED API
// ========================================

app.get(
  "/api/admin/test",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  (req, res) => {
    res.status(200).json({
      success: true,
      message: "Admin access granted.",
      role: req.user.role,
    });
  },
);

// ========================================
// 19. ADMIN: GET ALL USERS
// GET /api/admin/users
//
// Query:
// page, limit, search, role, status
// ========================================

app.get(
  "/api/admin/users",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const page = Number(req.query.page ?? 1);

      const limit = Number(req.query.limit ?? 10);

      const search = req.query.search ?? "";

      const role = req.query.role;

      const status = req.query.status;

      // Validate Pagination
      if (!Number.isInteger(page) || page < 1) {
        return res.status(400).json({
          success: false,
          message: "Page must be a positive integer.",
        });
      }

      if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
        return res.status(400).json({
          success: false,
          message: "Limit must be between 1 and 50.",
        });
      }

      // Validate Search
      if (typeof search !== "string" || search.length > 100) {
        return res.status(400).json({
          success: false,
          message: "Invalid search value.",
        });
      }

      // Validate Role Filter
      if (
        role !== undefined &&
        (typeof role !== "string" ||
          !["customer", "vendor", "admin"].includes(role))
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid role filter.",
        });
      }

      // Validate Status Filter
      if (
        status !== undefined &&
        (typeof status !== "string" || !["active", "blocked"].includes(status))
      ) {
        return res.status(400).json({
          success: false,
          message: "Status must be active or blocked.",
        });
      }

      // Build MongoDB Query
      const filter = {};

      if (role) {
        filter.role = role;
      }

      if (status === "blocked") {
        filter.isBlocked = true;
      }

      if (status === "active") {
        filter.isBlocked = { $ne: true };
      }

      if (search.trim()) {
        const searchRegex = new RegExp(escapeRegex(search.trim()), "i");

        filter.$or = [{ name: searchRegex }, { email: searchRegex }];
      }

      const skip = (page - 1) * limit;

      // Fetch Users and Count in Parallel
      const [users, totalUsers] = await Promise.all([
        db
          .collection("user")
          .find(filter, {
            projection: userProjection,
          })
          .sort({
            createdAt: -1,
            _id: -1,
          })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("user").countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        message: "Users retrieved successfully.",
        data: {
          users: users.map(formatUser),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalUsers,
            totalPages: Math.ceil(totalUsers / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 20. ADMIN: GET SINGLE USER
// GET /api/admin/users/:userId
// ========================================

app.get(
  "/api/admin/users/:userId",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const userId = req.params.userId;

      if (!isValidUserId(userId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid user ID.",
        });
      }

      const user = await db.collection("user").findOne(
        buildUserIdFilter(userId),
        {
          projection: userProjection,
        },
      );

      if (!user) {
        return res.status(404).json({
          success: false,
          message: "User not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "User retrieved successfully.",
        data: {
          user: formatUser(user),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 21. ADMIN: BLOCK / UNBLOCK USER
// PATCH /api/admin/users/:userId/status
//
// Body:
// { "isBlocked": true }
// ========================================

app.patch(
  "/api/admin/users/:userId/status",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const userId = req.params.userId;

      if (!isValidUserId(userId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid user ID.",
        });
      }

      const { isBlocked } = req.body ?? {};

      // Validate Status
      if (typeof isBlocked !== "boolean") {
        return res.status(400).json({
          success: false,
          message: "isBlocked must be a boolean value.",
        });
      }

      // Admin cannot block themselves
      if (userId === req.user.id && isBlocked === true) {
        return res.status(400).json({
          success: false,
          message: "You cannot block your own account.",
        });
      }

      const targetUser = await db.collection("user").findOne(
        buildUserIdFilter(userId),
      );

      if (!targetUser) {
        return res.status(404).json({
          success: false,
          message: "User not found.",
        });
      }

      // Do not block Admin accounts
      if (targetUser.role === "admin") {
        return res.status(403).json({
          success: false,
          message: "Admin accounts cannot be blocked through this API.",
        });
      }

      const updateResult = await db.collection("user").updateOne(
        {
          ...buildUserIdFilter(userId),
          role: { $ne: "admin" },
        },
        {
          $set: {
            isBlocked,
            updatedAt: new Date(),
          },
        },
      );

      if (updateResult.matchedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "User status could not be updated.",
        });
      }

      // Revoke existing sessions after blocking
      if (isBlocked) {
        await db.collection("session").deleteMany(
          buildUserIdFilter(userId, "userId"),
        );
      }

      const updatedUser = await db.collection("user").findOne(
        buildUserIdFilter(userId),
        {
          projection: userProjection,
        },
      );

      res.status(200).json({
        success: true,
        message: isBlocked
          ? "User blocked successfully."
          : "User unblocked successfully.",
        data: {
          user: formatUser(updatedUser),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22. ADMIN: CHANGE USER ROLE
// PATCH /api/admin/users/:userId/role
//
// Body:
// { "role": "vendor" }
// ========================================

app.patch(
  "/api/admin/users/:userId/role",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const userId = req.params.userId;

      if (!isValidUserId(userId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid user ID.",
        });
      }

      const { role } = req.body ?? {};

      // Only Customer and Vendor roles can be assigned
      if (typeof role !== "string" || !["customer", "vendor"].includes(role)) {
        return res.status(400).json({
          success: false,
          message: "Role must be customer or vendor.",
        });
      }

      // Admin cannot change their own role
      if (userId === req.user.id) {
        return res.status(400).json({
          success: false,
          message: "You cannot change your own role.",
        });
      }

      const targetUser = await db.collection("user").findOne(
        buildUserIdFilter(userId),
      );

      if (!targetUser) {
        return res.status(404).json({
          success: false,
          message: "User not found.",
        });
      }

      // Admin role cannot be changed through this API
      if (targetUser.role === "admin") {
        return res.status(403).json({
          success: false,
          message: "Admin roles cannot be changed through this API.",
        });
      }

      const updateResult = await db.collection("user").updateOne(
        {
          ...buildUserIdFilter(userId),
          role: { $ne: "admin" },
        },
        {
          $set: {
            role,
            updatedAt: new Date(),
          },
        },
      );

      if (updateResult.matchedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "User role could not be updated.",
        });
      }

      const updatedUser = await db.collection("user").findOne(
        buildUserIdFilter(userId),
        {
          projection: userProjection,
        },
      );

      res.status(200).json({
        success: true,
        message: "User role updated successfully.",
        data: {
          user: formatUser(updatedUser),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22A. VENDOR: MENU ITEMS
// Create (pending), list own, update own, delete own
// ========================================

// Create menu item
app.post(
  "/api/vendor/menu",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const { error, values } = validateMenuItemBody(req.body ?? {});

      if (error) {
        return res.status(400).json({
          success: false,
          message: error,
        });
      }

      const vendorId = /^[0-9a-fA-F]{24}$/.test(req.user.id)
        ? new ObjectId(req.user.id)
        : req.user.id;

      const now = new Date();

      const result = await db.collection("menuItems").insertOne({
        vendorId,
        ...values,
        status: "pending",
        isActive: false,
        rejectionReason: null,
        createdAt: now,
        updatedAt: now,
      });

      const created = await db
        .collection("menuItems")
        .findOne({ _id: result.insertedId });

      res.status(201).json({
        success: true,
        message: "Menu item created successfully.",
        data: {
          item: formatMenuItem(created),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// List own menu items
app.get(
  "/api/vendor/menu",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const { page, limit } = pagination;
      const filter = buildUserIdFilter(req.user.id, "vendorId");
      const skip = (page - 1) * limit;

      const [items, totalItems] = await Promise.all([
        db
          .collection("menuItems")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("menuItems").countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        message: "Menu items retrieved successfully.",
        data: {
          items: items.map(formatMenuItem),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalItems,
            totalPages: Math.ceil(totalItems / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Get own single menu item
app.get(
  "/api/vendor/menu/:itemId",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const item = await db.collection("menuItems").findOne({
        ...buildUserIdFilter(itemId),
        ...buildUserIdFilter(req.user.id, "vendorId"),
      });

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Menu item retrieved successfully.",
        data: {
          item: formatMenuItem(item),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Update own menu item.
// Approval policy: a material change (name, description, price, category
// or imageUrl actually differs) sends the item back to pending review
// and disables it until an admin approves it again.
app.patch(
  "/api/vendor/menu/:itemId",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const { error, values } = validateMenuItemBody(req.body ?? {}, {
        partial: true,
      });

      if (error) {
        return res.status(400).json({
          success: false,
          message: error,
        });
      }

      if (Object.keys(values).length === 0) {
        return res.status(400).json({
          success: false,
          message: "No updatable fields provided.",
        });
      }

      const ownerFilter = {
        ...buildUserIdFilter(itemId),
        ...buildUserIdFilter(req.user.id, "vendorId"),
      };

      const item = await db.collection("menuItems").findOne(ownerFilter);

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      const materialChanged = MENU_ITEM_FIELDS.some(
        (field) => field in values && values[field] !== item[field],
      );

      const updates = {
        ...values,
        updatedAt: new Date(),
      };

      if (materialChanged) {
        updates.status = "pending";
        updates.isActive = false;
        updates.rejectionReason = null;
      }

      const updateResult = await db
        .collection("menuItems")
        .updateOne(ownerFilter, { $set: updates });

      if (updateResult.matchedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      const updatedItem = await db.collection("menuItems").findOne(ownerFilter);

      res.status(200).json({
        success: true,
        message: "Menu item updated successfully.",
        data: {
          item: formatMenuItem(updatedItem),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Delete own menu item
app.delete(
  "/api/vendor/menu/:itemId",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const ownerFilter = {
        ...buildUserIdFilter(itemId),
        ...buildUserIdFilter(req.user.id, "vendorId"),
      };

      const deleteResult = await db
        .collection("menuItems")
        .deleteOne(ownerFilter);

      if (deleteResult.deletedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Menu item deleted successfully.",
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22B. ADMIN: MENU APPROVAL
// ========================================

// List menu items (optional status filter + search)
app.get(
  "/api/admin/menu",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const { page, limit } = pagination;
      const status = req.query.status;
      const search = req.query.search ?? "";

      if (
        status !== undefined &&
        (typeof status !== "string" ||
          !["pending", "approved", "rejected"].includes(status))
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid status filter.",
        });
      }

      if (typeof search !== "string" || search.length > 100) {
        return res.status(400).json({
          success: false,
          message: "Invalid search value.",
        });
      }

      const filter = {};

      if (status) {
        filter.status = status;
      }

      if (search.trim()) {
        const searchRegex = new RegExp(escapeRegex(search.trim()), "i");

        filter.$or = [
          { name: searchRegex },
          { description: searchRegex },
          { category: searchRegex },
        ];
      }

      const skip = (page - 1) * limit;

      const [items, totalItems] = await Promise.all([
        db
          .collection("menuItems")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("menuItems").countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        message: "Menu items retrieved successfully.",
        data: {
          items: items.map(formatMenuItem),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalItems,
            totalPages: Math.ceil(totalItems / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Approve a menu item (enforces the free-plan active limit)
app.patch(
  "/api/admin/menu/:itemId/approve",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const item = await db
        .collection("menuItems")
        .findOne(buildUserIdFilter(itemId));

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      if (item.status === "approved" && item.isActive === true) {
        return res.status(200).json({
          success: true,
          message: "Menu item already approved.",
          data: {
            item: formatMenuItem(item),
          },
        });
      }

      // Serialize per vendor so concurrent approvals cannot both pass
      // the free-plan limit check below.
      const result = await withVendorApprovalLock(item.vendorId, async () => {
        const vendor = await db
          .collection("user")
          .findOne(buildUserIdFilter(item.vendorId));

        if (!vendor) {
          return { status: 404, message: "Vendor not found." };
        }

        if (!hasActivePremiumPlan(vendor)) {
          const activeCount = await db.collection("menuItems").countDocuments({
            ...buildUserIdFilter(item.vendorId, "vendorId"),
            status: "approved",
            isActive: true,
          });

          if (activeCount >= 3) {
            return {
              status: 409,
              message:
                "Free plan limit reached: vendor already has 3 active menu items.",
            };
          }
        }

        const updateResult = await db
          .collection("menuItems")
          .updateOne(buildUserIdFilter(itemId), {
            $set: {
              status: "approved",
              isActive: true,
              rejectionReason: null,
              updatedAt: new Date(),
            },
          });

        if (updateResult.matchedCount === 0) {
          return {
            status: 409,
            message: "Menu item could not be approved.",
          };
        }

        const updatedItem = await db
          .collection("menuItems")
          .findOne(buildUserIdFilter(itemId));

        return {
          status: 200,
          message: "Menu item approved successfully.",
          item: updatedItem,
        };
      });

      if (result.status !== 200) {
        return res.status(result.status).json({
          success: false,
          message: result.message,
        });
      }

      res.status(200).json({
        success: true,
        message: result.message,
        data: {
          item: formatMenuItem(result.item),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Reject a menu item (data preserved, optional reason)
app.patch(
  "/api/admin/menu/:itemId/reject",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const body = req.body ?? {};

      if (typeof body !== "object" || Array.isArray(body)) {
        return res.status(400).json({
          success: false,
          message: "Request body must be a JSON object.",
        });
      }

      for (const field of Object.keys(body)) {
        if (field !== "reason") {
          return res.status(400).json({
            success: false,
            message: `Unknown field "${field}".`,
          });
        }
      }

      let rejectionReason;

      if ("reason" in body) {
        if (typeof body.reason !== "string") {
          return res.status(400).json({
            success: false,
            message: "Reason must be a string.",
          });
        }

        const reason = body.reason.trim();

        if (reason.length > 500) {
          return res.status(400).json({
            success: false,
            message: "Reason must not exceed 500 characters.",
          });
        }

        rejectionReason = reason === "" ? null : reason;
      }

      const item = await db
        .collection("menuItems")
        .findOne(buildUserIdFilter(itemId));

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      const updates = {
        status: "rejected",
        isActive: false,
        updatedAt: new Date(),
      };

      if ("reason" in body) {
        updates.rejectionReason = rejectionReason;
      }

      await db
        .collection("menuItems")
        .updateOne(buildUserIdFilter(itemId), { $set: updates });

      const updatedItem = await db
        .collection("menuItems")
        .findOne(buildUserIdFilter(itemId));

      res.status(200).json({
        success: true,
        message: "Menu item rejected successfully.",
        data: {
          item: formatMenuItem(updatedItem),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22C. PUBLIC MENU
// Only approved + active items are visible
// ========================================

// List public menu items (search + category filter)
app.get("/api/menu", async (req, res, next) => {
  try {
    const pagination = parseMenuPagination(req.query);

    if (pagination.error) {
      return res.status(400).json({
        success: false,
        message: pagination.error,
      });
    }

    const { page, limit } = pagination;
    const search = req.query.search ?? "";
    const category = req.query.category;

    if (typeof search !== "string" || search.length > 100) {
      return res.status(400).json({
        success: false,
        message: "Invalid search value.",
      });
    }

    if (
      category !== undefined &&
      (typeof category !== "string" || category.length > 60)
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid category value.",
      });
    }

    const location = req.query.location;

    if (
      location !== undefined &&
      (typeof location !== "string" || location.length > 80)
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid location value.",
      });
    }

    const sort = req.query.sort ?? "newest";

    if (
      typeof sort !== "string" ||
      !["newest", "oldest", "price_asc", "price_desc"].includes(sort)
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid sort value.",
      });
    }

    const sortSpec =
      sort === "price_asc"
        ? { price: 1, _id: -1 }
        : sort === "price_desc"
          ? { price: -1, _id: -1 }
          : sort === "oldest"
            ? { createdAt: 1, _id: 1 }
            : { createdAt: -1, _id: -1 };

    const filter = {
      status: "approved",
      isActive: true,
    };

    if (category && category.trim()) {
      filter.category = category.trim();
    }

    if (location && location.trim()) {
      filter.location = new RegExp(escapeRegex(location.trim()), "i");
    }

    if (search.trim()) {
      const searchRegex = new RegExp(escapeRegex(search.trim()), "i");

      filter.$or = [
        { name: searchRegex },
        { description: searchRegex },
        { category: searchRegex },
      ];
    }

    const skip = (page - 1) * limit;

    const [items, totalItems] = await Promise.all([
      db
        .collection("menuItems")
        .find(filter)
        .sort(sortSpec)
        .skip(skip)
        .limit(limit)
        .toArray(),

      db.collection("menuItems").countDocuments(filter),
    ]);

    res.status(200).json({
      success: true,
      message: "Menu items retrieved successfully.",
      data: {
        items: await withVendorInfo(items),

        pagination: {
          currentPage: page,
          perPage: limit,
          totalItems,
          totalPages: Math.ceil(totalItems / limit),
        },
      },
    });
  } catch (error) {
    next(error);
  }
});

// Public menu item details (approved + active only)
app.get("/api/menu/:itemId", async (req, res, next) => {
  try {
    const itemId = req.params.itemId;

    if (!isValidUserId(itemId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid menu item ID.",
      });
    }

    const item = await db.collection("menuItems").findOne({
      ...buildUserIdFilter(itemId),
      status: "approved",
      isActive: true,
    });

    if (!item) {
      return res.status(404).json({
        success: false,
        message: "Menu item not found.",
      });
    }

    const [enrichedItem] = await withVendorInfo([item]);

    res.status(200).json({
      success: true,
      message: "Menu item retrieved successfully.",
      data: {
        item: enrichedItem,
      },
    });
  } catch (error) {
    next(error);
  }
});

// ========================================
// 22D. ORDERS
// ========================================

function toObjectIdIfHex(id) {
  return typeof id === "string" && /^[0-9a-fA-F]{24}$/.test(id)
    ? new ObjectId(id)
    : id;
}

function formatOrder(order) {
  return {
    id: String(order._id),
    itemId: String(order.itemId),
    vendorId: String(order.vendorId),
    customerId: String(order.customerId),
    itemName: order.itemName,
    itemImageUrl: order.itemImageUrl,
    vendorName: order.vendorName,
    customerName: order.customerName,
    customerEmail: order.customerEmail,
    deliveryDate: order.deliveryDate,
    deliveryAddress: order.deliveryAddress,
    message: order.message ?? "",
    status: order.status,
    createdAt: order.createdAt,
    updatedAt: order.updatedAt,
  };
}

function parseOrderStatusFilter(query) {
  const status = query.status;

  if (
    status !== undefined &&
    (typeof status !== "string" ||
      !["pending", "accepted", "rejected", "cancelled"].includes(status))
  ) {
    return { error: "Invalid status filter." };
  }

  return { status };
}

// Place an order (customer only; item must be approved + active)
app.post(
  "/api/orders",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const body = req.body ?? {};

      if (typeof body !== "object" || Array.isArray(body)) {
        return res.status(400).json({
          success: false,
          message: "Request body must be a JSON object.",
        });
      }

      const ORDER_PROTECTED_FIELDS = [
        "vendorId",
        "customerId",
        "status",
        "itemName",
        "itemImageUrl",
        "vendorName",
        "customerName",
        "customerEmail",
        "createdAt",
        "updatedAt",
        "_id",
        "id",
      ];
      const ORDER_ALLOWED_FIELDS = [
        "itemId",
        "deliveryDate",
        "deliveryAddress",
        "message",
      ];

      for (const field of Object.keys(body)) {
        if (ORDER_PROTECTED_FIELDS.includes(field)) {
          return res.status(400).json({
            success: false,
            message: `Field "${field}" is not allowed.`,
          });
        }
        if (!ORDER_ALLOWED_FIELDS.includes(field)) {
          return res.status(400).json({
            success: false,
            message: `Unknown field "${field}".`,
          });
        }
      }

      const { itemId, deliveryDate, deliveryAddress, message } = body;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      if (typeof deliveryDate !== "string") {
        return res.status(400).json({
          success: false,
          message: "Delivery date must be a valid date.",
        });
      }

      const parsedDate = new Date(deliveryDate);

      if (Number.isNaN(parsedDate.getTime())) {
        return res.status(400).json({
          success: false,
          message: "Delivery date must be a valid date.",
        });
      }

      const deliveryDay = parsedDate.toISOString().slice(0, 10);
      const todayUtc = new Date().toISOString().slice(0, 10);

      if (deliveryDay < todayUtc) {
        return res.status(400).json({
          success: false,
          message: "Delivery date must be today or in the future.",
        });
      }

      const normalizedDeliveryDate = new Date(`${deliveryDay}T00:00:00.000Z`);

      if (typeof deliveryAddress !== "string") {
        return res.status(400).json({
          success: false,
          message: "Delivery address must be a string.",
        });
      }

      const address = deliveryAddress.trim();

      if (address.length < 5 || address.length > 300) {
        return res.status(400).json({
          success: false,
          message: "Delivery address must be between 5 and 300 characters.",
        });
      }

      let orderMessage = "";

      if (message !== undefined) {
        if (typeof message !== "string") {
          return res.status(400).json({
            success: false,
            message: "Message must be a string.",
          });
        }

        orderMessage = message.trim();

        if (orderMessage.length > 500) {
          return res.status(400).json({
            success: false,
            message: "Message must not exceed 500 characters.",
          });
        }
      }

      const item = await db.collection("menuItems").findOne({
        ...buildUserIdFilter(itemId),
        status: "approved",
        isActive: true,
      });

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      // A vendor must not order their own item
      if (String(item.vendorId) === String(req.user.id)) {
        return res.status(400).json({
          success: false,
          message: "You cannot order your own menu item.",
        });
      }

      // Prevent duplicate active orders for same item + delivery date
      const duplicate = await db.collection("orders").findOne({
        ...buildUserIdFilter(req.user.id, "customerId"),
        ...buildUserIdFilter(itemId, "itemId"),
        deliveryDate: {
          $gte: normalizedDeliveryDate,
          $lt: new Date(normalizedDeliveryDate.getTime() + 86400000),
        },
        status: { $in: ["pending", "accepted"] },
      });

      if (duplicate) {
        return res.status(409).json({
          success: false,
          message:
            "You already have an active order for this item on the selected delivery date.",
        });
      }

      const vendorDoc = await db
        .collection("user")
        .findOne(buildUserIdFilter(item.vendorId));

      const now = new Date();

      const result = await db.collection("orders").insertOne({
        itemId: toObjectIdIfHex(String(item._id)),
        vendorId: item.vendorId,
        customerId: toObjectIdIfHex(req.user.id),
        itemName: item.name,
        itemImageUrl: item.imageUrl,
        vendorName: vendorDoc
          ? vendorDoc.businessName || vendorDoc.name
          : "Unknown vendor",
        customerName: req.user.name,
        customerEmail: req.user.email,
        deliveryDate: normalizedDeliveryDate,
        deliveryAddress: address,
        message: orderMessage,
        status: "pending",
        createdAt: now,
        updatedAt: now,
      });

      const created = await db
        .collection("orders")
        .findOne({ _id: result.insertedId });

      res.status(201).json({
        success: true,
        message: "Order placed successfully.",
        data: {
          order: formatOrder(created),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Customer: my orders
app.get(
  "/api/customer/orders",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const statusFilter = parseOrderStatusFilter(req.query);

      if (statusFilter.error) {
        return res.status(400).json({
          success: false,
          message: statusFilter.error,
        });
      }

      const { page, limit } = pagination;

      const filter = {
        ...buildUserIdFilter(req.user.id, "customerId"),
      };

      if (statusFilter.status) {
        filter.status = statusFilter.status;
      }

      const skip = (page - 1) * limit;

      const [orders, totalOrders] = await Promise.all([
        db
          .collection("orders")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("orders").countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        message: "Orders retrieved successfully.",
        data: {
          orders: orders.map(formatOrder),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalOrders,
            totalPages: Math.ceil(totalOrders / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Customer: single own order
app.get(
  "/api/customer/orders/:orderId",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const orderId = req.params.orderId;

      if (!isValidUserId(orderId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order ID.",
        });
      }

      const order = await db.collection("orders").findOne({
        ...buildUserIdFilter(orderId),
        ...buildUserIdFilter(req.user.id, "customerId"),
      });

      if (!order) {
        return res.status(404).json({
          success: false,
          message: "Order not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Order retrieved successfully.",
        data: {
          order: formatOrder(order),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Customer: cancel own pending order
app.patch(
  "/api/customer/orders/:orderId/cancel",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const orderId = req.params.orderId;

      if (!isValidUserId(orderId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order ID.",
        });
      }

      const body = req.body ?? {};

      if (
        typeof body !== "object" ||
        Array.isArray(body) ||
        Object.keys(body).length > 0
      ) {
        return res.status(400).json({
          success: false,
          message: "Cancel request must not contain any fields.",
        });
      }

      const ownFilter = {
        ...buildUserIdFilter(orderId),
        ...buildUserIdFilter(req.user.id, "customerId"),
      };

      const order = await db.collection("orders").findOne(ownFilter);

      if (!order) {
        return res.status(404).json({
          success: false,
          message: "Order not found.",
        });
      }

      if (order.status !== "pending") {
        return res.status(409).json({
          success: false,
          message: "Only pending orders can be cancelled.",
        });
      }

      const updateResult = await db.collection("orders").updateOne(
        { ...ownFilter, status: "pending" },
        {
          $set: {
            status: "cancelled",
            updatedAt: new Date(),
          },
        },
      );

      if (updateResult.matchedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "Order could not be cancelled.",
        });
      }

      const updatedOrder = await db.collection("orders").findOne(ownFilter);

      res.status(200).json({
        success: true,
        message: "Order cancelled successfully.",
        data: {
          order: formatOrder(updatedOrder),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Vendor: incoming orders
app.get(
  "/api/vendor/orders",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const statusFilter = parseOrderStatusFilter(req.query);

      if (statusFilter.error) {
        return res.status(400).json({
          success: false,
          message: statusFilter.error,
        });
      }

      const { page, limit } = pagination;

      const filter = {
        ...buildUserIdFilter(req.user.id, "vendorId"),
      };

      if (statusFilter.status) {
        filter.status = statusFilter.status;
      }

      const skip = (page - 1) * limit;

      const [orders, totalOrders] = await Promise.all([
        db
          .collection("orders")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("orders").countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        message: "Orders retrieved successfully.",
        data: {
          orders: orders.map(formatOrder),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalOrders,
            totalPages: Math.ceil(totalOrders / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Vendor: single own order
app.get(
  "/api/vendor/orders/:orderId",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const orderId = req.params.orderId;

      if (!isValidUserId(orderId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order ID.",
        });
      }

      const order = await db.collection("orders").findOne({
        ...buildUserIdFilter(orderId),
        ...buildUserIdFilter(req.user.id, "vendorId"),
      });

      if (!order) {
        return res.status(404).json({
          success: false,
          message: "Order not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Order retrieved successfully.",
        data: {
          order: formatOrder(order),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Vendor: accept or reject a pending order (once only)
app.patch(
  "/api/vendor/orders/:orderId/status",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const orderId = req.params.orderId;

      if (!isValidUserId(orderId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order ID.",
        });
      }

      const body = req.body ?? {};

      if (typeof body !== "object" || Array.isArray(body)) {
        return res.status(400).json({
          success: false,
          message: "Request body must be a JSON object.",
        });
      }

      for (const field of Object.keys(body)) {
        if (field !== "status") {
          return res.status(400).json({
            success: false,
            message: `Unknown field "${field}".`,
          });
        }
      }

      const { status } = body;

      if (status !== "accepted" && status !== "rejected") {
        return res.status(400).json({
          success: false,
          message: "Status must be accepted or rejected.",
        });
      }

      const ownFilter = {
        ...buildUserIdFilter(orderId),
        ...buildUserIdFilter(req.user.id, "vendorId"),
      };

      const order = await db.collection("orders").findOne(ownFilter);

      if (!order) {
        return res.status(404).json({
          success: false,
          message: "Order not found.",
        });
      }

      if (order.status !== "pending") {
        return res.status(409).json({
          success: false,
          message: "Order has already been reviewed.",
        });
      }

      const updateResult = await db.collection("orders").updateOne(
        { ...ownFilter, status: "pending" },
        {
          $set: {
            status,
            updatedAt: new Date(),
          },
        },
      );

      if (updateResult.matchedCount === 0) {
        return res.status(409).json({
          success: false,
          message: "Order could not be updated.",
        });
      }

      const updatedOrder = await db.collection("orders").findOne(ownFilter);

      res.status(200).json({
        success: true,
        message: `Order ${status} successfully.`,
        data: {
          order: formatOrder(updatedOrder),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22E. REVIEWS & FAVORITES (optional features)
// ========================================

function formatReview(review) {
  return {
    id: String(review._id),
    itemId: String(review.itemId),
    customerId: String(review.customerId),
    customerName: review.customerName,
    customerImage: review.customerImage ?? null,
    rating: review.rating,
    comment: review.comment ?? "",
    createdAt: review.createdAt,
    updatedAt: review.updatedAt,
  };
}

// Create or update my review for a menu item (customer only)
app.post(
  "/api/menu/:itemId/reviews",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const body = req.body ?? {};

      if (typeof body !== "object" || Array.isArray(body)) {
        return res.status(400).json({
          success: false,
          message: "Request body must be a JSON object.",
        });
      }

      for (const field of Object.keys(body)) {
        if (!["rating", "comment"].includes(field)) {
          return res.status(400).json({
            success: false,
            message: `Unknown field "${field}".`,
          });
        }
      }

      const { rating, comment } = body;

      if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
        return res.status(400).json({
          success: false,
          message: "Rating must be an integer between 1 and 5.",
        });
      }

      let reviewComment = "";

      if (comment !== undefined) {
        if (typeof comment !== "string") {
          return res.status(400).json({
            success: false,
            message: "Comment must be a string.",
          });
        }

        reviewComment = comment.trim();

        if (reviewComment.length > 1000) {
          return res.status(400).json({
            success: false,
            message: "Comment must not exceed 1000 characters.",
          });
        }
      }

      const item = await db.collection("menuItems").findOne({
        ...buildUserIdFilter(itemId),
        status: "approved",
        isActive: true,
      });

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      const existing = await db.collection("reviews").findOne({
        ...buildUserIdFilter(itemId, "itemId"),
        ...buildUserIdFilter(req.user.id, "customerId"),
      });

      const now = new Date();

      if (existing) {
        await db.collection("reviews").updateOne(
          { _id: existing._id },
          {
            $set: {
              rating,
              comment: reviewComment,
              updatedAt: now,
            },
          },
        );

        const updated = await db
          .collection("reviews")
          .findOne({ _id: existing._id });

        return res.status(200).json({
          success: true,
          message: "Review updated successfully.",
          data: {
            review: formatReview(updated),
          },
        });
      }

      const result = await db.collection("reviews").insertOne({
        itemId: toObjectIdIfHex(String(item._id)),
        customerId: toObjectIdIfHex(req.user.id),
        customerName: req.user.name,
        customerImage: req.user.image ?? null,
        rating,
        comment: reviewComment,
        createdAt: now,
        updatedAt: now,
      });

      const created = await db
        .collection("reviews")
        .findOne({ _id: result.insertedId });

      res.status(201).json({
        success: true,
        message: "Review created successfully.",
        data: {
          review: formatReview(created),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// List reviews for a menu item (public, with rating summary)
app.get("/api/menu/:itemId/reviews", async (req, res, next) => {
  try {
    const itemId = req.params.itemId;

    if (!isValidUserId(itemId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid menu item ID.",
      });
    }

    const pagination = parseMenuPagination(req.query);

    if (pagination.error) {
      return res.status(400).json({
        success: false,
        message: pagination.error,
      });
    }

    const { page, limit } = pagination;

    const item = await db.collection("menuItems").findOne({
      ...buildUserIdFilter(itemId),
      status: "approved",
      isActive: true,
    });

    if (!item) {
      return res.status(404).json({
        success: false,
        message: "Menu item not found.",
      });
    }

    const filter = buildUserIdFilter(itemId, "itemId");
    const skip = (page - 1) * limit;

    const [reviews, totalReviews, summaryRows] = await Promise.all([
      db
        .collection("reviews")
        .find(filter)
        .sort({ createdAt: -1, _id: -1 })
        .skip(skip)
        .limit(limit)
        .toArray(),

      db.collection("reviews").countDocuments(filter),

      db
        .collection("reviews")
        .aggregate([
          { $match: filter },
          {
            $group: {
              _id: null,
              avgRating: { $avg: "$rating" },
              count: { $sum: 1 },
            },
          },
        ])
        .toArray(),
    ]);

    const summary = summaryRows[0];

    res.status(200).json({
      success: true,
      message: "Reviews retrieved successfully.",
      data: {
        reviews: reviews.map(formatReview),

        summary: {
          averageRating: summary
            ? Math.round(summary.avgRating * 10) / 10
            : 0,
          totalReviews: summary ? summary.count : 0,
        },

        pagination: {
          currentPage: page,
          perPage: limit,
          totalReviews,
          totalPages: Math.ceil(totalReviews / limit),
        },
      },
    });
  } catch (error) {
    next(error);
  }
});

// Delete my own review (customer only)
app.delete(
  "/api/menu/:itemId/reviews/:reviewId",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const { itemId, reviewId } = req.params;

      if (!isValidUserId(itemId) || !isValidUserId(reviewId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid ID.",
        });
      }

      const deleteResult = await db.collection("reviews").deleteOne({
        ...buildUserIdFilter(reviewId),
        ...buildUserIdFilter(itemId, "itemId"),
        ...buildUserIdFilter(req.user.id, "customerId"),
      });

      if (deleteResult.deletedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Review not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Review deleted successfully.",
      });
    } catch (error) {
      next(error);
    }
  },
);

// Add a menu item to my favorites (customer only)
app.post(
  "/api/customer/favorites",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const body = req.body ?? {};

      if (typeof body !== "object" || Array.isArray(body)) {
        return res.status(400).json({
          success: false,
          message: "Request body must be a JSON object.",
        });
      }

      for (const field of Object.keys(body)) {
        if (field !== "itemId") {
          return res.status(400).json({
            success: false,
            message: `Unknown field "${field}".`,
          });
        }
      }

      const { itemId } = body;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const item = await db.collection("menuItems").findOne({
        ...buildUserIdFilter(itemId),
        status: "approved",
        isActive: true,
      });

      if (!item) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      const existing = await db.collection("favorites").findOne({
        ...buildUserIdFilter(req.user.id, "customerId"),
        ...buildUserIdFilter(itemId, "itemId"),
      });

      if (existing) {
        return res.status(200).json({
          success: true,
          message: "Menu item is already in favorites.",
          data: {
            item: formatMenuItem(item),
          },
        });
      }

      await db.collection("favorites").insertOne({
        customerId: toObjectIdIfHex(req.user.id),
        itemId: toObjectIdIfHex(String(item._id)),
        createdAt: new Date(),
      });

      res.status(201).json({
        success: true,
        message: "Added to favorites.",
        data: {
          item: formatMenuItem(item),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Remove a menu item from my favorites (customer only)
app.delete(
  "/api/customer/favorites/:itemId",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const deleteResult = await db.collection("favorites").deleteOne({
        ...buildUserIdFilter(req.user.id, "customerId"),
        ...buildUserIdFilter(itemId, "itemId"),
      });

      if (deleteResult.deletedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Favorite not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Removed from favorites.",
      });
    } catch (error) {
      next(error);
    }
  },
);

// List my favorites (only currently approved + active items)
app.get(
  "/api/customer/favorites",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const { page, limit } = pagination;
      const filter = buildUserIdFilter(req.user.id, "customerId");
      const skip = (page - 1) * limit;

      const [favorites, totalFavorites] = await Promise.all([
        db
          .collection("favorites")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("favorites").countDocuments(filter),
      ]);

      const itemIds = favorites.map((fav) => String(fav.itemId));
      const or = [];

      for (const id of itemIds) {
        or.push(id);
        if (/^[0-9a-fA-F]{24}$/.test(id)) {
          or.push(new ObjectId(id));
        }
      }

      const items =
        or.length === 0
          ? []
          : await db
              .collection("menuItems")
              .find({
                _id: { $in: or },
                status: "approved",
                isActive: true,
              })
              .toArray();

      const byId = new Map(items.map((item) => [String(item._id), item]));
      const ordered = favorites
        .map((fav) => byId.get(String(fav.itemId)))
        .filter(Boolean);

      res.status(200).json({
        success: true,
        message: "Favorites retrieved successfully.",
        data: {
          items: await withVendorInfo(ordered),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalFavorites,
            totalPages: Math.ceil(totalFavorites / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22F. DASHBOARD STATISTICS
// ========================================

app.get(
  "/api/vendor/stats",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const vendorFilter = buildUserIdFilter(req.user.id, "vendorId");
      const orderVendorFilter = buildUserIdFilter(req.user.id, "vendorId");

      const [
        totalMenuItems,
        activeMenuItems,
        pendingMenuItems,
        pendingOrders,
        acceptedOrders,
      ] = await Promise.all([
        db.collection("menuItems").countDocuments(vendorFilter),

        db.collection("menuItems").countDocuments({
          ...vendorFilter,
          status: "approved",
          isActive: true,
        }),

        db.collection("menuItems").countDocuments({
          ...vendorFilter,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          ...orderVendorFilter,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          ...orderVendorFilter,
          status: "accepted",
        }),
      ]);

      res.status(200).json({
        success: true,
        message: "Vendor statistics retrieved successfully.",
        data: {
          totalMenuItems,
          activeMenuItems,
          pendingMenuItems,
          pendingOrders,
          acceptedOrders,
          subscriptionPlan: req.user.subscriptionPlan,
          subscriptionExpiresAt: req.user.subscriptionExpiresAt,
          isPremium: hasActivePremiumPlan(req.user),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

app.get(
  "/api/customer/stats",
  verifySession,
  verifyNotBlocked,
  verifyRole("customer"),
  async (req, res, next) => {
    try {
      const filter = buildUserIdFilter(req.user.id, "customerId");

      const [totalOrders, pendingOrders, acceptedOrders, rejectedOrders, cancelledOrders] =
        await Promise.all([
          db.collection("orders").countDocuments(filter),

          db.collection("orders").countDocuments({
            ...filter,
            status: "pending",
          }),

          db.collection("orders").countDocuments({
            ...filter,
            status: "accepted",
          }),

          db.collection("orders").countDocuments({
            ...filter,
            status: "rejected",
          }),

          db.collection("orders").countDocuments({
            ...filter,
            status: "cancelled",
          }),
        ]);

      res.status(200).json({
        success: true,
        message: "Customer statistics retrieved successfully.",
        data: {
          totalOrders,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
          cancelledOrders,
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

app.get(
  "/api/admin/stats",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const [
        totalUsers,
        totalVendors,
        totalCustomers,
        totalAdmins,
        totalMenuItems,
        pendingMenuItems,
        totalTransactions,
        revenueRows,
      ] = await Promise.all([
        db.collection("user").countDocuments(),

        db.collection("user").countDocuments({ role: "vendor" }),

        db.collection("user").countDocuments({ role: "customer" }),

        db.collection("user").countDocuments({ role: "admin" }),

        db.collection("menuItems").countDocuments(),

        db.collection("menuItems").countDocuments({ status: "pending" }),

        db.collection("transactions").countDocuments(),

        db
          .collection("transactions")
          .aggregate([
            { $match: { status: "paid" } },
            { $group: { _id: null, total: { $sum: "$amount" } } },
          ])
          .toArray(),
      ]);

      res.status(200).json({
        success: true,
        message: "Admin statistics retrieved successfully.",
        data: {
          totalUsers,
          totalVendors,
          totalCustomers,
          totalAdmins,
          totalMenuItems,
          pendingMenuItems,
          totalTransactions,
          totalRevenue: revenueRows[0] ? revenueRows[0].total : 0,
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 22G. SUBSCRIPTION & STRIPE
// Premium is activated ONLY by the verified webhook below.
// ========================================

let stripeClient = null;

function getStripeClient() {
  if (!process.env.STRIPE_SECRET_KEY) {
    return null;
  }

  if (!stripeClient) {
    stripeClient = new Stripe(process.env.STRIPE_SECRET_KEY);
  }

  return stripeClient;
}

// Stripe webhook (raw body). Verifies signature, then activates Premium.
async function handleStripeWebhook(req, res) {
  const stripe = getStripeClient();
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

  if (!stripe || !webhookSecret) {
    return res.status(503).json({
      success: false,
      message: "Stripe webhook is not configured on the server.",
    });
  }

  const signature = req.headers["stripe-signature"];

  if (!signature) {
    return res.status(400).json({
      success: false,
      message: "Missing Stripe signature.",
    });
  }

  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, signature, webhookSecret);
  } catch {
    return res.status(400).json({
      success: false,
      message: "Invalid Stripe webhook signature.",
    });
  }

  if (event.type !== "checkout.session.completed") {
    return res.status(200).json({ received: true });
  }

  try {
    const session = event.data.object;

    if (session.payment_status !== "paid") {
      return res.status(200).json({ received: true });
    }

    const userId =
      session.metadata?.userId || session.client_reference_id || null;

    if (!userId) {
      return res.status(400).json({
        success: false,
        message: "Webhook session has no user metadata.",
      });
    }

    // Idempotent: a re-delivered event must not double-record payment
    const existing = await db
      .collection("transactions")
      .findOne({ stripeSessionId: session.id });

    if (existing) {
      return res.status(200).json({ received: true, duplicate: true });
    }

    await db.collection("transactions").insertOne({
      vendorId: toObjectIdIfHex(String(userId)),
      plan: "premium",
      amount: (session.amount_total ?? 0) / 100,
      currency: session.currency || "usd",
      stripeSessionId: session.id,
      stripeSubscriptionId: session.subscription || null,
      status: "paid",
      createdAt: new Date(),
    });

    // Extend from current expiry if Premium is still active, else from now
    const vendor = await db
      .collection("user")
      .findOne(buildUserIdFilter(userId));

    const now = new Date();
    let base = now;

    if (
      vendor &&
      vendor.subscriptionPlan === "premium" &&
      vendor.subscriptionExpiresAt &&
      new Date(vendor.subscriptionExpiresAt).getTime() > now.getTime()
    ) {
      base = new Date(vendor.subscriptionExpiresAt);
    }

    const newExpiry = new Date(base.getTime() + 30 * 86400000);

    await db.collection("user").updateOne(buildUserIdFilter(userId), {
      $set: {
        subscriptionPlan: "premium",
        subscriptionExpiresAt: newExpiry,
        updatedAt: now,
      },
    });

    return res.status(200).json({ received: true });
  } catch (error) {
    console.error("Stripe webhook processing error:", error);
    return res.status(500).json({
      success: false,
      message: "Webhook processing failed.",
    });
  }
}

// Vendor: my subscription info + payment history
app.get(
  "/api/vendor/subscription",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const { page, limit } = pagination;
      const filter = buildUserIdFilter(req.user.id, "vendorId");
      const skip = (page - 1) * limit;

      const [transactions, totalTransactions] = await Promise.all([
        db
          .collection("transactions")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("transactions").countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        message: "Subscription retrieved successfully.",
        data: {
          subscriptionPlan: req.user.subscriptionPlan,
          subscriptionExpiresAt: req.user.subscriptionExpiresAt,
          isPremium: hasActivePremiumPlan(req.user),

          transactions: transactions.map(formatTransaction),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalTransactions,
            totalPages: Math.ceil(totalTransactions / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// Vendor: create Stripe Checkout Session for Premium upgrade
app.post(
  "/api/vendor/subscription/checkout",
  verifySession,
  verifyNotBlocked,
  verifyRole("vendor"),
  async (req, res, next) => {
    try {
      const stripe = getStripeClient();

      if (!stripe) {
        return res.status(503).json({
          success: false,
          message: "Stripe is not configured on the server.",
        });
      }

      const lineItems = process.env.STRIPE_PRICE_ID
        ? [{ price: process.env.STRIPE_PRICE_ID, quantity: 1 }]
        : [
            {
              price_data: {
                currency: "usd",
                unit_amount:
                  Number(process.env.STRIPE_PREMIUM_AMOUNT_CENTS) || 2900,
                product_data: {
                  name: "PizzaHub Premium Vendor Subscription",
                },
              },
              quantity: 1,
            },
          ];

      const session = await stripe.checkout.sessions.create({
        mode: "payment",
        line_items: lineItems,
        customer_email: req.user.email,
        client_reference_id: req.user.id,
        metadata: {
          userId: req.user.id,
          plan: "premium",
        },
        success_url: `${CLIENT_URL}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${CLIENT_URL}/payment/cancel`,
      });

      res.status(200).json({
        success: true,
        message: "Checkout session created successfully.",
        data: {
          url: session.url,
          sessionId: session.id,
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

function formatTransaction(transaction, vendorInfo = null) {
  return {
    id: String(transaction._id),
    vendorId: String(transaction.vendorId),
    vendor: vendorInfo,
    plan: transaction.plan,
    amount: transaction.amount,
    currency: transaction.currency,
    stripeSessionId: transaction.stripeSessionId,
    stripeSubscriptionId: transaction.stripeSubscriptionId ?? null,
    status: transaction.status,
    createdAt: transaction.createdAt,
  };
}

// ========================================
// 22H. ADMIN: MENU DELETE & TRANSACTIONS
// ========================================

app.delete(
  "/api/admin/menu/:itemId",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const itemId = req.params.itemId;

      if (!isValidUserId(itemId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const deleteResult = await db
        .collection("menuItems")
        .deleteOne(buildUserIdFilter(itemId));

      if (deleteResult.deletedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Menu item deleted successfully.",
      });
    } catch (error) {
      next(error);
    }
  },
);

// Admin: payment transactions (read-only, with vendor info)
app.get(
  "/api/admin/transactions",
  verifySession,
  verifyNotBlocked,
  verifyRole("admin"),
  async (req, res, next) => {
    try {
      const pagination = parseMenuPagination(req.query);

      if (pagination.error) {
        return res.status(400).json({
          success: false,
          message: pagination.error,
        });
      }

      const { page, limit } = pagination;
      const status = req.query.status;

      if (
        status !== undefined &&
        (typeof status !== "string" ||
          !["paid", "pending", "failed", "refunded"].includes(status))
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid status filter.",
        });
      }

      const filter = {};

      if (status) {
        filter.status = status;
      }

      const skip = (page - 1) * limit;

      const [transactions, totalTransactions] = await Promise.all([
        db
          .collection("transactions")
          .find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        db.collection("transactions").countDocuments(filter),
      ]);

      const vendorIds = [
        ...new Set(transactions.map((tx) => String(tx.vendorId))),
      ];
      const or = [];

      for (const id of vendorIds) {
        or.push(id);
        if (/^[0-9a-fA-F]{24}$/.test(id)) {
          or.push(new ObjectId(id));
        }
      }

      const vendors =
        or.length === 0
          ? []
          : await db
              .collection("user")
              .find(
                { _id: { $in: or } },
                {
                  projection: {
                    name: 1,
                    email: 1,
                    businessName: 1,
                  },
                },
              )
              .toArray();

      const byId = new Map(
        vendors.map((vendor) => [
          String(vendor._id),
          {
            id: String(vendor._id),
            name: vendor.name,
            email: vendor.email,
            businessName: vendor.businessName ?? null,
          },
        ]),
      );

      res.status(200).json({
        success: true,
        message: "Transactions retrieved successfully.",
        data: {
          transactions: transactions.map((tx) =>
            formatTransaction(tx, byId.get(String(tx.vendorId)) ?? null),
          ),

          pagination: {
            currentPage: page,
            perPage: limit,
            totalTransactions,
            totalPages: Math.ceil(totalTransactions / limit),
          },
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

// ========================================
// 23. 404 HANDLER
// ========================================

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found.",
    path: req.originalUrl,
  });
});

// ========================================
// 24. GLOBAL ERROR HANDLER
// ========================================

app.use((error, req, res, next) => {
  console.error("Server Error:", error);

  if (res.headersSent) {
    return next(error);
  }

  const statusCode =
    Number.isInteger(error.status) && error.status >= 400 && error.status <= 599
      ? error.status
      : 500;

  const message =
    NODE_ENV === "production"
      ? "Internal server error."
      : error.message || "Something went wrong.";

  res.status(statusCode).json({
    success: false,
    message,
  });
});

// ========================================
// 25. START SERVER
// ========================================

async function startServer() {
  let server;

  try {
    if (!MONGODB_URI) {
      throw new Error("MONGODB_URI is missing.");
    }

    if (!BETTER_AUTH_SECRET || BETTER_AUTH_SECRET.length < 32) {
      throw new Error(
        "BETTER_AUTH_SECRET must contain at least 32 characters.",
      );
    }

    if (!BETTER_AUTH_URL) {
      throw new Error("BETTER_AUTH_URL is missing.");
    }

    if (!CLIENT_URL) {
      throw new Error("CLIENT_URL is missing.");
    }

    // Connect MongoDB
    await client.connect();

    db = client.db(DB_NAME);

    await db.command({ ping: 1 });

    console.log("MongoDB connected successfully.");

    // Initialize BetterAuth
    initializeAuth();

    // Start Express Server
    server = app.listen(PORT, () => {
      console.log("--------------------------------------");
      console.log("          PIZZAHUB API SERVER");
      console.log("--------------------------------------");
      console.log(`Environment: ${NODE_ENV}`);
      console.log(`Server: http://localhost:${PORT}`);
      console.log(`Database: ${DB_NAME}`);
      console.log(`Auth: ${BETTER_AUTH_URL}/api/auth`);
      console.log("--------------------------------------");
      console.log("Server is ready.");
    });

    // Graceful Shutdown
    const shutdown = (signal) => {
      console.log(`${signal} received. Shutting down...`);

      server.close(async (error) => {
        try {
          await client.close();

          if (error) {
            console.error("Server shutdown error:", error);
            process.exitCode = 1;
            return;
          }

          console.log("MongoDB connection closed.");
          console.log("PizzaHub server stopped.");
        } catch (shutdownError) {
          console.error(shutdownError);
          process.exitCode = 1;
        }
      });
    };

    process.once("SIGINT", () => shutdown("SIGINT"));
    process.once("SIGTERM", () => shutdown("SIGTERM"));
  } catch (error) {
    console.error("Failed to start PizzaHub Server:");
    console.error(error.message);

    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }

    await client.close().catch(() => {});

    process.exitCode = 1;
  }
}

// ========================================
// 26. ADMIN PROMOTION COMMAND
// npm run make-admin -- admin@example.com
// ========================================

async function runMakeAdmin(email) {
  const adminEmail = email?.trim().toLowerCase();

  if (!adminEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) {
    throw new Error("Usage: npm run make-admin -- user@example.com");
  }

  if (!MONGODB_URI) {
    throw new Error("MONGODB_URI is missing.");
  }

  try {
    await client.connect();

    db = client.db(DB_NAME);

    const users = db.collection("user");

    const user = await users.findOne({
      email: adminEmail,
    });

    if (!user) {
      throw new Error(`No registered account found for ${adminEmail}.`);
    }

    if (user.isBlocked === true) {
      throw new Error("This user account is blocked.");
    }

    if (user.role === "admin") {
      console.log(`${adminEmail} is already an Admin.`);
    } else {
      const result = await users.updateOne(
        {
          _id: user._id,
        },
        {
          $set: {
            role: "admin",
            updatedAt: new Date(),
          },
        },
      );

      if (result.modifiedCount !== 1) {
        throw new Error("Failed to assign Admin role.");
      }

      console.log("Admin role assigned successfully.");
    }

    console.log("Email:", adminEmail);
    console.log("Role: admin");
  } finally {
    await client.close();
  }
}

// ========================================
// 27. APPLICATION ENTRY POINT
// ========================================

if (process.argv[2] === "make-admin") {
  runMakeAdmin(process.argv[3]).catch((error) => {
    console.error("Admin promotion failed:", error.message);
    process.exitCode = 1;
  });
} else {
  startServer();
}
