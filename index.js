import "dotenv/config";

import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";

import { MongoClient, ObjectId } from "mongodb";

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
function formatMenuItem(item) {
  return {
    id: String(item._id),
    vendorId: String(item.vendorId),
    name: item.name,
    description: item.description,
    price: item.price,
    category: item.category,
    imageUrl: item.imageUrl,
    status: item.status,
    isActive: item.isActive === true,
    rejectionReason: item.rejectionReason ?? null,
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
  };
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

const MENU_ITEM_FIELDS = ["name", "description", "price", "category", "imageUrl"];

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

    if (!session || !session.user?.id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized. Please login first.",
      });
    }

    // Get latest User information from MongoDB
    const currentUser = await db.collection("user").findOne(
      buildUserIdFilter(session.user.id),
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

    req.session = session.session;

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

    const filter = {
      status: "approved",
      isActive: true,
    };

    if (category && category.trim()) {
      filter.category = category.trim();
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
});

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
