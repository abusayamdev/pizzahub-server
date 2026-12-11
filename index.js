import "dotenv/config";

import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";

import { MongoClient } from "mongodb";

import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { toNodeHandler, fromNodeHeaders } from "better-auth/node";
import { createAuthMiddleware, APIError } from "better-auth/api";

// ========================================
// Environment Configuration
// ========================================

const PORT = Number(process.env.PORT) || 5000;

const NODE_ENV = process.env.NODE_ENV || "development";

const CLIENT_URL = process.env.CLIENT_URL || "http://localhost:3000";

const MONGODB_URI = process.env.MONGODB_URI;

const DB_NAME = process.env.DB_NAME || "pizzahub";

const BETTER_AUTH_URL = process.env.BETTER_AUTH_URL || "http://localhost:5000";

const BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET;

// ========================================
// Express Application
// ========================================

const app = express();

app.disable("x-powered-by");

// ========================================
// MongoDB Configuration
// ========================================

const client = new MongoClient(MONGODB_URI || "");

let db;

// ========================================
// BetterAuth Configuration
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
          type: ["customer", "vendor"],
          required: false,
          defaultValue: "customer",
          input: true,
        },

        // Server-controlled account status
        isBlocked: {
          type: "boolean",
          required: false,
          defaultValue: false,
          input: false,
        },
      },
    },

    // Server-side Registration Validation
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path === "/sign-up/email") {
          const { password, role } = ctx.body ?? {};

          // Password validation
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

          // Public registration only allows Customer and Vendor
          if (role !== undefined && role !== "customer" && role !== "vendor") {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid account role.",
            });
          }
        }
      }),
    },
  });

  console.log("BetterAuth initialized successfully.");
}

// ========================================
// Security & CORS Middleware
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
// BetterAuth Express Handler
// IMPORTANT: Must be before express.json()
// ========================================

app.all("/api/auth/*splat", (req, res, next) => {
  return toNodeHandler(auth)(req, res, next);
});

// ========================================
// Body Parsers
// ========================================

app.use(express.json({ limit: "1mb" }));

app.use(
  express.urlencoded({
    extended: true,
    limit: "1mb",
  }),
);

// ========================================
// Authentication Middleware
// ========================================

// Verify BetterAuth session

const verifySession = async (req, res, next) => {
  try {
    const session = await auth.api.getSession({
      headers: fromNodeHeaders(req.headers),
    });

    if (!session) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized. Please login first.",
      });
    }

    // Attach authenticated user and session
    req.user = session.user;
    req.session = session.session;

    next();
  } catch (error) {
    next(error);
  }
};

// ========================================
// Blocked Account Middleware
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
// Role-Based Authorization Middleware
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
// Root API
// ========================================

app.get("/", (req, res) => {
  res.status(200).json({
    success: true,
    message: "Welcome to PizzaHub API.",
    version: "1.0.0",
  });
});

// ========================================
// Health Check API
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
// Database Test API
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
// Protected API - Any Authenticated User
// ========================================

app.get("/api/protected", verifySession, verifyNotBlocked, (req, res) => {
  res.status(200).json({
    success: true,
    message: "Authentication verified successfully.",
    data: {
      user: {
        id: req.user.id,
        name: req.user.name,
        email: req.user.email,
        role: req.user.role,
      },
    },
  });
});

// ========================================
// Customer Protected API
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
// Vendor Protected API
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
// Admin Protected API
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
// 404 Handler
// ========================================

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found.",
    path: req.originalUrl,
  });
});

// ========================================
// Global Error Handler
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
// Start Server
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

startServer();
