require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const { MongoClient } = require("mongodb");

// ========================================
// Environment Configuration
// ========================================

const app = express();

const PORT = Number(process.env.PORT) || 5000;
const NODE_ENV = process.env.NODE_ENV || "development";
const CLIENT_URL = process.env.CLIENT_URL || "http://localhost:3000";

const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME = process.env.DB_NAME || "pizzahub";

// ========================================
// MongoDB Configuration
// ========================================

let client;
let db;

async function connectDB() {
  if (!MONGODB_URI) {
    throw new Error("MONGODB_URI is missing from environment variables.");
  }

  client = new MongoClient(MONGODB_URI, {
    serverSelectionTimeoutMS: 10000,
  });

  await client.connect();

  db = client.db(DB_NAME);

  // Verify database connection
  await db.command({ ping: 1 });

  console.log("MongoDB connected successfully.");
  console.log(`Database: ${DB_NAME}`);

  return db;
}

// ========================================
// Global Middleware
// ========================================

app.disable("x-powered-by");

app.use(helmet());

app.use(
  cors({
    origin: CLIENT_URL,
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
  }),
);

app.use(morgan(NODE_ENV === "production" ? "combined" : "dev"));

app.use(express.json({ limit: "1mb" }));

app.use(express.urlencoded({ extended: true, limit: "1mb" }));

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
// MongoDB Test API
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
// Not Found Handler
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

  const statusCode = Number.isInteger(error.status) ? error.status : 500;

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
  try {
    // Connect database before starting API server
    await connectDB();

    const server = app.listen(PORT, () => {
      console.log("------------------------------------");
      console.log("       PIZZAHUB API SERVER");
      console.log("------------------------------------");
      console.log(`Environment: ${NODE_ENV}`);
      console.log(`Server URL: http://localhost:${PORT}`);
      console.log(`Database: ${DB_NAME}`);
      console.log("------------------------------------");
      console.log("Server is ready to accept requests.");
      console.log("------------------------------------");
    });

    // Graceful Shutdown
    const shutdown = (signal) => {
      console.log(`${signal} received. Closing server...`);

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
        } catch (closeError) {
          console.error("Database shutdown error:", closeError);
          process.exitCode = 1;
        }
      });
    };

    process.once("SIGINT", () => shutdown("SIGINT"));
    process.once("SIGTERM", () => shutdown("SIGTERM"));
  } catch (error) {
    console.error("Failed to start PizzaHub Server:");
    console.error(error.message);

    if (client) {
      await client.close().catch(() => {});
    }

    process.exitCode = 1;
  }
}

startServer();
