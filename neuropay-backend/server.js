// server.js
import express from "express";
import cors from "cors";
import bodyParser from "body-parser";
import dotenv from "dotenv";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import multer from "multer";
import sqlite3 from "sqlite3";
import { open } from "sqlite";
import fs from "fs";
import path from "path";

dotenv.config();

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "dev_secret";
const DB_FILE = process.env.DATABASE_FILE || "./data.db";
const UPLOAD_DIR = process.env.UPLOAD_DIR || "./uploads";
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "http://localhost:5173";

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const upload = multer({ dest: UPLOAD_DIR });

const app = express();
app.use(
  cors({
    origin: FRONTEND_ORIGIN,
    credentials: true,
  })
);
app.use(bodyParser.json());

// sqlite init
let db;
(async () => {
  db = await open({ filename: DB_FILE, driver: sqlite3.Database });
  await db.exec(`PRAGMA foreign_keys = ON;`);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      fullName TEXT,
      email TEXT UNIQUE,
      mobile TEXT UNIQUE,
      passwordHash TEXT,
      profile TEXT
    );
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER UNIQUE,
      wallet REAL DEFAULT 0,
      bank REAL DEFAULT 0,
      FOREIGN KEY(userId) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS kyc (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER,
      idType TEXT,
      idNumber TEXT,
      docPath TEXT,
      selfiePath TEXT,
      status TEXT DEFAULT 'pending',
      FOREIGN KEY(userId) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS txns (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER,
      toId TEXT,
      amount REAL,
      note TEXT,
      createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(userId) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  console.log("DB initialized");
})();

// auth middleware
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ message: "Missing auth" });
  const token = auth.split(" ")[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ message: "Invalid token" });
  }
}

/* --------- Routes --------- */

/* Register with validation */
app.post("/api/auth/register", async (req, res) => {
  try {
    const { fullName, email, mobile, password, profile } = req.body;

    // validation
    if (!fullName || fullName.trim().length < 2)
      return res
        .status(400)
        .json({ message: "Full name required (min 2 chars)" });
    if (!email || !email.includes("@"))
      return res.status(400).json({ message: "Valid email required" });
    if (!mobile || !/^[0-9]{10}$/.test(mobile))
      return res.status(400).json({ message: "Mobile must be 10 digits" });
    if (!password || password.length < 6)
      return res
        .status(400)
        .json({ message: "Password must be at least 6 chars" });

    // ensure email/mobile unique
    const existingEmail = await db.get(
      "SELECT id FROM users WHERE email = ?",
      email
    );
    if (existingEmail)
      return res.status(400).json({ message: "Email already registered" });
    const existingMobile = await db.get(
      "SELECT id FROM users WHERE mobile = ?",
      mobile
    );
    if (existingMobile)
      return res.status(400).json({ message: "Mobile already registered" });

    const passwordHash = await bcrypt.hash(password, 10);
    const r = await db.run(
      "INSERT INTO users (fullName, email, mobile, passwordHash, profile) VALUES (?,?,?,?,?)",
      [fullName, email, mobile, passwordHash, profile || "standard"]
    );
    const userId = r.lastID;
    await db.run("INSERT INTO accounts (userId, wallet, bank) VALUES (?,?,?)", [
      userId,
      0,
      0,
    ]);
    const token = jwt.sign({ userId }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ success: true, userId, token });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

/* Login */
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !email.includes("@"))
      return res.status(400).json({ message: "Valid email required" });
    if (!password)
      return res.status(400).json({ message: "Password required" });

    const user = await db.get("SELECT * FROM users WHERE email = ?", email);
    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ message: "Invalid credentials" });

    const token = jwt.sign({ userId: user.id }, JWT_SECRET, {
      expiresIn: "7d",
    });
    res.json({
      success: true,
      token,
      user: { id: user.id, fullName: user.fullName, email: user.email },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

/* Get profile (token validation) */
app.get("/api/auth/me", authMiddleware, async (req, res) => {
  const user = await db.get(
    "SELECT id, fullName, email, mobile, profile FROM users WHERE id = ?",
    req.user.userId
  );
  res.json({ user });
});

/* OTP dev endpoints (do not use in prod) */
app.post("/api/auth/send-otp", (req, res) => {
  const { mobile } = req.body;
  if (!mobile || !/^[0-9]{10}$/.test(mobile))
    return res.status(400).json({ message: "10-digit mobile required" });
  const code = Math.floor(100000 + Math.random() * 900000);
  // in prod send SMS; for dev we return code (so frontend can show)
  console.log(`Dev OTP for ${mobile}: ${code}`);
  res.json({ success: true, code });
});

/* KYC upload */
app.post(
  "/api/kyc/submit",
  authMiddleware,
  upload.fields([{ name: "document" }, { name: "selfie" }]),
  async (req, res) => {
    try {
      const userId = req.user.userId;
      const { idType, idNumber } = req.body;
      const docPath = req.files["document"]?.[0]?.path || null;
      const selfiePath = req.files["selfie"]?.[0]?.path || null;
      await db.run(
        "INSERT INTO kyc (userId, idType, idNumber, docPath, selfiePath, status) VALUES (?,?,?,?,?,?)",
        [userId, idType || "", idNumber || "", docPath, selfiePath, "pending"]
      );
      res.json({ success: true, status: "pending" });
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

/* Validate bank (dummy) */
app.post("/api/banking/validate", authMiddleware, (req, res) => {
  res.json({ success: true });
});

/* Send money */
app.post("/api/transactions/send", authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const { recipient, amount, note } = req.body;
    const n = Number(amount);
    if (!recipient || !n || n <= 0)
      return res.status(400).json({ message: "Invalid recipient/amount" });

    // check balance
    const acc = await db.get(
      "SELECT wallet FROM accounts WHERE userId = ?",
      userId
    );
    const wallet = acc?.wallet ?? 0;
    if (wallet < n)
      return res.status(400).json({ message: "Insufficient balance" });

    await db.run("UPDATE accounts SET wallet = wallet - ? WHERE userId = ?", [
      n,
      userId,
    ]);
    const r = await db.run(
      "INSERT INTO txns (userId, toId, amount, note) VALUES (?,?,?,?)",
      [userId, recipient, n, note || ""]
    );
    const txnId = `txn_${r.lastID}_${Date.now()}`;
    res.json({ success: true, transactionId: txnId, amount: n, recipient });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

/* Credit wallet (dev helper) */
app.post("/api/account/credit", authMiddleware, async (req, res) => {
  const userId = req.user.userId;
  const { amount } = req.body;
  const n = Number(amount) || 0;
  await db.run("UPDATE accounts SET wallet = wallet + ? WHERE userId = ?", [
    n,
    userId,
  ]);
  const acc = await db.get(
    "SELECT wallet, bank FROM accounts WHERE userId = ?",
    userId
  );
  res.json({
    success: true,
    wallet: acc.wallet,
    bank: acc.bank,
    balance: (acc.wallet || 0) + (acc.bank || 0),
  });
});

/* Balance */
app.get("/api/account/balance", authMiddleware, async (req, res) => {
  const userId = req.user.userId;
  const acc = await db.get(
    "SELECT wallet, bank FROM accounts WHERE userId = ?",
    userId
  );
  res.json({
    balance: (acc?.wallet || 0) + (acc?.bank || 0),
    wallet: acc?.wallet || 0,
    bank: acc?.bank || 0,
  });
});

/* Transaction history */
app.get("/api/transactions/history", authMiddleware, async (req, res) => {
  const userId = req.user.userId;
  const limit = parseInt(req.query.limit || 50, 10);
  const offset = parseInt(req.query.offset || 0, 10);
  const txns = await db.all(
    "SELECT id, toId AS recipient, amount, note, createdAt FROM txns WHERE userId = ? ORDER BY createdAt DESC LIMIT ? OFFSET ?",
    [userId, limit, offset]
  );
  res.json({ transactions: txns });
});

/* static uploads (dev) */
app.use("/uploads", express.static(path.resolve(UPLOAD_DIR)));

/* start */
app.listen(PORT, () =>
  console.log(`✅ NeuroPay API running on http://localhost:${PORT}`)
);
