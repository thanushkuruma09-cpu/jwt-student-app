const http = require("http");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
require("dotenv").config();

if (!process.env.JWT_SECRET) {
  throw new Error("JWT_SECRET environment variable is required");
}

const allowedOrigins = [
  "http://localhost:5173",
  process.env.FRONTEND_URL
].filter(Boolean);

let users = [];
let students = [
  { id: 1, name: "Ravi", course: "Java Full Stack" },
  { id: 2, name: "Kiran", course: "ReactJS" },
  { id: 3, name: "Suresh", course: "Angular" }
];

function send(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > 1_000_000) {
        reject(new Error("Request body too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); }
      catch { reject(new Error("Invalid JSON")); }
    });
    req.on("error", reject);
  });
}

function getUser(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) return null;
  try {
    return jwt.verify(header.slice(7), process.env.JWT_SECRET);
  } catch {
    return null;
  }
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  const url = new URL(req.url, "http://localhost");
  try {
    if (req.method === "GET" && url.pathname === "/health") {
      return send(res, 200, { status: "ok" });
    }

    if (req.method === "POST" && url.pathname === "/api/login") {
      const { username, password } = await readBody(req);
      const user = users.find(item => item.username === username);
      if (!user || !(await bcrypt.compare(password || "", user.password))) {
        return send(res, 401, { message: "Invalid username or password" });
      }
      const token = jwt.sign(
        { id: user.id, username: user.username },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRES_IN || "1h" }
      );
      return send(res, 200, { message: "Login successful", token, username: user.username });
    }

    if (url.pathname.startsWith("/api/students")) {
      const user = getUser(req);
      if (!user) return send(res, 401, { message: "Invalid, expired, or missing token" });

      if (req.method === "GET" && url.pathname === "/api/students") {
        return send(res, 200, {
          message: "Students retrieved successfully",
          user: user.username,
          students
        });
      }

      if (req.method === "POST" && url.pathname === "/api/students") {
        const { name, course } = await readBody(req);
        if (!name || !course) return send(res, 400, { message: "Name and course are required" });
        const student = { id: Date.now(), name, course };
        students.push(student);
        return send(res, 201, { message: "Student added successfully", student });
      }

      const match = url.pathname.match(/^\\/api\\/students\\/(\\d+)$/);
      if (req.method === "DELETE" && match) {
        const id = Number(match[1]);
        const before = students.length;
        students = students.filter(student => student.id !== id);
        if (students.length === before) return send(res, 404, { message: "Student not found" });
        return send(res, 200, { message: "Student deleted successfully" });
      }
    }

    return send(res, 404, { message: "Route not found" });
  } catch (error) {
    console.error("Request failed:", error);
    return send(res, error.message === "Invalid JSON" ? 400 : 500, {
      message: error.message || "Internal server error"
    });
  }
});

async function start() {
  const hashedPassword = await bcrypt.hash("admin123", 10);
  users.push({ id: 1, username: "admin", password: hashedPassword });
  const port = process.env.PORT || 5000;
  server.listen(port, "0.0.0.0", () => console.log(`Server running on port ${port}`));
}

start().catch(error => {
  console.error("Failed to initialize application:", error);
  process.exit(1);
});
