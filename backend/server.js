const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
require("dotenv").config();

const app = express();
const allowedOrigins = [
  "http://localhost:5173",
  "https://jwt-student-app3-frontend.onrender.com"
];

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Not allowed by CORS"));
  }
}));
app.use(express.json());

if (!process.env.JWT_SECRET) {
  throw new Error("JWT_SECRET environment variable is required");
}

// Demo user and student data are held in memory and reset when the service restarts.
let users = [];
let students = [
  { id: 1, name: "Ravi", course: "Java Full Stack" },
  { id: 2, name: "Kiran", course: "ReactJS" },
  { id: 3, name: "Suresh", course: "Angular" }
];

async function initializeUser() {
  const hashedPassword = await bcrypt.hash("admin123", 10);
  users.push({ id: 1, username: "admin", password: hashedPassword });
}

app.get("/health", (req, res) => res.json({ status: "ok" }));

app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ message: "Invalid username or password" });

  const validPassword = await bcrypt.compare(password, user.password);
  if (!validPassword) return res.status(401).json({ message: "Invalid username or password" });

  const token = jwt.sign(
    { id: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || "1h" }
  );

  res.json({ message: "Login successful", token, username: user.username });
});

function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Access denied. Token missing." });
  }
  try {
    req.user = jwt.verify(authHeader.split(" ")[1], process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(403).json({ message: "Invalid or expired token" });
  }
}

app.get("/api/students", verifyToken, (req, res) => {
  res.json({ message: "Students retrieved successfully", user: req.user.username, students });
});

app.post("/api/students", verifyToken, (req, res) => {
  const { name, course } = req.body;
  if (!name || !course) return res.status(400).json({ message: "Name and course are required" });
  const newStudent = { id: Date.now(), name, course };
  students.push(newStudent);
  res.status(201).json({ message: "Student added successfully", student: newStudent });
});

app.delete("/api/students/:id", verifyToken, (req, res) => {
  const id = Number(req.params.id);
  const initialLength = students.length;
  students = students.filter(s => s.id !== id);
  if (students.length === initialLength) return res.status(404).json({ message: "Student not found" });
  res.json({ message: "Student deleted successfully" });
});

const PORT = process.env.PORT || 5000;
initializeUser().then(() => {
  app.listen(PORT, "0.0.0.0", () => console.log(`Server running on port ${PORT}`));
}).catch(error => {
  console.error("Failed to initialize application:", error);
  process.exit(1);
});
