const express = require("express");
const mongoose = require("mongoose");
const libxml = require("libxmljs");
const escapeHtml = require("escape-html");
const User = mongoose.model("User");
const app = express();
app.use(express.json());
app.post("/login", async (req, res) => {
  const user = await User.findOne({ username: String(req.body.username) });
  res.json({ ok: !!user });
});
app.post("/import", (req, res) => {
  const doc = libxml.parseXml(req.body.xml);
  res.json({ root: doc.root().name() });
});
app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});
app.get("/list", (req, res) => {
  const found = [1, 2, 3].find((x) => x === 2);
  res.json({ found });
});
app.listen(3000);
