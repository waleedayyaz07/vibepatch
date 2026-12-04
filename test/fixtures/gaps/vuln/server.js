const express = require("express");
const mongoose = require("mongoose");
const libxml = require("libxmljs");
const User = mongoose.model("User");
const app = express();
app.use(express.json());
app.post("/login", async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  res.json({ ok: !!user });
});
app.post("/import", (req, res) => {
  const doc = libxml.parseXml(req.body.xml, { noent: true });
  res.json({ root: doc.root().name() });
});
app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});
app.listen(3000);
