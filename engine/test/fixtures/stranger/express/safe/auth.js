const jwt = require("jsonwebtoken");
exports.requireAuth = (req, res, next) => {
  try { req.user = jwt.verify(req.get("authorization").slice(7), process.env.JWT_SECRET); next(); } catch { res.status(401).end(); }
};
exports.requireAdmin = (req, res, next) => (req.user.role === "admin" ? next() : res.status(403).end());
