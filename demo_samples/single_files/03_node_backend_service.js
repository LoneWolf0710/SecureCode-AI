// Demo File 3: Node.js Backend Service (multiple security issues)
const { exec } = require("child_process");
const crypto = require("crypto");

function hashApiToken(token) {
  // Issue 1 (CWE-327): Weak MD5 hashing algorithm
  return crypto.createHash("md5").update(token).digest("hex");
}

function lookupDomain(domain, callback) {
  // Issue 2 (CWE-78): Shell command injection via child_process.exec
  exec("nslookup " + domain, (err, stdout, stderr) => {
    if (err) return callback(err, null);
    return callback(null, stdout);
  });
}

function renderProfileBanner(username) {
  // Issue 3 (CWE-79): Unescaped user input interpolated into HTML
  return `<div class="banner">Welcome back, ${username}!</div>`;
}

function evaluateFilterExpression(expr) {
  // Issue 4 (CWE-94): Dynamic code execution via eval()
  return eval("(" + expr + ")");
}

module.exports = {
  hashApiToken,
  lookupDomain,
  renderProfileBanner,
  evaluateFilterExpression,
};
