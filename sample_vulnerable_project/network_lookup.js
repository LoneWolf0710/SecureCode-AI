const { exec } = require("child_process");

function checkDNS(domain, callback) {
    // FLAW 7 (CWE-78): Command Injection in Node.js
    exec("nslookup " + domain, (err, stdout, stderr) => {
        callback(stdout);
    });
}

module.exports = { checkDNS };
