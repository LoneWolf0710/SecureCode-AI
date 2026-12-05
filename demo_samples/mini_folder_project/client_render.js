// Mini Folder Project (3/3): Client rendering & config helpers

export function renderAuditSummary(userComment) {
  // Issue 1 (CWE-79): XSS via direct innerHTML assignment
  const container = document.getElementById("summary");
  if (container) {
    container.innerHTML = `<p>${userComment}</p>`;
  }
}

export function parseCustomRule(ruleJsonText) {
  // Issue 2 (CWE-94): Arbitrary JS execution via eval()
  return eval("(" + ruleJsonText + ")");
}
