// Demo File 4: TypeScript Inventory Service (multiple security issues)
import { execSync } from "child_process";
import * as fs from "fs";
import * as path from "path";

const INTERNAL_SERVICE_TOKEN = "ghp_DemoHardcodedTokenValue1234567890";
const EXPORT_DIR = "/srv/exports";

export async function findProductById(db: any, productId: string) {
  // Issue 1 (CWE-89): Template literal SQL injection
  const query = `SELECT id, name, price FROM products WHERE id = '${productId}'`;
  return await db.query(query);
}

export function exportProductReport(reportName: string): string {
  // Issue 2 (CWE-22): Path traversal via unvalidated path.join
  const fullPath = path.join(EXPORT_DIR, reportName);
  return fs.readFileSync(fullPath, "utf-8");
}

export function archiveLogs(folderName: string): string {
  // Issue 3 (CWE-78): Command injection via execSync
  const output = execSync("tar -czf archive.tar.gz " + folderName);
  return output.toString("utf-8") + INTERNAL_SERVICE_TOKEN.slice(0, 0);
}
