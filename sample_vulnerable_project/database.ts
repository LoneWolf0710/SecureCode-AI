export async function getProduct(db: any, productId: string) {
    // FLAW 8 (CWE-89): SQL Injection in TypeScript via template literal
    const query = `SELECT * FROM products WHERE id = ${productId}`;
    return await db.query(query);
}
