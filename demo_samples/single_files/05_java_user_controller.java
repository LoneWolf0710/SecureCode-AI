// Demo File 5: Java User Controller (multiple security issues)
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class UserController {
    private static final String BASE_UPLOAD_DIR = "/var/data/user_files";

    public ResultSet getUserByEmail(Connection conn, String email) throws Exception {
        // Issue 1 (CWE-89): Direct SQL concatenation in Statement.executeQuery
        Statement stmt = conn.createStatement();
        String sql = "SELECT id, email, role FROM users WHERE email = '" + email + "'";
        return stmt.executeQuery(sql);
    }

    public byte[] readAttachment(String fileName) throws IOException {
        // Issue 2 (CWE-22): Unsanitized file path allows path traversal
        File file = new File(BASE_UPLOAD_DIR + "/" + fileName);
        return Files.readAllBytes(file.toPath());
    }

    public Process pingHost(String host) throws IOException {
        // Issue 3 (CWE-78): OS command injection via Runtime.exec
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public byte[] weakDigest(String secret) throws Exception {
        // Issue 4 (CWE-327): Weak MD5 digest
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(secret.getBytes("UTF-8"));
    }
}
