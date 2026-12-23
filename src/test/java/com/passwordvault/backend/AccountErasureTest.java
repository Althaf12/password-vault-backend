package com.passwordvault.backend;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import ch.vorburger.mariadb4j.DB;
import ch.vorburger.mariadb4j.DBConfigurationBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.net.http.HttpClient;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The whole application on a throwaway MariaDB. Its tables are made from the entities, with foreign keys
 * and no cascades, which is the strictest the hand-made production tables can be.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AccountErasureTest {

    private static final String SECRET = "test-only-secret-that-is-long-enough-for-hmac-signing!!";
    private static boolean keysAdded;

    private final HttpClient http = HttpClient.newHttpClient();

    @Autowired
    JdbcTemplate jdbc;

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        DB db = DB.newEmbeddedDB(DBConfigurationBuilder.newBuilder().setPort(0).build());
        db.start();
        db.createDB("vault_test");
        String url = "jdbc:mysql://localhost:" + db.getConfiguration().getPort() + "/vault_test?useSSL=false&allowPublicKeyRetrieval=true";
        registry.add("spring.datasource.url", () -> url);
        registry.add("spring.datasource.username", () -> "root");
        registry.add("spring.datasource.password", () -> "");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "create");
        registry.add("spring.cloud.vault.enabled", () -> false);
        registry.add("jwt.secret", () -> SECRET);
        registry.add("app.mfa.encryption-key", () -> "test-only-vault-mfa-key-0123456789abcdef");
        registry.add("app.cors.allowed-origins", () -> "http://app.test");
    }

    @BeforeEach
    void strictForeignKeys() {
        if (keysAdded) return;
        keysAdded = true;
        for (String t : List.of("vault_item_versions", "vault_security_question_sets", "vault_view_sessions",
                "deleted_vault_items", "vault_audit_logs")) {
            jdbc.execute("ALTER TABLE " + t + " ADD FOREIGN KEY (vault_item_id) REFERENCES vault_items (vault_item_id)");
        }
        for (String t : List.of("vault_items", "vault_view_sessions", "deleted_vault_items", "vault_audit_logs",
                "vault_mfa", "vault_mfa_recovery_codes", "user_crypto_settings")) {
            jdbc.execute("ALTER TABLE " + t + " ADD FOREIGN KEY (user_id) REFERENCES users (user_id)");
        }
    }

    /** A user with a row in every table. */
    private String filled() {
        String user = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO users (user_id, status, created_at, last_seen_at) VALUES (?, 'ACTIVE', NOW(), NOW())", user);
        jdbc.update("INSERT INTO user_crypto_settings (user_id, kdf_algorithm, kdf_salt, kdf_iterations, created_at, updated_at)"
                + " VALUES (?, 'Argon2id', 'salt', 3, NOW(), NOW())", user);
        jdbc.update("INSERT INTO vault_mfa (user_id, secret_encrypted, failed_attempts, created_at, updated_at) VALUES (?, 's', 0, NOW(), NOW())", user);
        jdbc.update("INSERT INTO vault_mfa_recovery_codes (user_id, code_hash, created_at) VALUES (?, 'h', NOW())", user);
        jdbc.update("INSERT INTO vault_items (user_id, title, status, current_version, created_at, updated_at)"
                + " VALUES (?, 'Bank', 'ACTIVE', 1, NOW(), NOW())", user);
        Long item = jdbc.queryForObject("SELECT vault_item_id FROM vault_items WHERE user_id = ?", Long.class, user);
        jdbc.update("INSERT INTO vault_item_versions (vault_item_id, version_number, password_encrypted, encryption_iv, encryption_algo, created_at, created_by)"
                + " VALUES (?, 1, 'p', 'iv', 'AES-256-GCM', NOW(), ?)", item, user);
        jdbc.update("INSERT INTO vault_security_question_sets (vault_item_id, version_number, payload_encrypted, payload_iv, encryption_algo, created_at, created_by)"
                + " VALUES (?, 1, 'p', 'iv', 'AES-256-GCM', NOW(), ?)", item, user);
        jdbc.update("INSERT INTO vault_view_sessions (user_id, vault_item_id, viewed_at) VALUES (?, ?, NOW())", user, item);
        jdbc.update("INSERT INTO deleted_vault_items (user_id, vault_item_id, deleted_at) VALUES (?, ?, NOW())", user, item);
        jdbc.update("INSERT INTO vault_audit_logs (user_id, vault_item_id, action_type, action_timestamp, status)"
                + " VALUES (?, ?, 'VIEW', NOW(), 'SUCCESS')", user, item);
        return user;
    }

    @Test
    void eraseRemovesEveryRowOfThatUserAndNobodyElses() throws Exception {
        filled();
        Map<String, Long> before = rows();
        String leaving = filled();
        Map<String, Long> filled = rows();
        for (String table : before.keySet()) {
            assertThat(filled.get(table)).as(table + " is part of this test").isGreaterThan(before.get(table));
        }

        account("pause", leaving, 204);
        account("resume", leaving, 204);
        assertThat(rows()).isEqualTo(filled);
        account("erase", leaving, 204);
        assertThat(rows()).isEqualTo(before);
        account("erase", leaving, 204);
        assertThat(rows()).isEqualTo(before);
    }

    @Test
    void onlyAuthsOwnTokenForThatActionWorks() throws Exception {
        String user = filled();
        Map<String, Long> before = rows();
        assertThat(account("erase", null)).isEqualTo(401);
        assertThat(account("erase", "nonsense")).isEqualTo(401);
        assertThat(account("erase", serviceToken(user, "access", "erase"))).as("a sign-in token").isEqualTo(401);
        assertThat(account("erase", serviceToken(user, "account_service", "pause"))).as("a token to pause").isEqualTo(401);
        assertThat(rows()).isEqualTo(before);
    }

    /** How many rows each table has, so a leftover anywhere shows, also in tables added later. */
    private Map<String, Long> rows() {
        Map<String, Long> out = new TreeMap<>();
        for (String t : jdbc.queryForList("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()"
                + " AND table_type = 'BASE TABLE' AND table_name <> 'flyway_schema_history'", String.class)) {
            out.put(t, jdbc.queryForObject("SELECT COUNT(*) FROM `" + t + "`", Long.class));
        }
        return out;
    }

    private static String serviceToken(String userId, String type, String action) {
        return Jwts.builder().subject(userId).claim("type", type).claim("action", action)
                .expiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8))).compact();
    }

    private int account(String path, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/internal/account/" + path))
                .POST(HttpRequest.BodyPublishers.noBody());
        if (token != null) b.header("Authorization", "Bearer " + token);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString()).statusCode();
    }

    private void account(String action, String userId, int expected) throws Exception {
        assertThat(account(action, serviceToken(userId, "account_service", action))).isEqualTo(expected);
    }
}
