package com.passwordvault.backend.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Closing an Eternivity account. The vault sends nothing by itself, so only erasing has work to do. */
@Service
public class AccountService {

    private static final Logger logger = LoggerFactory.getLogger(AccountService.class);
    private static final String ITEMS = "(SELECT vault_item_id FROM vault_items WHERE user_id = ?)";

    private final JdbcTemplate jdbc;

    public AccountService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void pause(String userId) {
        // Nothing runs in the background here, and nobody can sign in to a closing account
    }

    public void resume(String userId) {
        // See pause
    }

    /**
     * Removes every row of the user's, or none. Written out table by table, children first, because the
     * oldest tables were made by hand and their foreign keys are not recorded in this repository.
     */
    @Transactional
    @CacheEvict(cacheNames = "users", allEntries = true)
    public void erase(String userId) {
        jdbc.update("DELETE FROM vault_security_question_sets WHERE vault_item_id IN " + ITEMS, userId);
        jdbc.update("DELETE FROM vault_item_versions WHERE vault_item_id IN " + ITEMS, userId);
        for (String table : new String[]{"vault_view_sessions", "deleted_vault_items", "vault_audit_logs", "vault_items",
                "vault_mfa_recovery_codes", "vault_mfa", "user_crypto_settings", "users"}) {
            jdbc.update("DELETE FROM " + table + " WHERE user_id = ?", userId);
        }
        logger.info("Erased everything of user {}", userId);
    }
}
