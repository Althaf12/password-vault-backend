package com.passwordvault.backend.repository;

import com.passwordvault.backend.model.VaultMfaRecoveryCode;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface VaultMfaRecoveryCodeRepository extends JpaRepository<VaultMfaRecoveryCode, Long> {

    List<VaultMfaRecoveryCode> findByUserIdAndUsedAtIsNull(String userId);

    long countByUserIdAndUsedAtIsNull(String userId);

    @Modifying
    @Query("delete from VaultMfaRecoveryCode c where c.userId = :userId")
    void deleteAllForUser(String userId);
}
