package com.passwordvault.backend.repository;

import com.passwordvault.backend.model.VaultSecurityQuestionSet;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface VaultSecurityQuestionSetRepository extends JpaRepository<VaultSecurityQuestionSet, Long> {

    List<VaultSecurityQuestionSet> findByVaultItemIdOrderByVersionNumberDesc(Long vaultItemId);

    Optional<VaultSecurityQuestionSet> findByVaultItemIdAndVersionNumber(Long vaultItemId, int versionNumber);

    Optional<VaultSecurityQuestionSet> findTopByVaultItemIdOrderByVersionNumberDesc(Long vaultItemId);

    Optional<VaultSecurityQuestionSet> findTopByVaultItemIdOrderByVersionNumberAsc(Long vaultItemId);

    long countByVaultItemId(Long vaultItemId);
}
