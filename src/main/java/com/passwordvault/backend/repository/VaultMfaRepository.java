package com.passwordvault.backend.repository;

import com.passwordvault.backend.model.VaultMfa;
import org.springframework.data.jpa.repository.JpaRepository;

public interface VaultMfaRepository extends JpaRepository<VaultMfa, String> {
}
