package com.passwordvault.backend.service;

import com.passwordvault.backend.dto.CreateVaultItemRequest;
import com.passwordvault.backend.dto.KeyCheckRequest;
import com.passwordvault.backend.dto.SecurityQuestionSetRequest;
import com.passwordvault.backend.dto.UpdateVaultItemRequest;
import com.passwordvault.backend.exception.BadRequestException;
import com.passwordvault.backend.exception.ConflictException;
import com.passwordvault.backend.model.UserCryptoSettings;
import com.passwordvault.backend.model.VaultItem;
import com.passwordvault.backend.model.VaultSecurityQuestionSet;
import com.passwordvault.backend.repository.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Item details and security questions encrypted in the browser, and the key check. Mocks only. */
class EncryptedDetailsTest {

    private static final String ME = "11111111-1111-1111-1111-111111111111";
    private static final String UID = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";
    private static final String CT = Base64.getEncoder().encodeToString(new byte[40]);
    private static final String IV = Base64.getEncoder().encodeToString(new byte[12]);

    private final VaultItemRepository items = mock(VaultItemRepository.class);
    private final UserCryptoSettingsRepository crypto = mock(UserCryptoSettingsRepository.class);
    private final VaultSecurityQuestionSetRepository questions = mock(VaultSecurityQuestionSetRepository.class);
    private VaultService vault;

    @BeforeEach
    void setUp() {
        vault = new VaultService(crypto, items, mock(VaultItemVersionRepository.class), mock(VaultAuditLogRepository.class),
                mock(VaultViewSessionRepository.class), mock(DeletedVaultItemRepository.class), mock(AuditService.class),
                mock(UserService.class), questions);
        when(items.save(any())).thenAnswer(inv -> {
            VaultItem i = inv.getArgument(0);
            if (i.getVaultItemId() == null) i.setVaultItemId(7L);
            return i;
        });
        when(crypto.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(questions.save(any())).thenAnswer(inv -> inv.getArgument(0));
    }

    private VaultItem existing(boolean encrypted) {
        VaultItem item = new VaultItem();
        item.setVaultItemId(7L);
        item.setUserId(ME);
        item.setStatus("ACTIVE");
        item.setTitle(encrypted ? null : "Gmail");
        if (encrypted) {
            item.setItemUid(UID);
            item.setMetaEncrypted(new byte[40]);
        }
        when(items.findByVaultItemIdAndUserId(7L, ME)).thenReturn(Optional.of(item));
        return item;
    }

    @Test
    void createWithEncryptedDetailsKeepsNoPlainCopy() {
        CreateVaultItemRequest req = new CreateVaultItemRequest();
        req.setTitle("Gmail");
        req.setUsername("alex");
        req.setItemUid(UID);
        req.setMetaEncrypted(CT);
        req.setMetaIv(IV);
        req.setPasswordEncrypted(CT);
        req.setEncryptionIv(IV);

        var resp = vault.createVaultItem(ME, req, "ip", "ua");

        assertThat(resp.getTitle()).isNull();
        assertThat(resp.getUsername()).isNull();
        assertThat(resp.getItemUid()).isEqualTo(UID);
        assertThat(resp.getMetaEncrypted()).isEqualTo(CT);
    }

    @Test
    void encryptedDetailsNeedAnItemUid() {
        CreateVaultItemRequest req = new CreateVaultItemRequest();
        req.setMetaEncrypted(CT);
        req.setMetaIv(IV);
        req.setPasswordEncrypted(CT);
        req.setEncryptionIv(IV);
        assertThatThrownBy(() -> vault.createVaultItem(ME, req, "ip", "ua")).isInstanceOf(BadRequestException.class);
    }

    @Test
    void migratingAnOldEntryClearsItsPlainColumns() {
        VaultItem item = existing(false);
        UpdateVaultItemRequest req = new UpdateVaultItemRequest();
        req.setItemUid(UID);
        req.setMetaEncrypted(CT);
        req.setMetaIv(IV);

        vault.updateVaultItem(ME, 7L, req, "ip", "ua");

        assertThat(item.getTitle()).isNull();
        assertThat(item.getItemUid()).isEqualTo(UID);
        assertThat(item.getMetaEncrypted()).hasSize(40);
    }

    @Test
    void plainDetailsCannotBeWrittenBackOverEncryptedOnes() {
        existing(true);
        UpdateVaultItemRequest req = new UpdateVaultItemRequest();
        req.setTitle("Gmail");
        assertThatThrownBy(() -> vault.updateVaultItem(ME, 7L, req, "ip", "ua")).isInstanceOf(BadRequestException.class);
    }

    @Test
    void theItemUidCannotChange() {
        existing(true);
        UpdateVaultItemRequest req = new UpdateVaultItemRequest();
        req.setItemUid("00000000-0000-4000-8000-000000000000");
        assertThatThrownBy(() -> vault.updateVaultItem(ME, 7L, req, "ip", "ua")).isInstanceOf(BadRequestException.class);
    }

    @Test
    void theKeyCheckIsWrittenOnce() {
        UserCryptoSettings settings = new UserCryptoSettings();
        settings.setUserId(ME);
        settings.setKdfSalt(new byte[32]);
        when(crypto.findById(ME)).thenReturn(Optional.of(settings));

        assertThat(vault.saveKeyCheck(ME, new KeyCheckRequest(CT, IV)).getKeyCheckEncrypted()).isEqualTo(CT);
        assertThatThrownBy(() -> vault.saveKeyCheck(ME, new KeyCheckRequest(CT, IV))).isInstanceOf(ConflictException.class);
    }

    @Test
    void questionSetsAreNumberedAsAWhole() {
        VaultItem item = existing(true);
        VaultSecurityQuestionSet v2 = new VaultSecurityQuestionSet();
        v2.setVersionNumber(2);
        when(questions.findTopByVaultItemIdOrderByVersionNumberDesc(anyLong())).thenReturn(Optional.of(v2));

        var saved = vault.addQuestionSet(ME, 7L, new SecurityQuestionSetRequest(CT, IV, "AES-256-GCM/AAD-v1"), "ip", "ua");

        assertThat(saved.versionNumber()).isEqualTo(3);
        assertThat(item.getCurrentQuestionsVersion()).isEqualTo(3);
    }

    @Test
    void anotherUsersEntryIsNotFound() {
        when(items.findByVaultItemIdAndUserId(anyLong(), anyString())).thenReturn(Optional.empty());
        assertThatThrownBy(() -> vault.getQuestionSets("someone-else", 7L))
                .isInstanceOf(com.passwordvault.backend.exception.ResourceNotFoundException.class);
    }
}
