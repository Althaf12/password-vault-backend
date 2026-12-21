package com.passwordvault.backend;

import com.passwordvault.backend.controller.UserController;
import com.passwordvault.backend.dto.CryptoSettingsRequest;
import com.passwordvault.backend.exception.BadRequestException;
import com.passwordvault.backend.exception.ConflictException;
import com.passwordvault.backend.exception.ForbiddenException;
import com.passwordvault.backend.model.User;
import com.passwordvault.backend.repository.DeletedVaultItemRepository;
import com.passwordvault.backend.repository.UserCryptoSettingsRepository;
import com.passwordvault.backend.repository.VaultAuditLogRepository;
import com.passwordvault.backend.repository.VaultItemRepository;
import com.passwordvault.backend.repository.VaultItemVersionRepository;
import com.passwordvault.backend.repository.VaultViewSessionRepository;
import com.passwordvault.backend.security.AuthenticatedUserService;
import com.passwordvault.backend.service.AuditService;
import com.passwordvault.backend.service.UserService;
import com.passwordvault.backend.service.VaultService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Audit H1 (other users' accounts) and H9 (overwriting a vault's encryption settings).
 */
class OwnershipAndCryptoTest {

    private static final String ME = "11111111-1111-1111-1111-111111111111";
    private static final String OTHER = "22222222-2222-2222-2222-222222222222";

    private final UserService userService = mock(UserService.class);
    private final AuthenticatedUserService auth = mock(AuthenticatedUserService.class);
    private final UserCryptoSettingsRepository cryptoRepo = mock(UserCryptoSettingsRepository.class);
    private UserController users;
    private VaultService vault;

    @BeforeEach
    void setUp() {
        when(auth.getCurrentUserId()).thenReturn(ME);
        User me = new User();
        me.setUserId(ME);
        when(userService.findById(ME)).thenReturn(Optional.of(me));
        users = new UserController(userService, auth);
        vault = new VaultService(cryptoRepo, mock(VaultItemRepository.class), mock(VaultItemVersionRepository.class),
                mock(VaultAuditLogRepository.class), mock(VaultViewSessionRepository.class),
                mock(DeletedVaultItemRepository.class), mock(AuditService.class), userService,
                mock(com.passwordvault.backend.repository.VaultSecurityQuestionSetRepository.class));
        when(cryptoRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void cannotReadAnotherUser() {
        assertThatThrownBy(() -> users.getUserDetails(OTHER)).isInstanceOf(ForbiddenException.class);
    }

    @Test
    void cannotDeleteAnotherUser() {
        assertThatThrownBy(() -> users.deleteUser(OTHER)).isInstanceOf(ForbiddenException.class);
        verify(userService, never()).deleteUser(anyString());
    }

    @Test
    void canReadOwnAccount() {
        assertThat(users.getUserDetails(ME).getStatusCode().is2xxSuccessful()).isTrue();
    }

    @Test
    void signedOutIsRefused() {
        when(auth.getCurrentUserId()).thenReturn(null);
        assertThatThrownBy(() -> users.getUserDetails(ME)).isInstanceOf(ForbiddenException.class);
    }

    @Test
    void firstSettingsAreSaved() {
        when(cryptoRepo.existsById(ME)).thenReturn(false);
        assertThat(vault.saveCryptoSettings(ME, defaults())).isNotNull();
    }

    @Test
    void existingSettingsCannotBeReplaced() {
        when(cryptoRepo.existsById(ME)).thenReturn(true);
        assertThatThrownBy(() -> vault.saveCryptoSettings(ME, defaults())).isInstanceOf(ConflictException.class);
        verify(cryptoRepo, never()).save(any());
    }

    @Test
    void weakSettingsAreRefused() {
        CryptoSettingsRequest weak = defaults();
        weak.setKdfMemoryKb(1024);
        assertThatThrownBy(() -> vault.saveCryptoSettings(ME, weak)).isInstanceOf(BadRequestException.class);

        CryptoSettingsRequest oneIteration = defaults();
        oneIteration.setKdfIterations(1);
        assertThatThrownBy(() -> vault.saveCryptoSettings(ME, oneIteration)).isInstanceOf(BadRequestException.class);

        CryptoSettingsRequest shortSalt = defaults();
        shortSalt.setKdfSalt(Base64.getEncoder().encodeToString(new byte[8]));
        assertThatThrownBy(() -> vault.saveCryptoSettings(ME, shortSalt)).isInstanceOf(BadRequestException.class);

        CryptoSettingsRequest pbkdf2 = defaults();
        pbkdf2.setKdfAlgorithm("PBKDF2");
        assertThatThrownBy(() -> vault.saveCryptoSettings(ME, pbkdf2)).isInstanceOf(BadRequestException.class);
    }

    /** What the frontend sends today (VaultContext DEFAULT_KDF). */
    private static CryptoSettingsRequest defaults() {
        CryptoSettingsRequest r = new CryptoSettingsRequest();
        r.setKdfAlgorithm("ARGON2ID");
        r.setKdfSalt(Base64.getEncoder().encodeToString(new byte[32]));
        r.setKdfIterations(3);
        r.setKdfMemoryKb(65536);
        r.setKdfParallelism(4);
        return r;
    }
}
