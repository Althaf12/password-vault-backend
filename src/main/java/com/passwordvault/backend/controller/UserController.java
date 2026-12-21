package com.passwordvault.backend.controller;

import com.passwordvault.backend.dto.UserRequest;
import com.passwordvault.backend.dto.UserResponse;
import com.passwordvault.backend.exception.ForbiddenException;
import com.passwordvault.backend.exception.UserNotFoundException;
import com.passwordvault.backend.model.User;
import com.passwordvault.backend.security.AuthenticatedUserService;
import com.passwordvault.backend.service.UserService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/user")
public class UserController {

    private static final Logger logger = LoggerFactory.getLogger(UserController.class);

    private final UserService userService;
    private final AuthenticatedUserService authenticatedUserService;

    @Autowired
    public UserController(UserService userService, AuthenticatedUserService authenticatedUserService) {
        this.userService = userService;
        this.authenticatedUserService = authenticatedUserService;
    }

    /**
     * Every endpoint here acts on the signed-in user only. The userId the client sends is
     * optional and, when present, must be the token's own (audit H1).
     */
    private String self(String requested) {
        String current = authenticatedUserService.getCurrentUserId();
        if (current == null || current.isBlank()) {
            throw new ForbiddenException("Not signed in");
        }
        if (requested != null && !requested.isBlank() && !current.equals(requested.trim())) {
            throw new ForbiddenException("You can only access your own account");
        }
        return current;
    }

    /**
     * Create or update a user. Called by the frontend after successful authentication
     * with the Auth service. The userId comes from the JWT token claims.
     */
    @PostMapping("")
    public ResponseEntity<?> createOrUpdateUser(@RequestBody UserRequest request) {
        String userId = self(request == null ? null : request.getUserId());
        logger.info("createOrUpdateUser called for userId={}", userId);

        try {
            boolean isNewUser = userService.findById(userId).isEmpty();

            User u = new User();
            u.setUserId(userId);
            User saved = userService.createOrUpdateUser(u);

            if (isNewUser) {
                logger.info("New user created: {}. Add any app-specific initialization here.", userId);
                // TODO: Add any password-vault-specific initialization for new users here
                // e.g., create default vault, seed initial data, etc.
            }

            logger.info("User created/updated: userId={}", saved.getUserId());
            return ResponseEntity.ok(Map.of("status", "success", "userId", saved.getUserId()));
        } catch (IllegalArgumentException ex) {
            logger.warn("Validation error during createOrUpdateUser: {}", ex.getMessage());
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        }
    }

    /**
     * Logout — updates lastSeenAt timestamp for the user.
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody(required = false) Map<String, String> body) {
        String userId = self(body == null ? null : body.get("userId"));
        userService.updateLastSeenAt(userId);
        logger.info("User logged out: {}", userId);
        return ResponseEntity.ok(Map.of("status", "success"));
    }

    /**
     * Delete a user and all their related data.
     */
    @DeleteMapping("/{userId}")
    public ResponseEntity<?> deleteUser(@PathVariable("userId") String requestedUserId) {
        String userId = self(requestedUserId);
        var optUser = userService.findById(userId);
        if (optUser.isEmpty()) {
            logger.warn("deleteUser called for non-existing userId={}", userId);
            throw new UserNotFoundException(userId);
        }
        // TODO: Delete all app-specific data for this user before deleting the user
        userService.deleteUser(userId);
        logger.info("Deleted user for userId={}", userId);
        return ResponseEntity.ok(Map.of("status", "success"));
    }

    /**
     * Get user details by userId.
     */
    @GetMapping("/{userId}")
    public ResponseEntity<?> getUserDetails(@PathVariable("userId") String requestedUserId) {
        String userId = self(requestedUserId);
        var opt = userService.findById(userId);
        if (opt.isEmpty()) {
            logger.warn("getUserDetails: user not found userId={}", userId);
            throw new UserNotFoundException(userId);
        }
        User user = opt.get();
        UserResponse resp = new UserResponse();
        resp.setUserId(user.getUserId());
        resp.setStatus(user.getStatus());
        resp.setLastSeenAt(user.getLastSeenAt());
        resp.setCreatedAt(user.getCreatedAt());
        logger.info("getUserDetails successful for userId={}", user.getUserId());
        return ResponseEntity.ok(resp);
    }
}
