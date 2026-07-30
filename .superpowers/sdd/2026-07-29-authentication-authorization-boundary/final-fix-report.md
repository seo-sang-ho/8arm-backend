# Final security review fix report

## Status

Implemented the approved final security-review wave in
`/Users/sangho/Documents/8arm/.worktrees/auth-authorization-boundary`.
The anonymous HTTP allowlist and frontend topic paths remain unchanged.
No secret file or secret value was added.

## Root-cause confirmation

- The inbound interceptor returned every command other than `SUBSCRIBE`
  unchanged, so authenticated and anonymous `SEND` frames bypassed chat
  authorization.
- `Long.parseLong` was called directly on numeric destination captures, so a
  syntactically numeric value outside the `long` range escaped as
  `NumberFormatException`.
- Subscription authorization was checked only at subscription time. The client
  outbound channel had no interceptor, so an exited member's existing
  subscription remained eligible for later deliveries.
- Spring's simple broker outbound delivery contains the target session ID, but
  it does not reliably attach the target subscriber principal. A copied
  `simpUser` can represent a publisher, so authorizing that header would check
  the wrong member. The target principal must be resolved from the delivery's
  session ID through `SimpUserRegistry`.
- A valid token for a deleted member passed token validation, then
  `JwtTokenProvider.getAuthentication` threw `UsernameNotFoundException`;
  `JwtAuthenticationFilter` did not translate that authentication failure.
- `ChatMessageService.writeMessage` and `sendMessageToRoomAndList` were public,
  allowing callers to bypass the guarded `writeAndSend` entry point.
- Room deletion and rename trusted controller guards; the service methods did
  not authorize before repository mutation.
- The rename OpenAPI response documented authorization failure as 400 rather
  than the configured 403 contract.

## Files changed

Production:

- `src/main/java/com/example/be8arm/domain/chat/webSocket/ChatSubscriptionAuthorizationInterceptor.java`
- `src/main/java/com/example/be8arm/domain/chat/webSocket/ChatDeliveryAuthorizationInterceptor.java`
- `src/main/java/com/example/be8arm/domain/chat/webSocket/WebSocketConfig.java`
- `src/main/java/com/example/be8arm/global/jwt/JwtAuthenticationFilter.java`
- `src/main/java/com/example/be8arm/domain/chat/chatMessage/service/ChatMessageService.java`
- `src/main/java/com/example/be8arm/domain/chat/chatRoom/service/ChatRoomService.java`
- `src/main/java/com/example/be8arm/domain/chat/chatRoom/controller/ChatRoomController.java`

Tests:

- `src/test/java/com/example/be8arm/domain/chat/webSocket/ChatSubscriptionAuthorizationInterceptorTest.java`
- `src/test/java/com/example/be8arm/domain/chat/webSocket/ChatDeliveryAuthorizationInterceptorTest.java`
- `src/test/java/com/example/be8arm/domain/chat/webSocket/WebSocketConfigTest.java`
- `src/test/java/com/example/be8arm/global/jwt/JwtAuthenticationFilterTest.java`
- `src/test/java/com/example/be8arm/global/config/security/SecurityConfigTest.java`
- `src/test/java/com/example/be8arm/domain/chat/chatRoom/service/ChatRoomServiceAuthorizationTest.java`

## Per-finding implementation

1. **Inbound STOMP `SEND` bypass**
   - `ChatSubscriptionAuthorizationInterceptor` rejects `SEND` before any
     principal or destination-specific branch.
   - Existing room and member-list `SUBSCRIBE` checks are preserved.
   - Authenticated and anonymous `SEND` regression tests both require
     `AccessDeniedException`.

2. **Stale room subscriptions**
   - Added `ChatDeliveryAuthorizationInterceptor` and registered it in
     `configureClientOutboundChannel`.
   - For each `/topic/chat/room/{roomId}/message` delivery, it resolves the
     target subscriber from the delivery session through the real
     `DefaultSimpUserRegistry`, recovers the `UserPrincipal` member ID, and
     calls `requireMembership`.
   - An authorization denial returns `null` for that target delivery only.
   - `/topic/chat/room/list/{memberId}/message` is delivered only to the
     matching authenticated member.
   - Missing/unknown sessions, anonymous or malformed principals, unknown chat
     topics, missing messaging accessors, unauthorized rooms, and overflowing
     numeric IDs are dropped safely.
   - A regression sequence runs real inbound/outbound interceptors and messages:
     subscribe succeeds, membership then denies (exit), outbound delivery is
     dropped.
   - A publisher-vs-target regression proves a copied publisher principal
     cannot override the target session identity.

3. **Stale JWT for a deleted member**
   - `JwtAuthenticationFilter` catches Spring `AuthenticationException`,
     including `UsernameNotFoundException`, clears `SecurityContext`, sets the
     configured empty HTTP 401 status, and terminates the chain.
   - MockMvc proves the external protected-endpoint response is 401.
   - A direct filter-chain test proves the old context is cleared and the
     downstream chain is not invoked.

4. **Guarded message entry point**
   - `writeMessage` and `sendMessageToRoomAndList` are private.
   - `writeAndSend` remains public and checks membership before room lookup,
     persistence, or publication.
   - Compiled-bytecode review confirms only `writeAndSend` is externally
     callable among these three methods. No source-inspection unit test was
     added.

5. **Service-layer room mutation authorization**
   - Delete and rename call `requireMembership` as their first service action.
   - Member tests prove normal delete and rename behavior.
   - Non-member tests prove `AccessDeniedException` and no deletion, count,
     lookup, save, or room deletion occurs.

6. **Numeric STOMP destination overflow**
   - Inbound parsing translates overflow to `AccessDeniedException`.
   - Outbound parsing catches overflow and drops that delivery.
   - Neither boundary exposes raw `NumberFormatException`.

7. **HTTP and documentation coverage**
   - MockMvc directly proves authenticated non-member chat write returns 403.
   - MockMvc directly covers non-member room info, exit, and rename as 403 and
     verifies the guarded downstream operations are not reached.
   - Rename OpenAPI authorization response is now 403 and is covered through
     the runtime annotation contract.

## RED evidence

### Inbound `SEND` and overflow

Command:

```text
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatSubscriptionAuthorizationInterceptorTest --stacktrace
```

Decisive failure: 10 tests ran, with `authenticatedSendIsDenied`,
`anonymousSendIsDenied`, and `overflowingRoomIdIsDenied` all failing. The two
`SEND` messages were returned unchanged, and overflow escaped as
`NumberFormatException` rather than the expected authorization exception.

### Outbound delivery authorization

Command:

```text
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatDeliveryAuthorizationInterceptorTest
```

Decisive initial failure: test compilation failed because
`ChatDeliveryAuthorizationInterceptor` did not exist.

After introducing the minimal interceptor, the real-session regression was
introduced and failed with a constructor mismatch because no `SimpUserRegistry`
dependency existed. This exposed the missing target-session identity boundary.

Additional focused RED commands and failures:

```text
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatDeliveryAuthorizationInterceptorTest.chatDeliveryWithoutMessagingAccessorIsDropped
```

The malformed chat delivery was returned instead of dropped.

```text
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatDeliveryAuthorizationInterceptorTest.deliveryAuthorizationUsesTargetSessionInsteadOfCopiedPublisher
```

Mockito reported a strict stubbing mismatch: production checked copied member
2 rather than target-session member 3.

### Outbound interceptor registration

Command:

```text
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.WebSocketConfigTest
```

Decisive failure: `WebSocketConfig` accepted only the inbound interceptor and
had no outbound interceptor constructor dependency or registration.

### Room mutations

Command:

```text
./gradlew test --tests com.example.be8arm.domain.chat.chatRoom.service.ChatRoomServiceAuthorizationTest --stacktrace
```

Decisive failure: 7 tests ran and 4 failed. Non-member delete/rename did not
throw `AccessDeniedException`; member tests reported unused membership stubs,
proving the service methods never checked membership.

### Stale JWT and OpenAPI response

Command:

```text
./gradlew test --tests com.example.be8arm.global.config.security.SecurityConfigTest --stacktrace
```

Decisive failure: 10 tests ran and 2 failed. `staleJwtForDeletedMemberReturnsUnauthorized`
escaped `UsernameNotFoundException`, and
`renameDocumentationUsesForbiddenResponse` found no 403 response. The direct
non-member HTTP room info, exit, rename, and write characterization tests
already passed with 403 because controller/service guards and Spring Security's
access-denied handler already enforced those external paths; they added missing
coverage without requiring a behavior change.

The visibility restriction was intentionally not tested by source inspection,
as required by the brief; its behavioral guard already had RED/GREEN coverage
through `ChatMessageServiceAuthorizationTest`.

## GREEN evidence

Focused commands all completed with `BUILD SUCCESSFUL`:

```text
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatSubscriptionAuthorizationInterceptorTest --stacktrace
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatDeliveryAuthorizationInterceptorTest --stacktrace
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.WebSocketConfigTest --tests com.example.be8arm.domain.chat.webSocket.ChatDeliveryAuthorizationInterceptorTest
./gradlew test --tests com.example.be8arm.domain.chat.chatRoom.service.ChatRoomServiceAuthorizationTest --stacktrace
./gradlew test --tests com.example.be8arm.global.config.security.SecurityConfigTest --stacktrace
```

Combined focused verification:

```text
./gradlew test \
  --tests com.example.be8arm.domain.chat.webSocket.ChatSubscriptionAuthorizationInterceptorTest \
  --tests com.example.be8arm.domain.chat.webSocket.ChatDeliveryAuthorizationInterceptorTest \
  --tests com.example.be8arm.domain.chat.webSocket.WebSocketConfigTest \
  --tests com.example.be8arm.domain.chat.chatRoom.service.ChatRoomServiceAuthorizationTest \
  --tests com.example.be8arm.domain.chat.chatMessage.service.ChatMessageServiceAuthorizationTest \
  --tests com.example.be8arm.global.config.security.SecurityConfigTest \
  --tests com.example.be8arm.global.jwt.JwtAuthenticationFilterTest \
  --stacktrace
```

Result: `BUILD SUCCESSFUL in 2s`.

## Full-suite verification

Required command:

```text
./gradlew clean test --stacktrace
```

The first sandboxed attempt could not open the existing Gradle wrapper cache
lock under `/Users/sangho/.gradle`. The exact command was rerun with approved
cache access.

Final result:

```text
BUILD SUCCESSFUL in 3s
5 actionable tasks: 5 executed
```

JUnit XML totals: 46 tests, 0 failures, 0 errors, 0 skipped.

## Self-review

- **Completeness:** each of the seven review findings is mapped to production
  code and focused regression coverage; outbound registration and target
  identity resolution are separately covered.
- **Authorization order:** `writeAndSend`, delete, and rename authorize before
  lookup, persistence, mutation, deletion, counting, or publication. Outbound
  membership is checked immediately before each target delivery.
- **Frontend topic compatibility:** room
  `/topic/chat/room/{id}/message` and list
  `/topic/chat/room/list/{memberId}/message` paths are unchanged.
- **Tests:** focused suites and the clean full suite pass; `git diff --check`
  passes.
- **Secret boundary:** no `application-secret.yml`,
  `application-jwtTK.yml`, private key marker, access-key marker, or concrete
  `jwt.secret` value was added.
- **Scope:** no allowlist, refresh-token, S3, appointment, or global error-body
  changes were made.

## Remaining concerns

- The real outbound test uses the real `DefaultSimpUserRegistry` and real
  Spring messages/interceptors with only `ChatRoomService` mocked, rather than
  booting the complete broker/channel graph.
- Resolving a target session currently scans active `SimpUserRegistry` users.
  This is correct for the current broker, but a high-connection deployment may
  eventually benefit from a direct session-to-principal index.
