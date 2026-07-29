# Authentication and Authorization Boundary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enforce an explicit anonymous HTTP allowlist, recruitment ownership, chat-room membership, per-member read positions, and STOMP subscription authorization without loading real secret files.

**Architecture:** Keep authentication policy in Spring Security, resource ownership and membership checks in services, and destination checks in a focused STOMP inbound interceptor. Exercise each boundary through MockMvc or Mockito tests before changing production code.

**Tech Stack:** Java 21, Spring Boot 3.2.3, Spring Security 6, Spring MVC MockMvc, Spring WebSocket/STOMP, JUnit 5, Mockito, AssertJ, Gradle 8.5.

## Global Constraints

- Anonymous access is limited to member registration, member login, and recruitment list/detail reads.
- Every other HTTP endpoint and `/ws/**` requires authentication.
- Unauthenticated requests return HTTP 401.
- Authenticated non-owners and non-members receive HTTP 403.
- Authorization failure occurs before repository mutation or message publication.
- No real value from `application-secret.yml` or `application-jwtTK.yml` is added to source or tests.
- Refresh-token, S3 validation, appointment authorization, and global error-body redesign remain outside this plan.

---

## File Structure

- `global/config/security/SecurityConfig.java`: HTTP allowlist and 401/403 behavior.
- `global/config/security/SecurityConfigTest.java`: real filter-chain behavior through MockMvc.
- `recruitment/recruitment/service/RecruitmentService.java`: update/delete ownership guard.
- `recruitment/recruitment/service/RecruitmentServiceAuthorizationTest.java`: owner/non-owner mutation behavior.
- `chat/chatRoom/service/ChatRoomService.java`: reusable membership guard and member-scoped read-position updates.
- `chat/chatRoom/repository/ChatRoomMemberRepository.java`: member-scoped update queries.
- `chat/chatMessage/service/ChatMessageService.java`: membership enforcement before read/write.
- `chat/chatRoom/controller/ChatRoomController.java`: pass authenticated member IDs into protected service operations.
- `chat/chatMessage/service/ChatMessageServiceAuthorizationTest.java`: message read/write authorization.
- `chat/chatRoom/service/ChatRoomServiceAuthorizationTest.java`: read-position authorization and repository arguments.
- `chat/webSocket/ChatSubscriptionAuthorizationInterceptor.java`: STOMP destination authorization.
- `chat/webSocket/WebSocketConfig.java`: register the inbound interceptor.
- `chat/webSocket/ChatSubscriptionAuthorizationInterceptorTest.java`: room/list subscription boundaries.

---

### Task 1: Explicit HTTP Authentication Boundary

**Files:**
- Create: `src/test/java/com/example/be8arm/global/config/security/SecurityConfigTest.java`
- Modify: `src/main/java/com/example/be8arm/global/config/security/SecurityConfig.java:47-94`

**Interfaces:**
- Consumes: Existing `JwtTokenProvider`, controllers, and Spring Security filter chain.
- Produces: A filter chain where only four method/path combinations are anonymous; all other requests use 401/403 semantics.

- [ ] **Step 1: Write the failing MockMvc security test**

Create `SecurityConfigTest.java` with the real `SecurityConfig` and mocked controller dependencies:

```java
package com.example.be8arm.global.config.security;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.example.be8arm.domain.chat.chatMessage.service.ChatMessageService;
import com.example.be8arm.domain.chat.chatRoom.controller.ChatRoomController;
import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.domain.file.auth.controller.fileController;
import com.example.be8arm.domain.file.auth.service.AwsAuthService;
import com.example.be8arm.domain.member.member.controller.MemberController;
import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.domain.member.member.service.MemberService;
import com.example.be8arm.domain.recruitment.recruitment.controller.RecruitmentController;
import com.example.be8arm.domain.recruitment.recruitment.service.RecruitmentService;
import com.example.be8arm.global.jwt.JwtToken;
import com.example.be8arm.global.jwt.JwtTokenProvider;
import com.example.be8arm.global.security.UserPrincipal;

@WebMvcTest(controllers = {
    MemberController.class,
    RecruitmentController.class,
    ChatRoomController.class,
    fileController.class
})
@Import(SecurityConfig.class)
@TestPropertySource(properties = "custom.front.baseUrl=http://localhost:3000")
class SecurityConfigTest {
    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private JwtTokenProvider jwtTokenProvider;
    @MockBean
    private MemberService memberService;
    @MockBean
    private RecruitmentService recruitmentService;
    @MockBean
    private ChatRoomService chatRoomService;
    @MockBean
    private ChatMessageService chatMessageService;
    @MockBean
    private AwsAuthService awsAuthService;

    @Test
    void registrationAndLoginArePublic() throws Exception {
        when(memberService.logIn(any(), any(), any())).thenReturn(
            JwtToken.builder().accessToken("test-access").refreshToken("test-refresh").build());

        mockMvc.perform(post("/api/members/join")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"username":"member01","password":"Password1!","checkPassword":"Password1!"}
                    """))
            .andExpect(status().isOk());

        mockMvc.perform(post("/api/members/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"username":"member01","password":"Password1!"}
                    """))
            .andExpect(status().isOk());
    }

    @Test
    void recruitmentListAndDetailArePublic() throws Exception {
        mockMvc.perform(get("/api/recruitments/list"))
            .andExpect(status().isOk());
        mockMvc.perform(get("/api/recruitments/list/1"))
            .andExpect(status().isOk());
    }

    @Test
    void protectedEndpointsRejectAnonymousRequests() throws Exception {
        mockMvc.perform(post("/api/recruitments/write")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/chat/room/1/messages"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/file/upload/url").param("prefix", "profiles"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/members/info"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedMemberCanReachProtectedEndpoint() throws Exception {
        Member member = Member.builder()
            .id(1L)
            .username("member01")
            .password("{noop}Password1!")
            .build();
        UserPrincipal principal = new UserPrincipal(
            member, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        UsernamePasswordAuthenticationToken auth =
            new UsernamePasswordAuthenticationToken(principal, "", principal.getAuthorities());

        mockMvc.perform(post("/api/recruitments/write")
                .with(authentication(auth))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isOk());
    }
}
```

- [ ] **Step 2: Run the test and verify RED**

Run:

```bash
./gradlew test --tests com.example.be8arm.global.config.security.SecurityConfigTest
```

Expected: `protectedEndpointsRejectAnonymousRequests` fails because the current `/**` matcher returns controller responses instead of 401.

- [ ] **Step 3: Replace the catch-all permit rule**

In `SecurityConfig.java`, import `HttpMethod`, `HttpStatus`,
`HttpStatusEntryPoint`, and `AccessDeniedHandlerImpl`, then replace the
authorization section with:

```java
.authorizeHttpRequests(auth -> auth
    .requestMatchers(HttpMethod.POST,
        "/api/members/join",
        "/api/members/login").permitAll()
    .requestMatchers(HttpMethod.GET,
        "/api/recruitments/list",
        "/api/recruitments/list/*").permitAll()
    .anyRequest().authenticated()
)
.exceptionHandling(exceptions -> exceptions
    .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
    .accessDeniedHandler(new AccessDeniedHandlerImpl())
)
```

Keep CORS, stateless sessions, CSRF behavior, and the JWT filter unchanged.

- [ ] **Step 4: Run the focused test and verify GREEN**

Run:

```bash
./gradlew test --tests com.example.be8arm.global.config.security.SecurityConfigTest
```

Expected: all four security tests pass.

- [ ] **Step 5: Commit the HTTP boundary**

```bash
git add src/main/java/com/example/be8arm/global/config/security/SecurityConfig.java \
  src/test/java/com/example/be8arm/global/config/security/SecurityConfigTest.java
git commit -m "fix: enforce explicit HTTP authentication boundary"
```

---

### Task 2: Recruitment Ownership

**Files:**
- Create: `src/test/java/com/example/be8arm/domain/recruitment/recruitment/service/RecruitmentServiceAuthorizationTest.java`
- Modify: `src/main/java/com/example/be8arm/domain/recruitment/recruitment/service/RecruitmentService.java:73-101`

**Interfaces:**
- Consumes: `updateRecruitment(Long, Member, RecruitmentCreateRequestDto)` and `deleteRecruitment(Member, Long)`.
- Produces: `validateOwner(Member actor, Recruitment recruitment)` behavior that throws Spring Security `AccessDeniedException` before mutation.

- [ ] **Step 1: Write failing non-owner tests**

Create a Mockito test with these core cases:

```java
@ExtendWith(MockitoExtension.class)
class RecruitmentServiceAuthorizationTest {
    @Mock
    private RecruitmentRepository recruitmentRepository;
    @InjectMocks
    private RecruitmentService recruitmentService;

    private Member member(long id) {
        return Member.builder()
            .id(id)
            .username("member" + id)
            .password("{noop}password")
            .build();
    }

    private Recruitment recruitment(Member owner) {
        return Recruitment.builder()
            .id(7L)
            .member(owner)
            .title("original")
            .build();
    }

    @Test
    void nonOwnerCannotUpdateRecruitment() {
        Member owner = member(1L);
        Member actor = member(2L);
        when(recruitmentRepository.findById(7L))
            .thenReturn(Optional.of(recruitment(owner)));

        assertThatThrownBy(() -> recruitmentService.updateRecruitment(
            7L, actor, RecruitmentCreateRequestDto.builder().title("changed").build()))
            .isInstanceOf(AccessDeniedException.class);

        verify(recruitmentRepository, never()).save(any());
    }

    @Test
    void nonOwnerCannotDeleteRecruitment() {
        Member owner = member(1L);
        Member actor = member(2L);
        when(recruitmentRepository.findById(7L))
            .thenReturn(Optional.of(recruitment(owner)));

        assertThatThrownBy(() -> recruitmentService.deleteRecruitment(actor, 7L))
            .isInstanceOf(AccessDeniedException.class);

        verify(recruitmentRepository, never()).delete(any());
    }
}
```

Use the static AssertJ, Mockito, JUnit 5, and `Optional` imports required by the snippet.

- [ ] **Step 2: Run the tests and verify RED**

Run:

```bash
./gradlew test --tests com.example.be8arm.domain.recruitment.recruitment.service.RecruitmentServiceAuthorizationTest
```

Expected: both tests fail because the service currently saves or deletes a recruitment owned by another member.

- [ ] **Step 3: Add the minimal ownership guard**

Add this helper to `RecruitmentService`:

```java
private void validateOwner(Member actor, Recruitment recruitment) {
    if (actor == null
        || actor.getId() == null
        || recruitment.getMember() == null
        || !actor.getId().equals(recruitment.getMember().getId())) {
        throw new AccessDeniedException("모집글 작성자만 변경할 수 있습니다.");
    }
}
```

Call `validateOwner(member, existingRecruitment)` immediately after each
`findById` in `updateRecruitment` and `deleteRecruitment`.

- [ ] **Step 4: Add owner success tests**

Add these tests:

```java
@Test
void ownerCanUpdateRecruitment() {
    Member owner = member(1L);
    Recruitment existing = recruitment(owner);
    when(recruitmentRepository.findById(7L)).thenReturn(Optional.of(existing));

    recruitmentService.updateRecruitment(
        7L, owner, RecruitmentCreateRequestDto.builder().title("changed").build());

    assertThat(existing.getTitle()).isEqualTo("changed");
    verify(recruitmentRepository).save(existing);
}

@Test
void ownerCanDeleteRecruitment() {
    Member owner = member(1L);
    Recruitment existing = recruitment(owner);
    when(recruitmentRepository.findById(7L)).thenReturn(Optional.of(existing));

    recruitmentService.deleteRecruitment(owner, 7L);

    verify(recruitmentRepository).delete(existing);
}
```

- [ ] **Step 5: Run focused tests and verify GREEN**

Run:

```bash
./gradlew test --tests com.example.be8arm.domain.recruitment.recruitment.service.RecruitmentServiceAuthorizationTest
```

Expected: four tests pass.

- [ ] **Step 6: Commit recruitment authorization**

```bash
git add src/main/java/com/example/be8arm/domain/recruitment/recruitment/service/RecruitmentService.java \
  src/test/java/com/example/be8arm/domain/recruitment/recruitment/service/RecruitmentServiceAuthorizationTest.java
git commit -m "fix: enforce recruitment ownership"
```

---

### Task 3: Chat REST Membership and Per-Member Read Positions

**Files:**
- Create: `src/test/java/com/example/be8arm/domain/chat/chatMessage/service/ChatMessageServiceAuthorizationTest.java`
- Create: `src/test/java/com/example/be8arm/domain/chat/chatRoom/service/ChatRoomServiceAuthorizationTest.java`
- Modify: `src/main/java/com/example/be8arm/domain/chat/chatMessage/service/ChatMessageService.java:35-88`
- Modify: `src/main/java/com/example/be8arm/domain/chat/chatRoom/service/ChatRoomService.java:89-139`
- Modify: `src/main/java/com/example/be8arm/domain/chat/chatRoom/repository/ChatRoomMemberRepository.java:32-40`
- Modify: `src/main/java/com/example/be8arm/domain/chat/chatRoom/controller/ChatRoomController.java:50-176`

**Interfaces:**
- Produces: `ChatRoomService.requireMembership(long memberId, long roomId)`.
- Produces: `findMessagesBeforeId(long roomId, long memberId, Long lastMessageId, int page, int size)`.
- Keeps: `writeAndSend(long roomId, String writerName, String content, String eventType, long senderId)`, treating `senderId` as the authenticated member ID.
- Produces: member-scoped repository methods that accept both `roomId` and `memberId`.

- [ ] **Step 1: Write failing message authorization tests**

Create `ChatMessageServiceAuthorizationTest` with mocked repositories and
`SimpMessagingTemplate`:

```java
@ExtendWith(MockitoExtension.class)
class ChatMessageServiceAuthorizationTest {
    @Mock
    private ChatMessageRepository chatMessageRepository;
    @Mock
    private ChatRoomMemberRepository chatRoomMemberRepository;
    @Mock
    private SimpMessagingTemplate messagingTemplate;
    @Mock
    private ChatRoomRepository chatRoomRepository;
    @InjectMocks
    private ChatMessageService chatMessageService;

    @Test
    void nonMemberCannotWriteMessage() {
        when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
            .thenReturn(false);

        assertThatThrownBy(() -> chatMessageService.writeAndSend(
            10L, "outsider", "message", "created", 2L))
            .isInstanceOf(AccessDeniedException.class);

        verify(chatRoomRepository, never()).findById(anyLong());
        verify(chatMessageRepository, never()).save(any());
        verifyNoInteractions(messagingTemplate);
    }

    @Test
    void nonMemberCannotReadMessages() {
        when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
            .thenReturn(false);

        assertThatThrownBy(() -> chatMessageService.findMessagesBeforeId(
            10L, 2L, null, 0, 30))
            .isInstanceOf(AccessDeniedException.class);

        verify(chatMessageRepository, never())
            .findByChatRoomIdAndIdLessThanOrderByIdDesc(anyLong(), anyLong(), any());
    }
}
```

- [ ] **Step 2: Run message tests and verify RED**

Run:

```bash
./gradlew test --tests com.example.be8arm.domain.chat.chatMessage.service.ChatMessageServiceAuthorizationTest
```

Expected: compilation fails because the member-aware read signature does not
exist, proving the API required by the security design is missing.

- [ ] **Step 3: Implement message membership checks**

Add to `ChatMessageService`:

```java
private void requireMembership(long memberId, long roomId) {
    if (!chatRoomMemberRepository.existsByChatRoomIdAndMemberId(roomId, memberId)) {
        throw new AccessDeniedException("채팅방 멤버만 접근할 수 있습니다.");
    }
}
```

Call it at the start of `writeAndSend` using `senderId`.

Replace the read method with:

```java
public Slice<ChatMessagesDto> findMessagesBeforeId(
    long roomId,
    long memberId,
    Long lastMessageId,
    int page,
    int size
) {
    requireMembership(memberId, roomId);
    long cursor = lastMessageId == null
        ? findLastChatMessageIdInChatRoom(roomId) + 1L
        : lastMessageId;
    Pageable pageable = PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "id"));
    return chatMessageRepository.findByChatRoomIdAndIdLessThanOrderByIdDesc(
        roomId, cursor, pageable);
}
```

- [ ] **Step 4: Write failing read-position tests**

Create `ChatRoomServiceAuthorizationTest`:

```java
@ExtendWith(MockitoExtension.class)
class ChatRoomServiceAuthorizationTest {
    @Mock
    private ChatRoomRepository chatRoomRepository;
    @Mock
    private ChatRoomMemberRepository chatRoomMemberRepository;
    @Mock
    private MemberRepository memberRepository;
    @InjectMocks
    private ChatRoomService chatRoomService;

    @Test
    void nonMemberCannotUpdateReadPosition() {
        when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
            .thenReturn(false);

        assertThatThrownBy(() ->
            chatRoomService.setLastViewMessageIdToCurrentIdByRoomId(10L, 2L, 99L))
            .isInstanceOf(AccessDeniedException.class);

        verify(chatRoomMemberRepository, never())
            .setLastViewMessageIdToCurrentIdByRoomId(anyLong(), anyLong(), anyLong());
    }

    @Test
    void memberReadPositionUpdateIncludesMemberId() {
        when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
            .thenReturn(true);

        chatRoomService.setLastViewMessageIdToCurrentIdByRoomId(10L, 2L, 99L);

        verify(chatRoomMemberRepository)
            .setLastViewMessageIdToCurrentIdByRoomId(10L, 2L, 99L);
    }
}
```

- [ ] **Step 5: Run read-position tests and verify RED**

Run:

```bash
./gradlew test --tests com.example.be8arm.domain.chat.chatRoom.service.ChatRoomServiceAuthorizationTest
```

Expected: compilation fails because the member-aware service and repository
signatures do not exist.

- [ ] **Step 6: Implement the shared room guard and member-scoped updates**

Add to `ChatRoomService`:

```java
public void requireMembership(long memberId, long roomId) {
    if (!isIncludeMe(memberId, roomId)) {
        throw new AccessDeniedException("채팅방 멤버만 접근할 수 있습니다.");
    }
}
```

Change the update service signatures to:

```java
public void setLastViewMessageIdToLastIdByRoomId(long roomId, long memberId)
public void setLastViewMessageIdToCurrentIdByRoomId(
    long roomId, long memberId, Long lastMessageId)
```

Each method calls `requireMembership(memberId, roomId)` before its repository
call.

Change repository methods and queries to:

```java
@Query("""
    UPDATE ChatRoomMember crm
    SET crm.lastViewMessageId = (
        SELECT MAX(cm.id) FROM ChatMessage cm WHERE cm.chatRoom.id = :chatRoomId
    )
    WHERE crm.id.chatRoomId = :chatRoomId
      AND crm.id.memberId = :memberId
    """)
void updateLastViewMessageIdWhenEnterRoom(long chatRoomId, long memberId);

@Query("""
    UPDATE ChatRoomMember crm
    SET crm.lastViewMessageId = :lastMessageId
    WHERE crm.id.chatRoomId = :roomId
      AND crm.id.memberId = :memberId
    """)
void setLastViewMessageIdToCurrentIdByRoomId(
    long roomId, long memberId, Long lastMessageId);
```

- [ ] **Step 7: Update controller data flow**

In `ChatRoomController`:

- Add `@AuthenticationPrincipal UserPrincipal user` to `updateLastViewId` and
  `showMessages`.
- Pass `user.getMember().getId()` into both member-aware service calls.
- Remove the controller's separate last-message lookup; the message service
  now resolves a null cursor after membership succeeds.
- Call `chatRoomService.requireMembership` before room exit and room rename,
  replacing the existing `400` permission branches.
- Keep the existing 404 check for a missing room in `showRoom`, then use the
  shared guard.

The message call becomes:

```java
Slice<ChatMessagesDto> messageSlice = chatMessageService.findMessagesBeforeId(
    roomId, user.getMember().getId(), lastMessageId, page, size);
```

- [ ] **Step 8: Add member success cases and run focused tests**

Add these cases to `ChatMessageServiceAuthorizationTest`:

```java
@Test
void memberCanWriteMessage() {
    ChatRoom room = ChatRoom.builder().id(10L).build();
    when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
        .thenReturn(true);
    when(chatRoomRepository.findById(10L)).thenReturn(Optional.of(room));
    when(chatMessageRepository.save(any(ChatMessage.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(chatRoomMemberRepository.findByChatRoomId(10L)).thenReturn(List.of());

    ChatMessage result = chatMessageService.writeAndSend(
        10L, "member2", "message", "created", 2L);

    assertThat(result.getContent()).isEqualTo("message");
    verify(chatMessageRepository).save(any(ChatMessage.class));
    verify(messagingTemplate).convertAndSend(
        eq("/topic/chat/room/10/message"), any(WriteResponseBody.class));
}

@Test
void memberCanReadMessages() {
    when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
        .thenReturn(true);
    when(chatMessageRepository.findLastChatMessageIdInChatRoom(10L)).thenReturn(5L);
    when(chatMessageRepository.findByChatRoomIdAndIdLessThanOrderByIdDesc(
        eq(10L), eq(6L), any(Pageable.class)))
        .thenReturn(new SliceImpl<>(List.of()));

    Slice<ChatMessagesDto> result = chatMessageService.findMessagesBeforeId(
        10L, 2L, null, 0, 30);

    assertThat(result).isEmpty();
    verify(chatMessageRepository)
        .findByChatRoomIdAndIdLessThanOrderByIdDesc(
            eq(10L), eq(6L), any(Pageable.class));
}
```

Add this case to `ChatRoomServiceAuthorizationTest`:

```java
@Test
void enteringRoomUpdatesOnlyCurrentMember() {
    when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
        .thenReturn(true);

    chatRoomService.setLastViewMessageIdToLastIdByRoomId(10L, 2L);

    verify(chatRoomMemberRepository)
        .updateLastViewMessageIdWhenEnterRoom(10L, 2L);
}
```

Run:

```bash
./gradlew test \
  --tests com.example.be8arm.domain.chat.chatMessage.service.ChatMessageServiceAuthorizationTest \
  --tests com.example.be8arm.domain.chat.chatRoom.service.ChatRoomServiceAuthorizationTest \
  --tests com.example.be8arm.global.config.security.SecurityConfigTest
```

Expected: all focused chat and HTTP security tests pass.

- [ ] **Step 9: Commit chat REST authorization**

```bash
git add src/main/java/com/example/be8arm/domain/chat/chatMessage/service/ChatMessageService.java \
  src/main/java/com/example/be8arm/domain/chat/chatRoom/service/ChatRoomService.java \
  src/main/java/com/example/be8arm/domain/chat/chatRoom/repository/ChatRoomMemberRepository.java \
  src/main/java/com/example/be8arm/domain/chat/chatRoom/controller/ChatRoomController.java \
  src/test/java/com/example/be8arm/domain/chat/chatMessage/service/ChatMessageServiceAuthorizationTest.java \
  src/test/java/com/example/be8arm/domain/chat/chatRoom/service/ChatRoomServiceAuthorizationTest.java
git commit -m "fix: enforce chat room membership"
```

---

### Task 4: STOMP Subscription Authorization

**Files:**
- Create: `src/main/java/com/example/be8arm/domain/chat/webSocket/ChatSubscriptionAuthorizationInterceptor.java`
- Create: `src/test/java/com/example/be8arm/domain/chat/webSocket/ChatSubscriptionAuthorizationInterceptorTest.java`
- Modify: `src/main/java/com/example/be8arm/domain/chat/webSocket/WebSocketConfig.java:10-27`

**Interfaces:**
- Consumes: `ChatRoomService.requireMembership(long memberId, long roomId)` from Task 3.
- Produces: `ChatSubscriptionAuthorizationInterceptor.preSend(Message<?>, MessageChannel)`.

- [ ] **Step 1: Write failing interceptor tests**

Create tests that construct real STOMP `SUBSCRIBE` messages:

```java
@ExtendWith(MockitoExtension.class)
class ChatSubscriptionAuthorizationInterceptorTest {
    @Mock
    private ChatRoomService chatRoomService;
    @Mock
    private MessageChannel channel;
    private ChatSubscriptionAuthorizationInterceptor interceptor;

    @BeforeEach
    void setUp() {
        interceptor = new ChatSubscriptionAuthorizationInterceptor(chatRoomService);
    }

    private Authentication authentication(long memberId) {
        Member member = Member.builder()
            .id(memberId)
            .username("member" + memberId)
            .password("{noop}password")
            .build();
        UserPrincipal principal = new UserPrincipal(
            member, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        return new UsernamePasswordAuthenticationToken(
            principal, "", principal.getAuthorities());
    }

    private Message<byte[]> subscribe(String destination, Authentication auth) {
        StompHeaderAccessor accessor = StompHeaderAccessor.create(StompCommand.SUBSCRIBE);
        accessor.setDestination(destination);
        accessor.setUser(auth);
        return MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders());
    }

    @Test
    void memberCanSubscribeToRoomTopic() {
        Message<byte[]> message = subscribe(
            "/topic/chat/room/10/message", authentication(2L));

        assertThat(interceptor.preSend(message, channel)).isSameAs(message);

        verify(chatRoomService).requireMembership(2L, 10L);
    }

    @Test
    void memberCannotSubscribeToAnotherMembersListTopic() {
        Message<byte[]> message = subscribe(
            "/topic/chat/room/list/3/message", authentication(2L));

        assertThatThrownBy(() -> interceptor.preSend(message, channel))
            .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void anonymousSubscriptionIsDenied() {
        Message<byte[]> message = subscribe("/topic/chat/room/10/message", null);

        assertThatThrownBy(() -> interceptor.preSend(message, channel))
            .isInstanceOf(AccessDeniedException.class);
    }
}
```

Add these cases:

```java
@Test
void memberCanSubscribeToOwnListTopic() {
    Message<byte[]> message = subscribe(
        "/topic/chat/room/list/2/message", authentication(2L));

    assertThat(interceptor.preSend(message, channel)).isSameAs(message);
}

@Test
void nonMemberCannotSubscribeToRoomTopic() {
    doThrow(new AccessDeniedException("denied"))
        .when(chatRoomService).requireMembership(2L, 10L);
    Message<byte[]> message = subscribe(
        "/topic/chat/room/10/message", authentication(2L));

    assertThatThrownBy(() -> interceptor.preSend(message, channel))
        .isInstanceOf(AccessDeniedException.class);
}

@Test
void unknownTopicIsDenied() {
    Message<byte[]> message = subscribe(
        "/topic/chat/unknown", authentication(2L));

    assertThatThrownBy(() -> interceptor.preSend(message, channel))
        .isInstanceOf(AccessDeniedException.class);
}
```

- [ ] **Step 2: Run interceptor tests and verify RED**

Run:

```bash
./gradlew test --tests com.example.be8arm.domain.chat.webSocket.ChatSubscriptionAuthorizationInterceptorTest
```

Expected: test compilation fails because the interceptor class does not exist.

- [ ] **Step 3: Implement the minimal interceptor**

Create `ChatSubscriptionAuthorizationInterceptor` with:

```java
@Component
@RequiredArgsConstructor
public class ChatSubscriptionAuthorizationInterceptor implements ChannelInterceptor {
    private static final Pattern ROOM_TOPIC =
        Pattern.compile("^/topic/chat/room/(\\d+)/message$");
    private static final Pattern LIST_TOPIC =
        Pattern.compile("^/topic/chat/room/list/(\\d+)/message$");

    private final ChatRoomService chatRoomService;

    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
        StompHeaderAccessor accessor =
            MessageHeaderAccessor.getAccessor(message, StompHeaderAccessor.class);
        if (accessor == null || accessor.getCommand() != StompCommand.SUBSCRIBE) {
            return message;
        }

        long memberId = authenticatedMemberId(accessor.getUser());
        String destination = accessor.getDestination();
        Matcher roomMatcher = ROOM_TOPIC.matcher(destination == null ? "" : destination);
        if (roomMatcher.matches()) {
            chatRoomService.requireMembership(memberId, Long.parseLong(roomMatcher.group(1)));
            return message;
        }

        Matcher listMatcher = LIST_TOPIC.matcher(destination == null ? "" : destination);
        if (listMatcher.matches()
            && memberId == Long.parseLong(listMatcher.group(1))) {
            return message;
        }

        throw new AccessDeniedException("허용되지 않은 채팅 구독 경로입니다.");
    }

    private long authenticatedMemberId(Principal principal) {
        if (!(principal instanceof Authentication authentication)
            || !(authentication.getPrincipal() instanceof UserPrincipal user)
            || user.getMember() == null
            || user.getMember().getId() == null) {
            throw new AccessDeniedException("인증된 사용자만 채팅을 구독할 수 있습니다.");
        }
        return user.getMember().getId();
    }
}
```

Use `java.security.Principal`, regex, Spring Messaging, Spring Security, and
Lombok imports matching the implementation.

- [ ] **Step 4: Register the interceptor**

Inject `ChatSubscriptionAuthorizationInterceptor` into `WebSocketConfig` with
`@RequiredArgsConstructor`, then add:

```java
@Override
public void configureClientInboundChannel(ChannelRegistration registration) {
    registration.interceptors(chatSubscriptionAuthorizationInterceptor);
}
```

- [ ] **Step 5: Run interceptor and HTTP security tests**

Run:

```bash
./gradlew test \
  --tests com.example.be8arm.domain.chat.webSocket.ChatSubscriptionAuthorizationInterceptorTest \
  --tests com.example.be8arm.global.config.security.SecurityConfigTest
```

Expected: all interceptor and HTTP security tests pass.

- [ ] **Step 6: Commit WebSocket authorization**

```bash
git add src/main/java/com/example/be8arm/domain/chat/webSocket/ChatSubscriptionAuthorizationInterceptor.java \
  src/main/java/com/example/be8arm/domain/chat/webSocket/WebSocketConfig.java \
  src/test/java/com/example/be8arm/domain/chat/webSocket/ChatSubscriptionAuthorizationInterceptorTest.java
git commit -m "fix: authorize chat subscriptions"
```

---

### Task 5: Full Verification

**Files:**
- Verify all files from Tasks 1-4.
- Verify: `docs/superpowers/specs/2026-07-29-authentication-authorization-boundary-design.md`

**Interfaces:**
- Consumes: All production and test behavior introduced by Tasks 1-4.
- Produces: Fresh evidence that compilation, tests, formatting checks, and secret boundaries satisfy the design.

- [ ] **Step 1: Run the complete test suite from a clean build**

```bash
./gradlew clean test --stacktrace
```

Expected: `BUILD SUCCESSFUL` with the new security tests executed.

- [ ] **Step 2: Inspect test counts and failures**

```bash
find build/test-results/test -name 'TEST-*.xml' -maxdepth 1 -print \
  -exec sed -n '1,8p' {} \;
```

Expected: XML suites for HTTP security, recruitment authorization, chat REST
authorization, and STOMP authorization with zero failures and zero errors.

- [ ] **Step 3: Check diff integrity and repository state**

```bash
git diff --check
git status --short --branch
git log --oneline --decorate -8
```

Expected: no whitespace errors and no unintended uncommitted files.

- [ ] **Step 4: Confirm no secret files or values were added**

```bash
git status --short
git ls-files 'src/main/resources/application-secret.yml' \
  'src/main/resources/application-jwtTK.yml'
```

Expected: neither secret file is tracked.

- [ ] **Step 5: Review acceptance criteria**

Confirm each design criterion against a named passing test:

- Anonymous registration/login and recruitment reads.
- 401 for all sampled protected endpoints.
- 403 and no mutation for recruitment non-owners.
- 403 and no read/write/update for chat non-members.
- Member-specific read-position repository calls.
- Member/room-specific STOMP subscriptions.
