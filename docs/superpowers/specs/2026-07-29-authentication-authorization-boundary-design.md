# Authentication and Authorization Boundary Design

Date: 2026-07-29

## Context

The current HTTP security configuration permits `/**` before evaluating any
authenticated rule. As a result, every request passes the Spring Security
authorization layer. Several recruitment and chat operations also accept a
resource identifier without verifying that the authenticated member owns or
belongs to that resource.

This change establishes the first enforceable security boundary without using
real JWT, database, or object-storage secrets.

## Goals

- Allow anonymous access only to member registration, member login, and
  recruitment list/detail reads.
- Require authentication for every other HTTP endpoint and the SockJS/STOMP
  handshake.
- Require recruitment ownership for update and delete operations.
- Require chat-room membership for room information, message reads, message
  writes, read-position updates, exit, rename, and STOMP subscriptions.
- Update only the current member's chat read position.
- Return `401 Unauthorized` for unauthenticated requests and `403 Forbidden`
  for authenticated members who do not own or belong to the requested
  resource.
- Prove the boundary with automated tests that use mocks and test-only
  authentication objects.

## Non-goals

- Refresh-token storage, rotation, or renewal redesign.
- Removal of sensitive authentication logs.
- S3 content-type, size, path, or quota restrictions.
- Appointment writer/partner authorization redesign.
- A new global API error-response schema.
- Production database or object-storage integration testing.

## HTTP Access Policy

The security filter chain will use method-specific public matchers:

- `POST /api/members/join`
- `POST /api/members/login`
- `GET /api/recruitments/list`
- `GET /api/recruitments/list/{id}`

All other requests will require authentication. This includes Swagger
endpoints, file upload URL issuance, member information, mypage operations,
recruitment writes, appointment operations, chat REST endpoints, and `/ws/**`.

CORS processing remains enabled before authorization. The existing JWT filter
continues to populate the security context when a valid access-token cookie is
present. An authentication entry point will return HTTP 401 for requests with
no accepted authentication, while access-denied handling will return HTTP 403
for authenticated callers lacking resource permission.

## Recruitment Ownership

`RecruitmentService` will enforce ownership after loading the recruitment and
before mutating it:

1. Load the recruitment by ID.
2. Compare the stored writer member ID with the authenticated member ID.
3. Throw an access-denied exception when they differ.
4. Only then update or delete the entity.

The check belongs in the service layer so another controller or future caller
cannot bypass it.

## Chat Membership

`ChatRoomService` will expose one membership guard that accepts `memberId` and
`roomId`. It will throw an access-denied exception when the composite
`ChatRoomMember` relation does not exist.

The guard will be applied to:

- Room information reads.
- Message history reads.
- Message writes.
- Last-read-message updates.
- Room exit and room-name changes.

Message query methods will receive the authenticated member ID so membership
is enforced in the service layer rather than only in the controller.

The last-read repository updates will include both `roomId` and `memberId`.
Entering a room will set only that member's `lastViewMessageId` to the room's
latest message ID. Supplying an explicit message ID will likewise update only
that member.

## WebSocket Subscription Authorization

The `/ws/**` HTTP handshake will require an authenticated security context.
An inbound-channel interceptor will authorize STOMP subscriptions:

- `/topic/chat/room/{roomId}/message` requires membership in `{roomId}`.
- `/topic/chat/room/list/{memberId}/message` requires the authenticated
  principal's member ID to equal `{memberId}`.
- Unknown `/topic/**` destinations and unauthenticated subscriptions are
  denied.

The application currently writes chat messages through REST and publishes them
server-side, so client `SEND` frames are not introduced by this change.

## Error Handling

- Missing or rejected authentication: HTTP 401.
- Authenticated non-owner or non-member: HTTP 403.
- Existing not-found behavior remains unchanged in this scope.
- Authorization failures must occur before repository mutation or message
  publication.

No new response-body contract is introduced; tests assert status and side
effects.

## Test Strategy

### HTTP security tests

MockMvc tests will load the real security filter chain with a mocked
`JwtTokenProvider` and mocked controller dependencies.

They will verify:

- Registration and login are reachable anonymously.
- Recruitment list and detail reads are reachable anonymously.
- Recruitment writes, file upload URL issuance, chat reads, and member
  information reject anonymous requests with 401.
- A request carrying a test authentication object can reach a protected
  endpoint.

### Recruitment service tests

- A non-owner cannot update a recruitment and no save occurs.
- A non-owner cannot delete a recruitment and no delete occurs.
- The owner can update and delete.

### Chat service and controller tests

- A non-member cannot read or write messages.
- A non-member cannot update the read position.
- A member can perform the same operations.
- Read-position repository calls include the current member ID.

### WebSocket interceptor tests

- A room member can subscribe to the room topic.
- An authenticated non-member cannot subscribe to that room topic.
- A member can subscribe only to their own room-list topic.
- Anonymous and unknown-topic subscriptions are denied.

All tests use Mockito, MockMvc, H2-compatible test context where needed, and a
test-only `UserPrincipal`. They do not load `application-secret.yml` or
`application-jwtTK.yml`.

## Acceptance Criteria

- The explicit public endpoints remain anonymously accessible.
- Every other HTTP endpoint rejects anonymous requests with 401.
- Recruitment update/delete rejects a non-owner with 403 and performs no
  mutation.
- Chat REST operations reject non-members with 403.
- Chat read-position updates affect only the authenticated member.
- STOMP subscriptions cannot cross member or room boundaries.
- The full Gradle test task passes.
- No real secret value or secret configuration file is added to Git.
