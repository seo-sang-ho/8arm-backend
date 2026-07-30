package com.example.be8arm.domain.chat.webSocket;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.SimpMessageHeaderAccessor;
import org.springframework.messaging.simp.SimpMessageType;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.web.socket.messaging.DefaultSimpUserRegistry;
import org.springframework.web.socket.messaging.SessionConnectedEvent;

import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.global.security.UserPrincipal;

@ExtendWith(MockitoExtension.class)
class ChatDeliveryAuthorizationInterceptorTest {
	@Mock
	private ChatRoomService chatRoomService;
	@Mock
	private MessageChannel channel;
	private ChatSubscriptionAuthorizationInterceptor subscriptionInterceptor;
	private ChatDeliveryAuthorizationInterceptor deliveryInterceptor;
	private DefaultSimpUserRegistry userRegistry;

	@BeforeEach
	void setUp() {
		subscriptionInterceptor = new ChatSubscriptionAuthorizationInterceptor(chatRoomService);
		userRegistry = new DefaultSimpUserRegistry();
		deliveryInterceptor = new ChatDeliveryAuthorizationInterceptor(chatRoomService, userRegistry);
	}

	@Test
	void exitedMemberSubscriptionDoesNotReceiveLaterRoomDelivery() {
		Authentication authentication = authentication(2L);
		Message<byte[]> subscription = message(
			StompCommand.SUBSCRIBE, "/topic/chat/room/10/message", authentication);
		assertThat(subscriptionInterceptor.preSend(subscription, channel)).isSameAs(subscription);
		connect("session-2", authentication);
		doThrow(new AccessDeniedException("exited"))
			.when(chatRoomService).requireMembership(2L, 10L);
		Message<byte[]> delivery = delivery(
			"/topic/chat/room/10/message", "session-2");

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isNull();
	}

	@Test
	void currentMemberReceivesRoomDelivery() {
		connect("session-2", authentication(2L));
		Message<byte[]> delivery = delivery(
			"/topic/chat/room/10/message", "session-2");

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isSameAs(delivery);

		verify(chatRoomService).requireMembership(2L, 10L);
	}

	@Test
	void deliveryAuthorizationUsesTargetSessionInsteadOfCopiedPublisher() {
		connect("session-3", authentication(3L));
		doThrow(new AccessDeniedException("not a member"))
			.when(chatRoomService).requireMembership(3L, 10L);
		Message<byte[]> delivery = delivery(
			"/topic/chat/room/10/message", "session-3", authentication(2L));

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isNull();

		verify(chatRoomService).requireMembership(3L, 10L);
		verify(chatRoomService, never()).requireMembership(2L, 10L);
	}

	@Test
	void memberReceivesOnlyOwnListDelivery() {
		connect("session-2", authentication(2L));
		Message<byte[]> ownDelivery = delivery(
			"/topic/chat/room/list/2/message", "session-2");
		Message<byte[]> anotherMembersDelivery = delivery(
			"/topic/chat/room/list/3/message", "session-2");

		assertThat(deliveryInterceptor.preSend(ownDelivery, channel)).isSameAs(ownDelivery);
		assertThat(deliveryInterceptor.preSend(anotherMembersDelivery, channel)).isNull();
	}

	@Test
	void anonymousChatDeliveryIsDropped() {
		Message<byte[]> delivery = delivery(
			"/topic/chat/room/10/message", "unknown-session");

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isNull();
	}

	@Test
	void unknownChatTopicDeliveryIsDropped() {
		connect("session-2", authentication(2L));
		Message<byte[]> delivery = delivery(
			"/topic/chat/unknown", "session-2");

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isNull();
	}

	@Test
	void chatDeliveryWithoutMessagingAccessorIsDropped() {
		Message<byte[]> delivery = MessageBuilder.withPayload(new byte[0])
			.setHeader(SimpMessageHeaderAccessor.DESTINATION_HEADER,
				"/topic/chat/room/10/message")
			.build();

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isNull();
	}

	@Test
	void overflowingDestinationIdIsDropped() {
		connect("session-2", authentication(2L));
		Message<byte[]> delivery = delivery(
			"/topic/chat/room/9223372036854775808/message",
			"session-2");

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isNull();
	}

	@Test
	void nonChatDeliveryIsUnaffected() {
		Message<byte[]> delivery = delivery(
			"/topic/notifications", "unknown-session");

		assertThat(deliveryInterceptor.preSend(delivery, channel)).isSameAs(delivery);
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

	private Message<byte[]> message(StompCommand command, String destination, Authentication authentication) {
		StompHeaderAccessor accessor = StompHeaderAccessor.create(command);
		accessor.setDestination(destination);
		accessor.setUser(authentication);
		return MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders());
	}

	private void connect(String sessionId, Authentication authentication) {
		SimpMessageHeaderAccessor accessor =
			SimpMessageHeaderAccessor.create(SimpMessageType.CONNECT_ACK);
		accessor.setSessionId(sessionId);
		Message<byte[]> message =
			MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders());
		userRegistry.onApplicationEvent(
			new SessionConnectedEvent(this, message, authentication));
	}

	private Message<byte[]> delivery(String destination, String sessionId) {
		return delivery(destination, sessionId, null);
	}

	private Message<byte[]> delivery(String destination, String sessionId, Authentication authentication) {
		SimpMessageHeaderAccessor accessor =
			SimpMessageHeaderAccessor.create(SimpMessageType.MESSAGE);
		accessor.setDestination(destination);
		accessor.setSessionId(sessionId);
		accessor.setUser(authentication);
		return MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders());
	}
}
