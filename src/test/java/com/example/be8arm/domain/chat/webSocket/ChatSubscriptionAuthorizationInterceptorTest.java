package com.example.be8arm.domain.chat.webSocket;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.global.security.UserPrincipal;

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

	private Message<byte[]> send(String destination, Authentication auth) {
		StompHeaderAccessor accessor = StompHeaderAccessor.create(StompCommand.SEND);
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

	@Test
	void unauthenticatedPrincipalSubscriptionIsDenied() {
		Authentication authenticated = authentication(2L);
		Authentication unauthenticated = new UsernamePasswordAuthenticationToken(
			authenticated.getPrincipal(), "");
		Message<byte[]> message = subscribe(
			"/topic/chat/room/10/message", unauthenticated);

		assertThatThrownBy(() -> interceptor.preSend(message, channel))
			.isInstanceOf(AccessDeniedException.class);
	}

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

	@Test
	void authenticatedSendIsDenied() {
		Message<byte[]> message = send(
			"/topic/chat/room/10/message", authentication(2L));

		assertThatThrownBy(() -> interceptor.preSend(message, channel))
			.isInstanceOf(AccessDeniedException.class);
	}

	@Test
	void anonymousSendIsDenied() {
		Message<byte[]> message = send("/topic/chat/room/10/message", null);

		assertThatThrownBy(() -> interceptor.preSend(message, channel))
			.isInstanceOf(AccessDeniedException.class);
	}

	@Test
	void overflowingRoomIdIsDenied() {
		Message<byte[]> message = subscribe(
			"/topic/chat/room/9223372036854775808/message", authentication(2L));

		assertThatThrownBy(() -> interceptor.preSend(message, channel))
			.isInstanceOf(AccessDeniedException.class);
	}
}
