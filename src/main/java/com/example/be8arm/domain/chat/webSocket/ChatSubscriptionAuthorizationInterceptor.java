package com.example.be8arm.domain.chat.webSocket;

import java.security.Principal;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.messaging.support.MessageHeaderAccessor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.global.security.UserPrincipal;

import lombok.RequiredArgsConstructor;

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
		if (accessor != null && accessor.getCommand() == StompCommand.SEND) {
			throw new AccessDeniedException("클라이언트 STOMP 전송은 허용되지 않습니다.");
		}
		if (accessor == null || accessor.getCommand() != StompCommand.SUBSCRIBE) {
			return message;
		}

		long memberId = authenticatedMemberId(accessor.getUser());
		String destination = accessor.getDestination();
		Matcher roomMatcher = ROOM_TOPIC.matcher(destination == null ? "" : destination);
		if (roomMatcher.matches()) {
			chatRoomService.requireMembership(memberId, parseDestinationId(roomMatcher.group(1)));
			return message;
		}

		Matcher listMatcher = LIST_TOPIC.matcher(destination == null ? "" : destination);
		if (listMatcher.matches()
			&& memberId == parseDestinationId(listMatcher.group(1))) {
			return message;
		}

		throw new AccessDeniedException("허용되지 않은 채팅 구독 경로입니다.");
	}

	private long authenticatedMemberId(Principal principal) {
		if (!(principal instanceof Authentication authentication)
			|| !authentication.isAuthenticated()
			|| !(authentication.getPrincipal() instanceof UserPrincipal user)
			|| user.getMember() == null
			|| user.getMember().getId() == null) {
			throw new AccessDeniedException("인증된 사용자만 채팅을 구독할 수 있습니다.");
		}
		return user.getMember().getId();
	}

	private long parseDestinationId(String value) {
		try {
			return Long.parseLong(value);
		} catch (NumberFormatException exception) {
			throw new AccessDeniedException("유효하지 않은 채팅 구독 경로입니다.", exception);
		}
	}
}
