package com.example.be8arm.domain.chat.webSocket;

import java.security.Principal;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.SimpMessageHeaderAccessor;
import org.springframework.messaging.simp.user.SimpUser;
import org.springframework.messaging.simp.user.SimpUserRegistry;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.global.security.UserPrincipal;

import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class ChatDeliveryAuthorizationInterceptor implements ChannelInterceptor {
	private static final Pattern ROOM_TOPIC =
		Pattern.compile("^/topic/chat/room/(\\d+)/message$");
	private static final Pattern LIST_TOPIC =
		Pattern.compile("^/topic/chat/room/list/(\\d+)/message$");

	private final ChatRoomService chatRoomService;
	private final SimpUserRegistry userRegistry;

	@Override
	public Message<?> preSend(Message<?> message, MessageChannel channel) {
		String destination =
			SimpMessageHeaderAccessor.getDestination(message.getHeaders());
		if (destination == null || !destination.startsWith("/topic/chat/")) {
			return message;
		}

		Long memberId = authenticatedMemberId(resolvePrincipal(message));
		if (memberId == null) {
			return null;
		}

		try {
			Matcher roomMatcher = ROOM_TOPIC.matcher(destination);
			if (roomMatcher.matches()) {
				chatRoomService.requireMembership(memberId, Long.parseLong(roomMatcher.group(1)));
				return message;
			}

			Matcher listMatcher = LIST_TOPIC.matcher(destination);
			if (listMatcher.matches()
				&& memberId == Long.parseLong(listMatcher.group(1))) {
				return message;
			}
		} catch (AccessDeniedException | NumberFormatException exception) {
			return null;
		}

		return null;
	}

	private Principal resolvePrincipal(Message<?> message) {
		String sessionId =
			SimpMessageHeaderAccessor.getSessionId(message.getHeaders());
		if (sessionId == null) {
			return null;
		}
		return userRegistry.getUsers().stream()
			.filter(user -> user.getSession(sessionId) != null)
			.map(SimpUser::getPrincipal)
			.findFirst()
			.orElse(null);
	}

	private Long authenticatedMemberId(Principal principal) {
		if (!(principal instanceof Authentication authentication)
			|| !authentication.isAuthenticated()
			|| !(authentication.getPrincipal() instanceof UserPrincipal user)
			|| user.getMember() == null
			|| user.getMember().getId() == null) {
			return null;
		}
		return user.getMember().getId();
	}
}
