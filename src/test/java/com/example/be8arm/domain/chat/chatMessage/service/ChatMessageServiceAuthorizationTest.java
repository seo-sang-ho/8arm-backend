package com.example.be8arm.domain.chat.chatMessage.service;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Slice;
import org.springframework.data.domain.SliceImpl;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.security.access.AccessDeniedException;

import com.example.be8arm.domain.chat.chatMessage.dto.ChatMessagesDto;
import com.example.be8arm.domain.chat.chatMessage.entity.ChatMessage;
import com.example.be8arm.domain.chat.chatMessage.repository.ChatMessageRepository;
import com.example.be8arm.domain.chat.chatRoom.controller.response.WriteResponseBody;
import com.example.be8arm.domain.chat.chatRoom.entity.ChatRoom;
import com.example.be8arm.domain.chat.chatRoom.repository.ChatRoomMemberRepository;
import com.example.be8arm.domain.chat.chatRoom.repository.ChatRoomRepository;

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
}
