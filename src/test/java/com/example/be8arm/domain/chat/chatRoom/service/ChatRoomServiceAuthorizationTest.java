package com.example.be8arm.domain.chat.chatRoom.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.access.AccessDeniedException;

import com.example.be8arm.domain.chat.chatRoom.entity.ChatRoomMember;
import com.example.be8arm.domain.chat.chatRoom.repository.ChatRoomMemberRepository;
import com.example.be8arm.domain.chat.chatRoom.repository.ChatRoomRepository;
import com.example.be8arm.domain.member.member.repository.MemberRepository;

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

	@Test
	void enteringRoomUpdatesOnlyCurrentMember() {
		when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(true);

		chatRoomService.setLastViewMessageIdToLastIdByRoomId(10L, 2L);

		verify(chatRoomMemberRepository)
			.updateLastViewMessageIdWhenEnterRoom(10L, 2L);
	}

	@Test
	void nonMemberCannotDeleteRoomMembership() {
		when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(false);

		assertThatThrownBy(() ->
			chatRoomService.deleteChatRoomByMemberIdAndChatRoomId(2L, 10L))
			.isInstanceOf(AccessDeniedException.class);

		verify(chatRoomMemberRepository, never())
			.deleteByChatRoomIdAndMemberId(anyLong(), anyLong());
		verify(chatRoomMemberRepository, never()).countByChatRoomId(anyLong());
		verify(chatRoomRepository, never()).deleteById(anyLong());
	}

	@Test
	void memberCanDeleteRoomMembership() {
		when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(true);
		when(chatRoomMemberRepository.deleteByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(1L);
		when(chatRoomMemberRepository.countByChatRoomId(10L)).thenReturn(1L);

		assertThat(chatRoomService.deleteChatRoomByMemberIdAndChatRoomId(2L, 10L))
			.isTrue();

		verify(chatRoomMemberRepository)
			.deleteByChatRoomIdAndMemberId(10L, 2L);
	}

	@Test
	void nonMemberCannotRenameRoom() {
		when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(false);

		assertThatThrownBy(() ->
			chatRoomService.modifyChatRoomName(2L, 10L, "private"))
			.isInstanceOf(AccessDeniedException.class);

		verify(chatRoomMemberRepository, never())
			.findByChatRoomIdAndMemberId(anyLong(), anyLong());
		verify(chatRoomMemberRepository, never()).save(any());
	}

	@Test
	void memberCanRenameRoom() {
		ChatRoomMember roomMember = ChatRoomMember.builder().build();
		when(chatRoomMemberRepository.existsByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(true);
		when(chatRoomMemberRepository.findByChatRoomIdAndMemberId(10L, 2L))
			.thenReturn(Optional.of(roomMember));

		chatRoomService.modifyChatRoomName(2L, 10L, "private");

		assertThat(roomMember.getChatRoomName()).isEqualTo("private");
		verify(chatRoomMemberRepository).save(roomMember);
	}
}
